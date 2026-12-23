#!/usr/bin/env bash
# ==============================================================================
# crg 3-Stage Linux Optimization Pipeline: Clang IR PGO + Full LTO + LLVM BOLT
# ==============================================================================
set -euo pipefail

if [[ "$(uname -s)" != "Linux" ]]; then
    echo "ERROR: LLVM BOLT post-link optimization is only supported on Linux ELF targets." >&2
    exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

TRAIN_DIR="${1:-$REPO_ROOT}"
OUT_BIN="${2:-$REPO_ROOT/build/pgo-use/crg.bolt}"

if [[ ! -d "$TRAIN_DIR" ]]; then
    echo "ERROR: training directory does not exist: $TRAIN_DIR" >&2
    exit 2
fi
TRAIN_DIR="$(cd "$TRAIN_DIR" && pwd)"
if [[ "$OUT_BIN" != /* ]]; then
    OUT_BIN="$(pwd)/$OUT_BIN"
fi

find_llvm_tool() {
    local base="$1"
    if command -v "$base" >/dev/null 2>&1; then
        command -v "$base"
        return 0
    fi
    for ver in 23 22 21 20 19 18; do
        if command -v "${base}-${ver}" >/dev/null 2>&1; then
            command -v "${base}-${ver}"
            return 0
        fi
    done
    return 1
}

CC="${CC:-$(find_llvm_tool clang || true)}"
LLVM_PROFDATA="${LLVM_PROFDATA:-$(find_llvm_tool llvm-profdata || true)}"
LLVM_BOLT="${LLVM_BOLT:-$(find_llvm_tool llvm-bolt || true)}"
PERF2BOLT="${PERF2BOLT:-$(find_llvm_tool perf2bolt || true)}"
MERGE_FDATA="${MERGE_FDATA:-$(find_llvm_tool merge-fdata || true)}"
CRG_BOLT_MODE="${CRG_BOLT_MODE:-auto}"
CRG_NATIVE_ARCH="${CRG_NATIVE_ARCH:-ON}"
CRG_TRAIN_ITERS="${CRG_TRAIN_ITERS:-3}"

for req_var in CC LLVM_PROFDATA LLVM_BOLT; do
    if [[ -z "${!req_var}" ]]; then
        echo "ERROR: required tool not found: $req_var" >&2
        exit 2
    fi
done

PGO_GEN_DIR="$REPO_ROOT/build/pgo-gen"
PGO_USE_DIR="$REPO_ROOT/build/pgo-use"
PROFRAW_DIR="$PGO_GEN_DIR/profraw"
PROFDATA_FILE="$PGO_GEN_DIR/crg.profdata"
BOLT_WORK_DIR="$PGO_USE_DIR/bolt-profile"
BOLT_FDATA="$BOLT_WORK_DIR/crg.fdata"

run_training_workload() {
    local bin="$1"
    local dir="$2"
    local iters="$3"
    for ((i = 1; i <= iters; i++)); do
        "$bin" 'return' "$dir" >/dev/null || true
        "$bin" -i 'todo' "$dir" >/dev/null || true
        "$bin" 'TODO|FIXME|HACK|XXX' "$dir" >/dev/null || true
        "$bin" 'int\s+[a-z_]+' "$dir" >/dev/null || true
        "$bin" -c 'static' "$dir" >/dev/null || true
        "$bin" -l 'include' "$dir" >/dev/null || true
        "$bin" -uu 'return' "$dir" >/dev/null || true
        "$bin" --files "$dir" >/dev/null || true
    done
}

echo "[Stage 1/3] Building Clang IR PGO instrumented binary..."
cmake -S "$REPO_ROOT" --preset pgo-gen \
    -DCMAKE_C_COMPILER="$CC" \
    -DCRG_NATIVE_ARCH="$CRG_NATIVE_ARCH"
cmake --build "$PGO_GEN_DIR" --target crg

rm -rf "$PROFRAW_DIR"
mkdir -p "$PROFRAW_DIR"
LLVM_PROFILE_FILE="$PROFRAW_DIR/crg-%p-%m.profraw" \
    run_training_workload "$PGO_GEN_DIR/crg" "$TRAIN_DIR" "$CRG_TRAIN_ITERS"

"$LLVM_PROFDATA" merge -output="$PROFDATA_FILE" "$PROFRAW_DIR"/*.profraw

echo "[Stage 1/3] Building PGO + Full LTO + relocations binary..."
cmake -S "$REPO_ROOT" --preset pgo-use \
    -DCMAKE_C_COMPILER="$CC" \
    -DCRG_NATIVE_ARCH="$CRG_NATIVE_ARCH" \
    -DCRG_ENABLE_BOLT=ON \
    -DCRG_PGO_USE="$PROFDATA_FILE" \
    -DCMAKE_EXE_LINKER_FLAGS="-fuse-ld=lld"
cmake --build "$PGO_USE_DIR" --target crg

CRG_PGO_BIN="$PGO_USE_DIR/crg"
rm -rf "$BOLT_WORK_DIR"
mkdir -p "$BOLT_WORK_DIR"

collect_bolt_via_instrument() {
    local instr_bin="$BOLT_WORK_DIR/crg.instr"
    local instr_dir="$BOLT_WORK_DIR/instr-fdata"
    mkdir -p "$instr_dir"
    if [[ -n "$MERGE_FDATA" ]]; then
        "$LLVM_BOLT" "$CRG_PGO_BIN" \
            --instrument \
            --instrumentation-file="$instr_dir/crg.fdata" \
            --instrumentation-file-append-pid \
            -o "$instr_bin"
        CRG_BOLT_INSTR=1 run_training_workload "$instr_bin" "$TRAIN_DIR" "$CRG_TRAIN_ITERS"
        "$MERGE_FDATA" "$instr_dir"/crg.fdata* > "$BOLT_FDATA"
    else
        "$LLVM_BOLT" "$CRG_PGO_BIN" \
            --instrument \
            --instrumentation-file="$BOLT_FDATA" \
            -o "$instr_bin"
        CRG_BOLT_INSTR=1 "$instr_bin" -uu 'return' "$TRAIN_DIR" >/dev/null || true
    fi
    [[ -s "$BOLT_FDATA" ]]
}

if [[ "$CRG_BOLT_MODE" == "instrument" ]] || ! command -v perf >/dev/null 2>&1 || [[ -z "$PERF2BOLT" ]]; then
    echo "[Stage 2/3] Collecting BOLT profile via llvm-bolt --instrument..."
    collect_bolt_via_instrument
else
    echo "[Stage 2/3] Collecting BOLT profile via perf..."
    if perf record -e cycles:u -j any,u -o "$BOLT_WORK_DIR/perf.data" -- \
        "$CRG_PGO_BIN" -uu 'return' "$TRAIN_DIR" >/dev/null 2>&1; then
        "$PERF2BOLT" "$CRG_PGO_BIN" -p "$BOLT_WORK_DIR/perf.data" -o "$BOLT_FDATA"
    else
        collect_bolt_via_instrument
    fi
fi

mkdir -p "$(dirname "$OUT_BIN")"
echo "[Stage 3/3] Running llvm-bolt -> $OUT_BIN..."
"$LLVM_BOLT" "$CRG_PGO_BIN" \
    -o "$OUT_BIN" \
    --data="$BOLT_FDATA" \
    --reorder-blocks=ext-tsp \
    --reorder-functions=cdsort \
    --split-functions \
    --dyno-stats
chmod +x "$OUT_BIN"
echo "BOLT binary ready: $OUT_BIN"
