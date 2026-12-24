> [!IMPORTANT]
> **Merged into [jonaienq/agentic](https://github.com/jonaienq/agentic)!** `crg` now lives at [`tools/crg`](https://github.com/jonaienq/agentic/tree/main/tools/crg) inside the unified 15-tool C23 CLI monorepo.
>
> Install via Homebrew (`brew install jonaienq/tap/agentic`) or one-liner (`curl -fsSL https://raw.githubusercontent.com/jonaienq/agentic/main/install.sh | sh`).

# crg

A parallel, `ripgrep`- and `bgrep`-compatible recursive content searcher written in modern **C23**.

Built on the same zero-dependency, OS-native systems architecture as [`cfd`](https://github.com/jonaienq/cfd) — linking only the system C library (~344 KiB stripped on macOS, ~960 KiB static-pie `musl` on Linux), with low peak RSS and multi-arch SIMD search throughput.

## Install

**Homebrew (macOS & Linux):**
```sh
brew install jonaienq/tap/crg
```

**Quick install (macOS arm64 & Linux x86_64 / arm64 static musl):**
```sh
curl -fsSL https://raw.githubusercontent.com/jonaienq/crg/main/install.sh | sh
```

## Highlights

- **Multi-tier SIMD pattern engine + zero-`dlopen` Glushkov NFA + lazy PCRE2 JIT:**
  - **Single literal:** English/code byte-frequency rare-byte pair filter across **x86-64 AVX-512BW / AVX2 / SSE2** (portable glibc & musl CPUID dispatch), **ARM64 NEON + SVE2** (`svmatch_u8` + Linux `getauxval(AT_HWCAP2)` runtime dispatch), and **RISC-V RVV 1.0**.
  - **Multi-literal (`foo|bar|baz`, `-e`, `-f`):** **16-bucket Fat Teddy** + **3-byte fingerprints** (AVX-512BW 512-bit, AVX2 256-bit dual-lane `vpshufb`, NEON `vqtbl1q_u8`, SVE2) for 2–64 literals, automatic **Aho-Corasick DFA** for >64 literals.
  - **2-byte SIMD character-class transition prefilter + 64-bit Glushkov / Shift-And NFA:** Patterns like `\b[0-9]{4}-[0-9]{2}-[0-9]{2}\b` or `fn\s+[a-z_]{10,}` jump straight to candidate lines via 2-byte SIMD `(class, literal)` scanning and match in linear $O(n)$ time with **zero `dlopen("libpcre2-8")`**. Complex patterns (lookarounds, backreferences, non-ASCII Unicode) lazily `dlopen` **PCRE2 JIT** (per-thread JIT stacks, POSIX regex fallback).
  - **SIMD newline counting:** Batched vector `\n` popcount runs lazily only between matches, never on non-matching files.
- **Parallel huge-file search, zero-`fstat` small-file I/O & early 8 KiB SIMD binary skip:**
  - **Parallel single huge files (`≥ 8 MiB`):** Splits `mmap`ed huge files along `\n` boundaries across up to 16 threads (with `MADV_WILLNEED` on macOS, `MADV_HUGEPAGE` on Linux, parallel SIMD line counting, and ordered output flushing) — **4–5.7× faster than `rg`** on 100+ MiB logs!
  - Opens small files via `openat(dirfd, name, O_RDONLY | O_CLOEXEC)` (`+ O_NOATIME` on Linux) and issues a single reusable 64 KiB page-aligned `read()` — ~95% of source files finish with **zero `fstat()` syscalls**.
  - Rejects large binary files (`.rlib`, `.o`, `.pack`) in the first 8 KiB via SIMD NUL scan **before** `fstat()`/`mmap()`, while deferring post-8 KiB NUL checks until a match occurs.
- **OS-native bulk directory walker, batched output & 7-tier ignore engine:**
  - **macOS:** raw `__getdirentries64` into lazy 32→128 KiB page-aligned buffers, `QOS_CLASS_USER_INTERACTIVE`, lock-free `__ulock_wait` parking, and lazy adaptive thread scaling (plus opt-in APFS `getattrlistbulk` via `-DCRG_MACOS_BULK_WALK=ON`).
  - **Linux:** raw `SYS_getdents64`, `O_NOATIME`, hybrid P-core detection + `sched_setaffinity`, `openat2(RESOLVE_NO_XDEV)` `--one-file-system`, `SYS_futex` parking, and opt-in `io_uring` batched `openat → read_fixed → close` (`-DCRG_ENABLE_LINUX_IO_URING=ON`).
  - **16 KiB per-worker batched output flush** for `--files` / `-l` / `-c`, plus 7-tier `.rgignore`/`.ignore`/`.gitignore` (including git worktree `commondir`) and built-in `-t`/`-T`/`--type-add`/`-t all` file types.
- **High `ripgrep` / `bgrep` parity:**
  - Passes **297 / 302 (98.3%)** of core official `BurntSushi/ripgrep` 15.1.0 integration tests (including 100% of `binary::*`, `json::*`, `multiline::*`, and `input::*`), plus a consolidated 100-test CTest suite (445 unit checks + 100 integration tests with live `rg`/`bgrep` differential checks).

## Benchmarks

### macOS arm64 (Apple M5 Pro, Clang 23 IR PGO + Full LTO)

Paired `hyperfine` runs (wall time + peak RSS):

| Workload | `crg` (PGO) | `rg 15.2.0` | `bgrep 0.1.9` |
|---|---:|---:|---:|
| **120 MiB single log file** (literal `'CRITICAL_FAILURE'`) | **18.6 ms** | 105.1 ms (**5.7×**) | 63.9 ms (**3.4×**) |
| **120 MiB single log file** (`-n 'CRITICAL_FAILURE'`) | **35.0 ms** | 162.2 ms (**4.6×**) | 90.8 ms (**2.6×**) |
| **120 MiB single log file** (regex `'ERROR.*CRITICAL_FAILURE'`) | **22.7 ms** | 31.6 ms (**1.4×**) | 50.3 ms (**2.2×**) |
| Literal `'async fn'` (90k repo, `.gitignore`) | **38.3 ms** (8.0 MiB) | 64.2 ms (9.2 MiB) | 44.0 ms (11.6 MiB) |
| 16-literal Fat Teddy alternation | **32.8 ms** (8.2 MiB) | 40.9 ms (9.0 MiB) | 33.3 ms (11.4 MiB) |
| Regex `'fn\s+[a-z_]{10,}'` (Glushkov NFA, 0 `dlopen`) | **40.8 ms** (8.5 MiB) | 45.1 ms (9.5 MiB) | 34.7 ms (12.4 MiB) |
| Unrestricted `-uu 'async fn'` (1.37 GB / 82k files, `87,838 == 87,838`) | **1.022 s** (12.9 MiB) | 1.223 s (15.1 MiB) | 1.138 s (19.7 MiB) |
| File discovery `--files` (16 KiB batched flush) | **4.9 ms** (3.3 MiB) | 10.0 ms (8.0 MiB) | 5.9 ms (6.7 MiB) |
| Stripped binary size (0 non-system dylibs) | **344 KiB** | 6.2 MiB | 3.8 MiB |

### Bare-metal Linux arm64 (Apple M1 Max, 10c hybrid, Arch Linux, btrfs, GCC 16)

100 MiB single file + 132k-entry corpus, paired runs vs `ripgrep 16.0.0`:

| Workload | `crg` | `rg 16.0.0` | Speedup |
|---|---:|---:|---:|
| **100 MiB single file** literal | **6.1 ms** | 7.5 ms | **1.23×** |
| **100 MiB single file** `-n` literal | **7.6 ms** | 15.5 ms | **2.04×** |
| **100 MiB single file** regex | **6.7 ms** | 15.6 ms | **2.33×** |
| Corpus date regex (`\b[0-9]{4}-[0-9]{2}-[0-9]{2}\b`) | **84.3 ms** | 143.0 ms | **1.70×** |
| Corpus regex `'fn\s+[a-z_]+'` | **102.8 ms** | 116.5 ms | **1.13×** |
| Corpus unrestricted `-uu 'fn '` | **114.2 ms** | 175.0 ms | **1.53×** |
| Corpus `--files` (54k files, 16 KiB batched flush) | **15.2 ms** | 33.3 ms | **2.19×** |

## Building

Requires a C23 compiler (Clang 18+ or GCC 14+), CMake 3.25+, Ninja, and optionally `libpcre2-8` (falls back to POSIX regex if absent).

```bash
# Release (Full LTO + native arch)
cmake --preset release && cmake --build --preset release

# Portable release (runtime AVX-512BW/AVX2/SSE2 or SVE2/NEON dispatch)
cmake --preset portable-release && cmake --build --preset portable-release

# Static Alpine musl binary (includes static libpcre2-8.a)
cmake -B build/static -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DCRG_NATIVE_ARCH=OFF -DCRG_STATIC=ON -DCRG_ENABLE_LTO=ON
cmake --build build/static

# Run unit + consolidated 100-test integration suite
ctest --test-dir build/release --output-on-failure

# Sanitizer builds (ASan+UBSan and TSan)
cmake --preset asan && cmake --build --preset asan && ctest --test-dir build/asan --output-on-failure
cmake --preset tsan && cmake --build --preset tsan && ctest --test-dir build/tsan --output-on-failure

# Linux 3-stage Clang IR PGO + Full LTO + LLVM BOLT
./scripts/build-bolt.sh /path/to/large/repo
```

## License

MIT
