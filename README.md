# crg

A parallel, `ripgrep`- and `bgrep`-compatible recursive content searcher written in modern **C23**.

Built on the same zero-dependency, OS-native systems architecture as [`cfd`](https://github.com/jonaienq/cfd) — linking only the system C library (~327 KiB stripped on macOS, ~960 KiB static-pie `musl` on Linux), with low peak RSS and multi-arch SIMD search throughput.

## Highlights

- **Multi-tier SIMD pattern engine + lazy PCRE2 JIT:**
  - **Single literal:** English/code byte-frequency rare-byte pair filter (comparing 2 distinct rarest bytes simultaneously in SIMD) across **x86-64 AVX-512BW / AVX2 / SSE2** (with portable glibc & musl CPUID dispatch), **ARM64 NEON + SVE2** (compile-time & Linux `getauxval(AT_HWCAP2)` runtime dispatch), and **RISC-V RVV 1.0**.
  - **Multi-literal (`foo|bar|baz`, `-e`, `-f`):** Packed 8-bucket SIMD **Teddy** (`vqtbl1q_u8` / `vpshufb`) for 2–64 literals, automatic **Aho-Corasick DFA** for >64 literals.
  - **Regex prefiltering + PCRE2 JIT:** Mandatory multi-byte and rare 1-byte literal extraction jumps straight to candidate lines before invoking lazily `dlopen`'d **PCRE2 JIT** (with per-thread JIT stacks, ASCII-fast SWAR twin, Unicode `PCRE2_UTF | PCRE2_UCP` by default, and POSIX regex fallback).
  - **SIMD newline counting:** Batched vector `\n` popcount runs lazily only between matches, never on non-matching files.
- **Zero-`fstat` small-file I/O + early 8 KiB SIMD binary skip:**
  - Opens files via `openat(dirfd, name, O_RDONLY | O_CLOEXEC)` (plus `O_NOATIME` on Linux) and issues a single reusable 64 KiB page-aligned `read()` — ~95% of source files finish with **zero `fstat()` syscalls**.
  - Rejects large binary files (`.rlib`, `.o`, `.pack`) in the first 8 KiB via SIMD NUL scan **before** calling `fstat()` or `mmap()`, while preserving full ripgrep 64 KiB chunk binary semantics on positive matches.
  - Automatically switches to `mmap` + `MADV_SEQUENTIAL` for files ≥ 256 KiB and bounds persistent per-worker read buffers to 256 KiB.
- **OS-native bulk directory walker & 7-tier ignore engine:**
  - **macOS:** raw `__getdirentries64` into lazy 32→128 KiB page-aligned buffers, `QOS_CLASS_USER_INTERACTIVE`, lock-free `__ulock_wait` parking, and lazy adaptive thread scaling.
  - **Linux:** raw `SYS_getdents64`, `O_NOATIME`, hybrid P-core detection + `sched_setaffinity`, `openat2(RESOLVE_NO_XDEV)` `--one-file-system`, and `SYS_futex` parking.
  - **Ignore & filtering:** zero-speculative-`ENOENT` 7-tier precedence (`-g`/`--iglob` > `.rgignore` > `.ignore` > `.gitignore` > `.git/info/exclude` incl. git worktree `commondir` > global gitignore > `--ignore-file`) + built-in `-t`/`-T`/`--type-add`/`--type-clear`/`-t all` file types.
- **High `ripgrep` / `bgrep` parity:**
  - Passes **297 / 302 (98.3%)** of core official `BurntSushi/ripgrep` 15.1.0 integration tests (including 100% of `binary::*`, `json::*`, `multiline::*`, and `input::*`), plus a consolidated 100-test CTest suite with live `rg`/`bgrep` differential checks.

## Benchmarks

### macOS arm64 (Apple M5 Pro, Clang 23 IR PGO + Full LTO)

Large Rust/C monorepo (90k entries; `-uu` searches 81,933 files / 1.37 GB with exact match parity: `87,838 == 87,838`), paired `hyperfine` runs:

| Workload | `crg` (PGO) | `rg 15.2.0` | `bgrep 0.1.9` |
|---|---:|---:|---:|
| Literal `'async fn'` (`.gitignore`) | **26.3 ms** (8.4 MiB) | 28.4 ms (9.3 MiB) | 26.8 ms (12.0 MiB) |
| Case-insensitive `-i` | **28.7 ms** (10.0 MiB) | 32.4 ms (14.6 MiB) | 29.3 ms (16.1 MiB) |
| Multi-literal Teddy `'TODO\|FIXME\|HACK\|XXX'` | **25.8 ms** (9.0 MiB) | 28.3 ms (9.1 MiB) | 25.4 ms (11.9 MiB) |
| Regex + prefilter `'fn\s+[a-z_]{10,}'` | **26.2 ms** (8.9 MiB) | 33.7 ms (9.5 MiB) | 27.1 ms (12.7 MiB) |
| Unrestricted `-uu 'async fn'` (1.37 GB / 82k files) | **989.4 ms** (13.0 MiB) | 1065.4 ms (15.7 MiB) | 1066.8 ms (19.1 MiB) |
| File discovery `--files` | **5.1 ms** (3.3 MiB) | 9.5 ms (7.9 MiB) | 5.5 ms (6.7 MiB) |
| Stripped binary size (0 non-system dylibs) | **327 KiB** | 6.2 MiB | 3.8 MiB |

### Bare-metal Linux arm64 (Apple M1 Max, 10c hybrid, Arch Linux, btrfs, GCC 16)

132k-entry corpus, paired runs vs `ripgrep 16.0.0`:

| Workload | `crg` | `rg 16.0.0` | Speedup |
|---|---:|---:|---:|
| Literal `'fn '` | **90.5 ms** | 122.6 ms | **1.35×** |
| Case-insensitive `-i return` | **95.0 ms** | 139.0 ms | **1.46×** |
| Multi-literal Teddy `'TODO\|FIXME\|HACK'` | **100.5 ms** | 123.5 ms | **1.23×** |
| Regex `'fn\s+[a-z_]+'` | **89.2 ms** | 104.6 ms | **1.17×** |
| Unrestricted `-uu 'fn '` | **161.7 ms** | 214.8 ms | **1.33×** |
| File discovery `--files` (54k files) | **42.1 ms** | 65.6 ms | **1.56×** |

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
