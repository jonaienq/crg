#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "walk.h"

#include "deque.h"
#include "ignore.h"
#include "search.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#if defined(__APPLE__)
#include <pthread/qos.h>
#include <sys/sysctl.h>
#if defined(CRG_MACOS_BULK_WALK) && CRG_MACOS_BULK_WALK
#include <sys/attr.h>
#include <sys/vnode.h>
#endif
extern ssize_t __getdirentries64(int fd, void *buf, size_t bufsize, off_t *position);
// Private Darwin ulock syscalls (libSystem, stable ABI since macOS 10.12)
constexpr uint32_t CRG_UL_COMPARE_AND_WAIT = 1u;
constexpr uint32_t CRG_ULF_WAKE_ALL = 0x00000100u;
constexpr uint32_t CRG_ULF_NO_ERRNO = 0x01000000u;
extern int __ulock_wait(uint32_t operation, void *addr, uint64_t value, uint32_t timeout);
extern int __ulock_wake(uint32_t operation, void *addr, uint64_t wake_value);
#elif defined(__linux__)
#include <linux/futex.h>
#if defined(__has_include)
#if __has_include(<linux/openat2.h>)
#include <linux/openat2.h>
#define CRG_HAVE_LINUX_OPENAT2_H 1
#else
#define CRG_HAVE_LINUX_OPENAT2_H 0
#endif
#else
#define CRG_HAVE_LINUX_OPENAT2_H 0
#endif
#if CRG_HAVE_LINUX_OPENAT2_H
typedef struct open_how crg_open_how_t;
#define CRG_RESOLVE_NO_XDEV RESOLVE_NO_XDEV
#else
typedef struct {
    uint64_t flags;
    uint64_t mode;
    uint64_t resolve;
} crg_open_how_t;
#define CRG_RESOLVE_NO_XDEV 0x01ULL
#endif
#include <sys/syscall.h>
#if defined(CRG_ENABLE_LINUX_IO_URING) && CRG_ENABLE_LINUX_IO_URING
#if defined(__has_include)
#if __has_include(<linux/io_uring.h>) && defined(__NR_io_uring_setup) &&                           \
    defined(__NR_io_uring_enter) && defined(__NR_io_uring_register)
#include <linux/io_uring.h>
#include <sys/mman.h>
#include <sys/uio.h>
#define CRG_USE_IO_URING 1
#endif
#endif
#endif
#ifndef CRG_USE_IO_URING
#define CRG_USE_IO_URING 0
#endif
struct crg_linux_dirent64 {
    uint64_t d_ino;
    int64_t d_off;
    uint16_t d_reclen;
    uint8_t d_type;
    char d_name[];
};
#endif

constexpr size_t CRG_DIR_BUF_SIZE = 32 * 1024; // 32 KiB page-aligned syscall buffer
#if defined(__APPLE__)
constexpr size_t CRG_DIR_BUF_LARGE = 128 * 1024; // 128 KiB XNU cluster buffer for huge flat dirs
#endif
constexpr size_t CRG_ARENA_BLOCK_SIZE = 16 * 1024;
constexpr int32_t CRG_MAX_PINNED_FDS = 2048;
constexpr uint64_t CRG_BOOST_DELAY_NS = 50ULL * 1000000ULL; // 50 ms adaptive boost threshold

extern crg_ign_decision_t crg_ignore_eval(const crg_ignore_ctx_t *ictx,
                                          const crg_ignore_frame_t *frame,
                                          const char *rel_path, size_t rel_len,
                                          const char *name, size_t name_len, bool is_dir);
extern bool crg_ignore_can_whitelist(const crg_ignore_ctx_t *ictx,
                                     const crg_ignore_frame_t *frame);

CRG_INLINE crg_sort_mode_t effective_sort_mode(const crg_config_t *cfg) {
    if (cfg->sort_mode != CRG_SORT_NONE) {
        return cfg->sort_mode;
    }
    return cfg->sort_path ? CRG_SORT_PATH : CRG_SORT_NONE;
}

static void extract_sort_time(crg_sort_mode_t mode, int dirfd, const char *name,
                              const struct stat *st, bool follow_symlinks, int64_t *sec_out,
                              int64_t *nsec_out) {
    (void)dirfd;
    (void)name;
    (void)follow_symlinks;
    *sec_out = 0;
    *nsec_out = 0;
    if (st == nullptr) {
        return;
    }
#if defined(__APPLE__)
    switch (mode) {
    case CRG_SORT_MODIFIED:
        *sec_out = (int64_t)st->st_mtimespec.tv_sec;
        *nsec_out = (int64_t)st->st_mtimespec.tv_nsec;
        break;
    case CRG_SORT_ACCESSED:
        *sec_out = (int64_t)st->st_atimespec.tv_sec;
        *nsec_out = (int64_t)st->st_atimespec.tv_nsec;
        break;
    case CRG_SORT_CREATED:
        *sec_out = (int64_t)st->st_birthtimespec.tv_sec;
        *nsec_out = (int64_t)st->st_birthtimespec.tv_nsec;
        break;
    default:
        break;
    }
#elif defined(__linux__)
    switch (mode) {
    case CRG_SORT_MODIFIED:
        *sec_out = (int64_t)st->st_mtim.tv_sec;
        *nsec_out = (int64_t)st->st_mtim.tv_nsec;
        break;
    case CRG_SORT_ACCESSED:
        *sec_out = (int64_t)st->st_atim.tv_sec;
        *nsec_out = (int64_t)st->st_atim.tv_nsec;
        break;
    case CRG_SORT_CREATED:
#if defined(STATX_BTIME)
        {
            struct statx stx;
            int flags = follow_symlinks ? 0 : AT_SYMLINK_NOFOLLOW;
            if (statx(dirfd, name, flags, STATX_BTIME, &stx) == 0 &&
                (stx.stx_mask & STATX_BTIME) != 0) {
                *sec_out = (int64_t)stx.stx_btime.tv_sec;
                *nsec_out = (int64_t)stx.stx_btime.tv_nsec;
                break;
            }
        }
#endif
        *sec_out = (int64_t)st->st_ctim.tv_sec;
        *nsec_out = (int64_t)st->st_ctim.tv_nsec;
        break;
    default:
        break;
    }
#else
    switch (mode) {
    case CRG_SORT_MODIFIED:
        *sec_out = (int64_t)st->st_mtime;
        break;
    case CRG_SORT_ACCESSED:
        *sec_out = (int64_t)st->st_atime;
        break;
    case CRG_SORT_CREATED:
        *sec_out = (int64_t)st->st_ctime;
        break;
    default:
        break;
    }
#endif
}

// Refcounted pinned parent directory FD so sibling subdirs open via openat(parent_fd, basename)
typedef struct {
    _Atomic uint32_t refs;
    int fd;
} crg_pinned_fd_t;

// Immutable ancestor chain node for -L symlink cycle detection (arena-allocated)
typedef struct crg_ancestor {
    struct crg_ancestor *parent;
    dev_t dev;
    ino_t ino;
} crg_ancestor_t;

// Directory job pushed onto Chase-Lev deque
typedef struct {
    crg_ignore_ctx_t *ictx;
    crg_ignore_frame_t *ignore_frame;
    crg_ancestor_t *ancestors;
    crg_pinned_fd_t *parent_pin;
    dev_t root_dev;
    dev_t dir_dev;
    ino_t dir_ino;
    uint32_t depth;
    uint32_t rel_offset;
    uint32_t path_len;
    uint32_t child_name_off;
    bool has_dev_ino;
    char path[];
} crg_dir_job_t;

// Per-directory child subdir entry stored in reusable per-worker scratch arrays
typedef struct {
    uint32_t name_off;
    uint32_t name_len;
    dev_t dev;
    ino_t ino;
    bool has_dev_ino;
} crg_sub_entry_t;

// Prescan result for zero-speculative-ENOENT ignore discovery
typedef struct {
    bool has_git;
    bool has_gitignore;
    bool has_ignore;
    bool has_rgignore;
} crg_prescan_t;

// Collected file item for --sort / --sortr
typedef struct {
    const char *path;
    int64_t sort_sec;
    int64_t sort_nsec;
    uint32_t len;
    bool is_explicit;
} crg_collected_file_t;

#if defined(__linux__) && CRG_USE_IO_URING
constexpr uint32_t CRG_URING_BATCH = 16;
constexpr uint32_t CRG_URING_ENTRIES = 64; // >= 3 * CRG_URING_BATCH (power of 2)
constexpr size_t CRG_URING_BUF_SIZE = 65536;

typedef enum : uint8_t {
    CRG_URING_UNINIT = 0,
    CRG_URING_READY = 1,
    CRG_URING_FAILED = 2,
} crg_uring_state_t;

typedef struct {
    uint32_t name_off;
    uint32_t name_len;
    uint32_t path_off;
    uint32_t path_len;
} crg_uring_item_t;

typedef struct {
    crg_uring_state_t state;
    int fd;
    void *sq_ring_ptr;
    size_t sq_ring_sz;
    void *cq_ring_ptr;
    size_t cq_ring_sz;
    struct io_uring_sqe *sqes;
    size_t sqes_sz;
    bool single_mmap;

    _Atomic uint32_t *sq_head;
    _Atomic uint32_t *sq_tail;
    uint32_t *sq_array;
    uint32_t sq_mask;
    uint32_t sq_entries;

    _Atomic uint32_t *cq_head;
    _Atomic uint32_t *cq_tail;
    struct io_uring_cqe *cqes;
    uint32_t cq_mask;

    char *buf_slab; // CRG_URING_BATCH * CRG_URING_BUF_SIZE page-aligned registered slab

    crg_uring_item_t items[CRG_URING_BATCH];
    uint32_t count;
    char *str_buf;
    size_t str_len;
    size_t str_cap;
} crg_uring_t;
#endif

struct crg_walk_ctx;

// Cache-line-aligned per-worker state (zero false sharing across cores)
typedef struct {
    alignas(CRG_CACHE_LINE) struct crg_walk_ctx *ctx;
    uint32_t id;
    uint32_t rng_state;
    uint32_t dirs_scanned;
    bool found_any_local;

    // Lock-free Chase-Lev deque (parallel mode)
    crg_deque_t deque;

    // Per-worker bump arena for -L symlink ancestor nodes & --sort path strings
    crg_arena_t arena;

    // Lazily allocated page-aligned directory read buffers (32 KiB, promoted to 128 KiB on macOS)
    char *dir_buf;
    size_t dir_buf_cap;
    char *dir_buf2;
    size_t dir_buf2_cap;

    // Reusable overflow buffer for huge directories (> 32 KiB)
    char *big_dir_buf;
    size_t big_dir_cap;

    // Reusable mutable path buffer for inline DFS continuation
    char *cur_path;
    size_t cur_path_cap;

    // Reusable scratch buffer for constructing full/rel paths
    char *tmp_path;
    size_t tmp_path_cap;

    // Reusable per-directory child subdir list & name storage
    crg_sub_entry_t *subs;
    size_t subs_cap;
    size_t num_subs;
    char *sub_names;
    size_t sub_names_cap;
    size_t sub_names_len;

    // Serial mode LIFO job stack (no atomics when max_threads == 1)
    crg_dir_job_t **serial_stack;
    size_t serial_len;
    size_t serial_cap;

    // Collected file paths for --sort path
    crg_collected_file_t *collected;
    size_t collected_len;
    size_t collected_cap;

    // Per-worker search state (reusable 64 KiB read_buf, out_buf, batch_out, repl_buf, PCRE2 scratch)
    crg_search_worker_t sw;

#if defined(__linux__) && CRG_USE_IO_URING
    crg_uring_t uring;
#endif
} crg_worker_t;

typedef struct crg_walk_ctx {
    const crg_config_t *cfg;
    const crg_pattern_t *pat;
    crg_output_t *out;
    _Atomic uint8_t *stop_flag;

    crg_ignore_ctx_t **root_ictxs;
    size_t root_ictx_count;

    size_t pat_min_len;
    bool can_skip_short_files;
    bool use_batch_out;
    bool need_prescan;
    bool skip_ignore_checks;
    bool skip_file_allowed;
    int32_t max_pinned_fds;

#if defined(__linux__)
    _Atomic int use_noatime;
    _Atomic int use_openat2;
#if CRG_USE_IO_URING
    _Atomic int uring_disabled;
#endif
    bool linux_hybrid_affinity;
    cpu_set_t linux_pcore_mask;
    cpu_set_t linux_orig_mask;
#endif

    // Thread pool & synchronization (cache-line separated)
    uint32_t base_threads;
    uint32_t max_threads;
    uint64_t start_ns;
    crg_worker_t *workers;
    pthread_t *threads;

    alignas(CRG_CACHE_LINE) _Atomic uint32_t thread_cap;
    _Atomic uint32_t spawned_threads;
    alignas(CRG_CACHE_LINE) _Atomic int64_t active_jobs;
    alignas(CRG_CACHE_LINE) _Atomic int32_t pinned_fds;
    alignas(CRG_CACHE_LINE) _Atomic int done_flag;
    alignas(CRG_CACHE_LINE) _Atomic uint32_t sleeping_count;
    alignas(CRG_CACHE_LINE) _Atomic uint32_t park_seq;

    alignas(CRG_CACHE_LINE) pthread_mutex_t spawn_mu;
} crg_walk_ctx_t;

// -----------------------------------------------------------------------------
// Low-level helpers
// -----------------------------------------------------------------------------

CRG_INLINE void cpu_relax(void) {
#if defined(__aarch64__) || defined(__arm64__)
    __asm__ volatile("yield" ::: "memory");
#elif defined(__x86_64__) || defined(__i386__)
    __asm__ volatile("pause" ::: "memory");
#endif
}

#if defined(__linux__)
CRG_INLINE void futex_wait(_Atomic uint32_t *addr, uint32_t expected) {
    (void)syscall(SYS_futex, (void *)addr, FUTEX_WAIT_PRIVATE, expected, nullptr, nullptr, 0);
}

CRG_INLINE void futex_wake_one(_Atomic uint32_t *addr) {
    (void)syscall(SYS_futex, (void *)addr, FUTEX_WAKE_PRIVATE, 1, nullptr, nullptr, 0);
}

CRG_INLINE void futex_wake_all(_Atomic uint32_t *addr) {
    (void)syscall(SYS_futex, (void *)addr, FUTEX_WAKE_PRIVATE, INT_MAX, nullptr, nullptr, 0);
}

CRG_INLINE uint32_t linux_dirent_namelen(const char *name, uint16_t d_reclen) {
    constexpr size_t name_off = offsetof(struct crg_linux_dirent64, d_name);
    if (CRG_UNLIKELY((size_t)d_reclen <= name_off)) {
        return 0;
    }
    return (uint32_t)strlen(name);
}
#elif defined(__APPLE__)
CRG_INLINE void futex_wait(_Atomic uint32_t *addr, uint32_t expected) {
    (void)__ulock_wait(CRG_UL_COMPARE_AND_WAIT | CRG_ULF_NO_ERRNO, (void *)addr, (uint64_t)expected,
                       0);
}

CRG_INLINE void futex_wake_one(_Atomic uint32_t *addr) {
    (void)__ulock_wake(CRG_UL_COMPARE_AND_WAIT | CRG_ULF_NO_ERRNO, (void *)addr, 0);
}

CRG_INLINE void futex_wake_all(_Atomic uint32_t *addr) {
    (void)__ulock_wake(CRG_UL_COMPARE_AND_WAIT | CRG_ULF_WAKE_ALL | CRG_ULF_NO_ERRNO, (void *)addr,
                       0);
}
#else
CRG_INLINE void futex_wait(_Atomic uint32_t *addr, uint32_t expected) {
    (void)addr;
    (void)expected;
    sched_yield();
}

CRG_INLINE void futex_wake_one(_Atomic uint32_t *addr) {
    (void)addr;
}

CRG_INLINE void futex_wake_all(_Atomic uint32_t *addr) {
    (void)addr;
}
#endif

CRG_INLINE uint64_t monotonic_ns(void) {
    struct timespec ts;
    if (CRG_UNLIKELY(clock_gettime(CLOCK_MONOTONIC, &ts) != 0)) {
        return 0;
    }
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

CRG_INLINE uint32_t xorshift32(uint32_t *state) {
    uint32_t x = *state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    return x;
}

CRG_INLINE bool is_dot_or_dotdot(const char *name, uint32_t len) {
    if (len == 1 && name[0] == '.') {
        return true;
    }
    if (len == 2 && name[0] == '.' && name[1] == '.') {
        return true;
    }
    return false;
}

static int open_dir_fast_ex(crg_walk_ctx_t *ctx, int parent_fd, const char *name, bool nofollow,
                            bool want_no_xdev, bool *xdev_checked_out, bool *xdev_skipped_out) {
    *xdev_checked_out = false;
    *xdev_skipped_out = false;
    int flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC;
    if (nofollow) {
        flags |= O_NOFOLLOW;
    }
#if defined(__linux__) && defined(__NR_openat2)
    if (CRG_UNLIKELY(want_no_xdev) && parent_fd != AT_FDCWD &&
        atomic_load_explicit(&ctx->use_openat2, memory_order_relaxed) != 0) {
        crg_open_how_t how;
        memset(&how, 0, sizeof(how));
        how.resolve = CRG_RESOLVE_NO_XDEV;
#if defined(O_NOATIME)
        if (atomic_load_explicit(&ctx->use_noatime, memory_order_relaxed) != 0) {
            how.flags = (uint64_t)(unsigned int)(flags | O_NOATIME);
            long ret = syscall(__NR_openat2, parent_fd, name, &how, sizeof(how));
            if (ret >= 0) {
                *xdev_checked_out = true;
                return (int)ret;
            }
            if (errno == EXDEV) {
                *xdev_skipped_out = true;
                return -1;
            }
            if (errno == EPERM) {
                atomic_store_explicit(&ctx->use_noatime, 0, memory_order_relaxed);
            } else if (errno == ENOSYS || errno == EINVAL) {
                atomic_store_explicit(&ctx->use_openat2, 0, memory_order_relaxed);
                goto fallback_openat;
            } else {
                return -1;
            }
        }
#endif
        how.flags = (uint64_t)(unsigned int)flags;
        long ret = syscall(__NR_openat2, parent_fd, name, &how, sizeof(how));
        if (ret >= 0) {
            *xdev_checked_out = true;
            return (int)ret;
        }
        if (errno == EXDEV) {
            *xdev_skipped_out = true;
            return -1;
        }
        if (errno == ENOSYS || errno == EPERM || errno == EINVAL) {
            atomic_store_explicit(&ctx->use_openat2, 0, memory_order_relaxed);
            goto fallback_openat;
        }
        return -1;
    }
fallback_openat:
#else
    (void)want_no_xdev;
#endif
#if defined(__linux__) && defined(O_NOATIME)
    if (atomic_load_explicit(&ctx->use_noatime, memory_order_relaxed) != 0) {
        int fd = openat(parent_fd, name, flags | O_NOATIME);
        if (fd >= 0) {
            return fd;
        }
        if (errno != EPERM) {
            return -1;
        }
        atomic_store_explicit(&ctx->use_noatime, 0, memory_order_relaxed);
    }
#else
    (void)ctx;
#endif
    return openat(parent_fd, name, flags);
}

CRG_INLINE int open_dir_fast(crg_walk_ctx_t *ctx, int parent_fd, const char *name, bool nofollow) {
    bool dummy_checked = false;
    bool dummy_skipped = false;
    return open_dir_fast_ex(ctx, parent_fd, name, nofollow, false, &dummy_checked, &dummy_skipped);
}

static bool ensure_buf(char **buf, size_t *cap, size_t need) {
    if (CRG_LIKELY(need <= *cap)) {
        return true;
    }
    size_t ncap = *cap ? *cap * 2 : 1024;
    while (ncap < need) {
        if (ckd_mul(&ncap, ncap, (size_t)2)) {
            ncap = need;
            break;
        }
    }
    char *nb = (char *)realloc(*buf, ncap);
    if (CRG_UNLIKELY(nb == nullptr)) {
        return false;
    }
    *buf = nb;
    *cap = ncap;
    return true;
}

CRG_COLD static bool alloc_dir_buf_slow(char **buf_slot, size_t *cap_slot) {
    void *ptr = nullptr;
    if (posix_memalign(&ptr, CRG_PAGE_SIZE, CRG_DIR_BUF_SIZE) != 0 || ptr == nullptr) {
        return false;
    }
    *buf_slot = (char *)ptr;
    *cap_slot = CRG_DIR_BUF_SIZE;
    return true;
}

CRG_INLINE bool ensure_dir_buf(char **buf_slot, size_t *cap_slot) {
    if (CRG_LIKELY(*buf_slot != nullptr)) {
        return true;
    }
    return alloc_dir_buf_slow(buf_slot, cap_slot);
}

#if defined(__APPLE__)
CRG_COLD static void promote_dir_buf_slow(char **buf_slot, size_t *cap_slot) {
    if (*cap_slot >= CRG_DIR_BUF_LARGE) {
        return;
    }
    void *ptr = nullptr;
    if (posix_memalign(&ptr, CRG_PAGE_SIZE, CRG_DIR_BUF_LARGE) == 0 && ptr != nullptr) {
        free(*buf_slot);
        *buf_slot = (char *)ptr;
        *cap_slot = CRG_DIR_BUF_LARGE;
    }
}

CRG_INLINE void maybe_promote_dir_buf(char **buf_slot, size_t *cap_slot) {
    if (CRG_UNLIKELY(*cap_slot < CRG_DIR_BUF_LARGE)) {
        promote_dir_buf_slow(buf_slot, cap_slot);
    }
}
#endif

CRG_INLINE void pin_unref(crg_walk_ctx_t *ctx, crg_pinned_fd_t *pin) {
    if (pin == nullptr) {
        return;
    }
    if (ctx->max_threads == 1) {
        uint32_t cur = atomic_load_explicit(&pin->refs, memory_order_relaxed);
        if (cur == 1) {
            close(pin->fd);
            free(pin);
            int32_t cur_pins = atomic_load_explicit(&ctx->pinned_fds, memory_order_relaxed);
            atomic_store_explicit(&ctx->pinned_fds, cur_pins - 1, memory_order_relaxed);
        } else {
            atomic_store_explicit(&pin->refs, cur - 1, memory_order_relaxed);
        }
        return;
    }
    if (atomic_fetch_sub_explicit(&pin->refs, 1, memory_order_acq_rel) == 1) {
        close(pin->fd);
        free(pin);
        atomic_fetch_sub_explicit(&ctx->pinned_fds, 1, memory_order_relaxed);
    }
}

CRG_COLD static bool worker_push_sub_grow(crg_worker_t *w, uint32_t nlen) {
    if (w->num_subs == w->subs_cap) {
        size_t ncap = w->subs_cap ? w->subs_cap * 2 : 64;
        crg_sub_entry_t *ns = (crg_sub_entry_t *)realloc(w->subs, ncap * sizeof(crg_sub_entry_t));
        if (CRG_UNLIKELY(ns == nullptr)) {
            return false;
        }
        w->subs = ns;
        w->subs_cap = ncap;
    }
    return ensure_buf(&w->sub_names, &w->sub_names_cap, w->sub_names_len + (size_t)nlen + 1u);
}

CRG_INLINE bool worker_push_sub(crg_worker_t *w, const char *name, uint32_t nlen, bool has_dev_ino,
                                dev_t dev, ino_t ino) {
    if (CRG_UNLIKELY(w->num_subs == w->subs_cap ||
                     w->sub_names_len + (size_t)nlen + 1u > w->sub_names_cap)) {
        if (!worker_push_sub_grow(w, nlen)) {
            return false;
        }
    }
    uint32_t off = (uint32_t)w->sub_names_len;
    memcpy(w->sub_names + off, name, nlen);
    w->sub_names[off + nlen] = '\0';
    w->sub_names_len += (size_t)nlen + 1;

    crg_sub_entry_t *e = &w->subs[w->num_subs++];
    e->name_off = off;
    e->name_len = nlen;
    e->dev = dev;
    e->ino = ino;
    e->has_dev_ino = has_dev_ino;
    return true;
}

static bool worker_collect_file(crg_worker_t *w, const char *path, size_t len, bool is_explicit,
                                int64_t sort_sec, int64_t sort_nsec) {
    if (CRG_UNLIKELY(w->collected_len == w->collected_cap)) {
        size_t ncap = w->collected_cap ? w->collected_cap * 2 : 256;
        crg_collected_file_t *na =
            (crg_collected_file_t *)realloc(w->collected, ncap * sizeof(crg_collected_file_t));
        if (CRG_UNLIKELY(na == nullptr)) {
            return false;
        }
        w->collected = na;
        w->collected_cap = ncap;
    }
    char *dup = crg_arena_strndup(&w->arena, path, len);
    if (CRG_UNLIKELY(dup == nullptr)) {
        return false;
    }
    w->collected[w->collected_len++] = (crg_collected_file_t){
        .path = dup,
        .sort_sec = sort_sec,
        .sort_nsec = sort_nsec,
        .len = (uint32_t)len,
        .is_explicit = is_explicit,
    };
    return true;
}

static crg_dir_job_t *alloc_dir_job(crg_ignore_ctx_t *ictx, const char *prefix, uint32_t prefix_len,
                                    const char *child, uint32_t child_len, uint32_t rel_offset,
                                    uint32_t depth, crg_ignore_frame_t *frame, dev_t root_dev,
                                    crg_ancestor_t *ancestors, crg_pinned_fd_t *parent_pin,
                                    bool has_dev_ino, dev_t dev, ino_t ino) {
    bool need_sep = (prefix_len > 0 && child_len > 0 && prefix[prefix_len - 1] != '/');
    uint32_t child_off = prefix_len + (need_sep ? 1u : 0u);
    uint32_t plen = child_off + child_len;
    size_t sz = sizeof(crg_dir_job_t) + (size_t)plen + 1u;
    crg_dir_job_t *job = (crg_dir_job_t *)malloc(sz);
    if (CRG_UNLIKELY(job == nullptr)) {
        return nullptr;
    }
    job->ictx = ictx;
    job->ignore_frame = frame;
    job->ancestors = ancestors;
    job->parent_pin = parent_pin;
    job->root_dev = root_dev;
    job->dir_dev = dev;
    job->dir_ino = ino;
    job->depth = depth;
    job->rel_offset = rel_offset;
    job->path_len = plen;
    job->child_name_off = child_off;
    job->has_dev_ino = has_dev_ino;

    char *p = job->path;
    if (prefix_len > 0) {
        memcpy(p, prefix, prefix_len);
        p += prefix_len;
        if (need_sep) {
            *p++ = '/';
        }
    }
    if (child_len > 0) {
        memcpy(p, child, child_len);
        p += child_len;
    }
    *p = '\0';
    return job;
}

static bool has_ancestor_loop(const crg_ancestor_t *anc, dev_t dev, ino_t ino) {
    for (const crg_ancestor_t *a = anc; a != nullptr; a = a->parent) {
        if (a->dev == dev && a->ino == ino) {
            return true;
        }
    }
    return false;
}

// -----------------------------------------------------------------------------
// Ignore prescan & entry dispatch
// -----------------------------------------------------------------------------

CRG_INLINE void prescan_check_name(const char *name, uint32_t nlen, crg_prescan_t *ps) {
    if (nlen >= 4 && name[0] == '.') {
        if (nlen == 4 && memcmp(name, ".git", 4) == 0) {
            ps->has_git = true;
        } else if (nlen == 10 && memcmp(name, ".gitignore", 10) == 0) {
            ps->has_gitignore = true;
        } else if (nlen == 7 && memcmp(name, ".ignore", 7) == 0) {
            ps->has_ignore = true;
        } else if (nlen == 9 && memcmp(name, ".rgignore", 9) == 0) {
            ps->has_rgignore = true;
        }
    }
}

static void apply_prescan_ignore_frame(const crg_walk_ctx_t *ctx, crg_ignore_ctx_t *ictx,
                                       int dirfd, const char *dir_path, uint32_t dir_path_len,
                                       uint32_t rel_offset, const crg_prescan_t *ps,
                                       crg_ignore_frame_t **frame_io) {
    if (ictx == nullptr ||
        !(ps->has_git || ps->has_gitignore || ps->has_ignore || ps->has_rgignore)) {
        return;
    }
    const crg_config_t *cfg = ctx->cfg;
    int rg_fd = (ps->has_rgignore && !cfg->no_ignore_dot)
                    ? openat(dirfd, ".rgignore", O_RDONLY | O_CLOEXEC)
                    : -1;
    int ign_fd = (ps->has_ignore && !cfg->no_ignore_dot)
                     ? openat(dirfd, ".ignore", O_RDONLY | O_CLOEXEC)
                     : -1;
    int git_fd = (ps->has_gitignore && !cfg->no_ignore_vcs)
                     ? openat(dirfd, ".gitignore", O_RDONLY | O_CLOEXEC)
                     : -1;

    const char *rel_path = (dir_path_len > rel_offset) ? (dir_path + rel_offset) : "";
    size_t rel_len = (dir_path_len > rel_offset) ? (size_t)(dir_path_len - rel_offset) : 0;

    crg_ignore_frame_t *nf = crg_ignore_push_dir(ictx, *frame_io, rel_path, rel_len, rg_fd, ign_fd,
                                                 git_fd, ps->has_git);
    if (nf != nullptr && nf != *frame_io) {
        if (*frame_io != nullptr) {
            crg_ignore_frame_release(*frame_io);
        }
        *frame_io = nf;
    }
}

CRG_INLINE void build_full_path(crg_worker_t *w, const char *dir_path, uint32_t dir_path_len,
                                const char *name, uint32_t nlen, const char **out_path,
                                size_t *out_len) {
    if (dir_path_len == 0) {
        *out_path = name;
        *out_len = nlen;
        return;
    }
    bool need_sep = (dir_path[dir_path_len - 1] != '/');
    size_t total = (size_t)dir_path_len + (size_t)(need_sep ? 1u : 0u) + (size_t)nlen;
    if (CRG_UNLIKELY(!ensure_buf(&w->tmp_path, &w->tmp_path_cap, total + 1u))) {
        *out_path = name;
        *out_len = nlen;
        return;
    }
    char *p = w->tmp_path;
    memcpy(p, dir_path, dir_path_len);
    p += dir_path_len;
    if (need_sep) {
        *p++ = '/';
    }
    memcpy(p, name, nlen);
    p[nlen] = '\0';
    *out_path = w->tmp_path;
    *out_len = total;
}

#if defined(__linux__) && CRG_USE_IO_URING
static void uring_destroy(crg_uring_t *u) {
    if (u->sqes != nullptr) {
        munmap(u->sqes, u->sqes_sz);
        u->sqes = nullptr;
    }
    if (u->cq_ring_ptr != nullptr && !u->single_mmap) {
        munmap(u->cq_ring_ptr, u->cq_ring_sz);
        u->cq_ring_ptr = nullptr;
    }
    if (u->sq_ring_ptr != nullptr) {
        munmap(u->sq_ring_ptr, u->sq_ring_sz);
        u->sq_ring_ptr = nullptr;
        u->cq_ring_ptr = nullptr;
    }
    if (u->fd >= 0) {
        close(u->fd);
        u->fd = -1;
    }
    free(u->buf_slab);
    u->buf_slab = nullptr;
    free(u->str_buf);
    u->str_buf = nullptr;
    u->str_len = 0;
    u->str_cap = 0;
    u->count = 0;
}

CRG_COLD static bool uring_try_init(crg_walk_ctx_t *ctx, crg_uring_t *u) {
    if (atomic_load_explicit(&ctx->uring_disabled, memory_order_relaxed) != 0) {
        u->state = CRG_URING_FAILED;
        return false;
    }

    u->fd = -1;
    struct io_uring_params params;
    memset(&params, 0, sizeof(params));
    uint32_t setup_flags = 0;
#ifdef IORING_SETUP_SINGLE_ISSUER
    setup_flags |= IORING_SETUP_SINGLE_ISSUER;
#endif
#ifdef IORING_SETUP_DEFER_TASKRUN
    setup_flags |= IORING_SETUP_DEFER_TASKRUN;
#endif
    params.flags = setup_flags;

    long rfd = syscall(__NR_io_uring_setup, CRG_URING_ENTRIES, &params);
    if (rfd < 0 && errno == EINVAL && setup_flags != 0) {
        memset(&params, 0, sizeof(params));
        rfd = syscall(__NR_io_uring_setup, CRG_URING_ENTRIES, &params);
    }
    if (rfd < 0) {
        if (errno == ENOSYS || errno == EPERM || errno == EACCES) {
            atomic_store_explicit(&ctx->uring_disabled, 1, memory_order_relaxed);
        }
        u->state = CRG_URING_FAILED;
        return false;
    }
    u->fd = (int)rfd;

    size_t sring_sz = (size_t)params.sq_off.array + (size_t)params.sq_entries * sizeof(uint32_t);
    size_t cring_sz =
        (size_t)params.cq_off.cqes + (size_t)params.cq_entries * sizeof(struct io_uring_cqe);
    u->single_mmap = (params.features & IORING_FEAT_SINGLE_MMAP) != 0;
    if (u->single_mmap && cring_sz > sring_sz) {
        sring_sz = cring_sz;
    }

    void *sq_ptr = mmap(nullptr, sring_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, u->fd,
                        IORING_OFF_SQ_RING);
    if (sq_ptr == MAP_FAILED) {
        uring_destroy(u);
        u->state = CRG_URING_FAILED;
        return false;
    }
    u->sq_ring_ptr = sq_ptr;
    u->sq_ring_sz = sring_sz;

    if (u->single_mmap) {
        u->cq_ring_ptr = sq_ptr;
        u->cq_ring_sz = sring_sz;
    } else {
        void *cq_ptr = mmap(nullptr, cring_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE,
                            u->fd, IORING_OFF_CQ_RING);
        if (cq_ptr == MAP_FAILED) {
            uring_destroy(u);
            u->state = CRG_URING_FAILED;
            return false;
        }
        u->cq_ring_ptr = cq_ptr;
        u->cq_ring_sz = cring_sz;
    }

    size_t sqes_sz = (size_t)params.sq_entries * sizeof(struct io_uring_sqe);
    void *sqes_ptr = mmap(nullptr, sqes_sz, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE,
                          u->fd, IORING_OFF_SQES);
    if (sqes_ptr == MAP_FAILED) {
        uring_destroy(u);
        u->state = CRG_URING_FAILED;
        return false;
    }
    u->sqes = (struct io_uring_sqe *)sqes_ptr;
    u->sqes_sz = sqes_sz;

    char *sq_base = (char *)u->sq_ring_ptr;
    char *cq_base = (char *)u->cq_ring_ptr;
    u->sq_head = (_Atomic uint32_t *)(sq_base + params.sq_off.head);
    u->sq_tail = (_Atomic uint32_t *)(sq_base + params.sq_off.tail);
    u->sq_array = (uint32_t *)(sq_base + params.sq_off.array);
    u->sq_mask = *(uint32_t *)(sq_base + params.sq_off.ring_mask);
    u->sq_entries = params.sq_entries;

    u->cq_head = (_Atomic uint32_t *)(cq_base + params.cq_off.head);
    u->cq_tail = (_Atomic uint32_t *)(cq_base + params.cq_off.tail);
    u->cqes = (struct io_uring_cqe *)(cq_base + params.cq_off.cqes);
    u->cq_mask = *(uint32_t *)(cq_base + params.cq_off.ring_mask);

    for (uint32_t i = 0; i < u->sq_entries; ++i) {
        u->sq_array[i] = i;
    }

    // Register 16 x 64 KiB page-aligned buffers
    void *slab = nullptr;
    if (posix_memalign(&slab, CRG_PAGE_SIZE, (size_t)CRG_URING_BATCH * CRG_URING_BUF_SIZE) != 0 ||
        slab == nullptr) {
        uring_destroy(u);
        u->state = CRG_URING_FAILED;
        return false;
    }
    u->buf_slab = (char *)slab;

    struct iovec iovs[CRG_URING_BATCH];
    for (uint32_t i = 0; i < CRG_URING_BATCH; ++i) {
        iovs[i].iov_base = u->buf_slab + (size_t)i * CRG_URING_BUF_SIZE;
        iovs[i].iov_len = CRG_URING_BUF_SIZE;
    }
    if (syscall(__NR_io_uring_register, u->fd, IORING_REGISTER_BUFFERS, iovs, CRG_URING_BATCH) !=
        0) {
        uring_destroy(u);
        u->state = CRG_URING_FAILED;
        return false;
    }

    // Register 16 sparse fixed file slots (fallback to IORING_REGISTER_FILES with -1s)
    bool files_ok = false;
#if defined(IORING_REGISTER_FILES_SPARSE) && defined(IORING_RSRC_REGISTER_SPARSE)
    {
        struct io_uring_rsrc_register reg;
        memset(&reg, 0, sizeof(reg));
        reg.nr = CRG_URING_BATCH;
        reg.flags = IORING_RSRC_REGISTER_SPARSE;
        if (syscall(__NR_io_uring_register, u->fd, IORING_REGISTER_FILES_SPARSE, &reg,
                    sizeof(reg)) == 0) {
            files_ok = true;
        }
    }
#endif
    if (!files_ok) {
        int empty_fds[CRG_URING_BATCH];
        for (uint32_t i = 0; i < CRG_URING_BATCH; ++i) {
            empty_fds[i] = -1;
        }
        if (syscall(__NR_io_uring_register, u->fd, IORING_REGISTER_FILES, empty_fds,
                    CRG_URING_BATCH) == 0) {
            files_ok = true;
        }
    }
    if (!files_ok) {
        uring_destroy(u);
        u->state = CRG_URING_FAILED;
        return false;
    }

    u->state = CRG_URING_READY;
    return true;
}

static void uring_flush_batch(crg_walk_ctx_t *ctx, crg_worker_t *w, int dirfd) {
    crg_uring_t *u = &w->uring;
    uint32_t batch = u->count;
    if (batch == 0) {
        return;
    }

    const crg_config_t *cfg = ctx->cfg;
    if (CRG_UNLIKELY(!cfg->stats &&
                     atomic_load_explicit(ctx->stop_flag, memory_order_relaxed) != 0)) {
        u->count = 0;
        u->str_len = 0;
        return;
    }

    uint32_t tail = atomic_load_explicit(u->sq_tail, memory_order_relaxed);
    for (uint32_t i = 0; i < batch; ++i) {
        const char *name = u->str_buf + u->items[i].name_off;
        uint32_t slot = i;

        // SQE 0: OPENAT into fixed file slot (slot + 1)
        struct io_uring_sqe *s0 = &u->sqes[tail & u->sq_mask];
        memset(s0, 0, sizeof(*s0));
        s0->opcode = IORING_OP_OPENAT;
        s0->flags = IOSQE_IO_LINK;
        s0->fd = dirfd;
        s0->addr = (uint64_t)(uintptr_t)name;
        s0->open_flags = (uint32_t)(O_RDONLY | O_CLOEXEC);
        s0->file_index = slot + 1u;
        s0->user_data = ((uint64_t)i << 2) | 0ULL;
        u->sq_array[tail & u->sq_mask] = tail & u->sq_mask;
        tail++;

        // SQE 1: READ_FIXED from fixed file slot into registered buffer i (hardlink to CLOSE)
        struct io_uring_sqe *s1 = &u->sqes[tail & u->sq_mask];
        memset(s1, 0, sizeof(*s1));
        s1->opcode = IORING_OP_READ_FIXED;
        s1->flags = IOSQE_FIXED_FILE | IOSQE_IO_HARDLINK;
        s1->fd = (int32_t)slot;
        s1->addr = (uint64_t)(uintptr_t)(u->buf_slab + (size_t)i * CRG_URING_BUF_SIZE);
        s1->len = (uint32_t)CRG_URING_BUF_SIZE;
        s1->off = 0;
        s1->buf_index = (uint16_t)i;
        s1->user_data = ((uint64_t)i << 2) | 1ULL;
        u->sq_array[tail & u->sq_mask] = tail & u->sq_mask;
        tail++;

        // SQE 2: CLOSE fixed file slot (slot + 1)
        struct io_uring_sqe *s2 = &u->sqes[tail & u->sq_mask];
        memset(s2, 0, sizeof(*s2));
        s2->opcode = IORING_OP_CLOSE;
        s2->flags = 0;
        s2->fd = 0;
        s2->file_index = slot + 1u;
        s2->user_data = ((uint64_t)i << 2) | 2ULL;
        u->sq_array[tail & u->sq_mask] = tail & u->sq_mask;
        tail++;
    }

    atomic_store_explicit(u->sq_tail, tail, memory_order_release);

    uint32_t total_ops = batch * 3u;
    uint32_t pending_submit = total_ops;
    uint32_t completed = 0;
    int32_t open_res[CRG_URING_BATCH];
    int32_t read_res[CRG_URING_BATCH];
    for (uint32_t i = 0; i < batch; ++i) {
        open_res[i] = -EIO;
        read_res[i] = -EIO;
    }

    bool ring_broken = false;
    while (completed < total_ops) {
        uint32_t need = total_ops - completed;
        long ret = syscall(__NR_io_uring_enter, (unsigned int)u->fd, pending_submit, need,
                           (unsigned int)IORING_ENTER_GETEVENTS, (const void *)nullptr, (size_t)0);
        if (ret < 0) {
            if (errno == EINTR) {
                continue;
            }
            ring_broken = true;
            break;
        }
        if ((uint32_t)ret >= pending_submit) {
            pending_submit = 0;
        } else {
            pending_submit -= (uint32_t)ret;
        }

        uint32_t cq_head = atomic_load_explicit(u->cq_head, memory_order_relaxed);
        uint32_t cq_tail = atomic_load_explicit(u->cq_tail, memory_order_acquire);
        while (cq_head != cq_tail) {
            const struct io_uring_cqe *cqe = &u->cqes[cq_head & u->cq_mask];
            uint64_t ud = cqe->user_data;
            uint32_t idx = (uint32_t)(ud >> 2);
            uint32_t stage = (uint32_t)(ud & 3u);
            if (idx < batch) {
                if (stage == 0u) {
                    open_res[idx] = cqe->res;
                } else if (stage == 1u) {
                    read_res[idx] = cqe->res;
                }
            }
            cq_head++;
            completed++;
        }
        atomic_store_explicit(u->cq_head, cq_head, memory_order_release);
    }

    _Atomic uint8_t local_stop = 0;
    _Atomic uint8_t *sf = cfg->stats ? &local_stop : ctx->stop_flag;

    if (CRG_UNLIKELY(ring_broken)) {
        for (uint32_t i = 0; i < batch; ++i) {
            if (CRG_UNLIKELY(atomic_load_explicit(sf, memory_order_relaxed) != 0)) {
                break;
            }
            const char *name = u->str_buf + u->items[i].name_off;
            const char *full_path = u->str_buf + u->items[i].path_off;
            crg_search_file_at(cfg, ctx->pat, ctx->out, &w->sw, dirfd, name, full_path,
                               u->items[i].path_len, false, sf);
        }
        uring_destroy(u);
        u->state = CRG_URING_FAILED;
        return;
    }

    for (uint32_t i = 0; i < batch; ++i) {
        if (CRG_UNLIKELY(atomic_load_explicit(sf, memory_order_relaxed) != 0)) {
            break;
        }
        const char *full_path = u->str_buf + u->items[i].path_off;
        size_t full_len = u->items[i].path_len;
        if (CRG_LIKELY(open_res[i] == 0 && read_res[i] >= 0 &&
                       (size_t)read_res[i] < CRG_URING_BUF_SIZE)) {
            const char *fbuf = u->buf_slab + (size_t)i * CRG_URING_BUF_SIZE;
            crg_search_buffer(cfg, ctx->pat, ctx->out, &w->sw, fbuf, (size_t)read_res[i],
                              full_path, full_len, false, sf);
        } else {
            const char *name = u->str_buf + u->items[i].name_off;
            crg_search_file_at(cfg, ctx->pat, ctx->out, &w->sw, dirfd, name, full_path, full_len,
                               false, sf);
        }
    }

    u->count = 0;
    u->str_len = 0;
}

static bool uring_enqueue_file(crg_walk_ctx_t *ctx, crg_worker_t *w, int dirfd, const char *name,
                               uint32_t nlen, const char *full_path, size_t full_len) {
    crg_uring_t *u = &w->uring;
    if (CRG_UNLIKELY(u->state == CRG_URING_UNINIT)) {
        if (!uring_try_init(ctx, u)) {
            return false;
        }
    }
    if (CRG_UNLIKELY(u->state != CRG_URING_READY)) {
        return false;
    }

    size_t need = u->str_len + (size_t)nlen + 1u + full_len + 1u;
    if (CRG_UNLIKELY(!ensure_buf(&u->str_buf, &u->str_cap, need))) {
        return false;
    }

    uint32_t name_off = (uint32_t)u->str_len;
    memcpy(u->str_buf + name_off, name, nlen);
    u->str_buf[name_off + nlen] = '\0';
    u->str_len += (size_t)nlen + 1u;

    uint32_t path_off = (uint32_t)u->str_len;
    memcpy(u->str_buf + path_off, full_path, full_len);
    u->str_buf[path_off + full_len] = '\0';
    u->str_len += full_len + 1u;

    u->items[u->count++] = (crg_uring_item_t){
        .name_off = name_off,
        .name_len = nlen,
        .path_off = path_off,
        .path_len = (uint32_t)full_len,
    };

    if (u->count == CRG_URING_BATCH) {
        uring_flush_batch(ctx, w, dirfd);
    }
    return true;
}
#endif

static void handle_entry_ex(crg_walk_ctx_t *ctx, crg_worker_t *w, int dirfd,
                            crg_ignore_ctx_t *ictx, const crg_ignore_frame_t *frame,
                            const char *dir_path, uint32_t dir_path_len, uint32_t rel_offset,
                            bool can_visit_files, bool can_descend, const char *name, uint32_t nlen,
                            unsigned char d_type, bool has_known_size, uint64_t known_size) {
    if (CRG_UNLIKELY(nlen == 0 || is_dot_or_dotdot(name, nlen))) {
        return;
    }
    const crg_config_t *cfg = ctx->cfg;
    bool is_hidden = (!cfg->hidden && name[0] == '.');
    if (is_hidden &&
        (ctx->skip_ignore_checks || ictx == nullptr || !crg_ignore_can_whitelist(ictx, frame))) {
        return;
    }

    bool is_dir = false;
    bool is_file = false;
    bool has_dev_ino = false;
    bool have_stat = false;
    struct stat entry_st;
    dev_t dev = 0;
    ino_t ino = 0;

    if (CRG_LIKELY(d_type == DT_REG)) {
        is_file = true;
    } else if (d_type == DT_DIR) {
        is_dir = true;
    } else if (d_type == DT_LNK) {
        if (!cfg->follow_symlinks) {
            return;
        }
        if (fstatat(dirfd, name, &entry_st, 0) != 0) {
            if (!cfg->no_messages && cfg->show_errors) {
                const char *fp = nullptr;
                size_t fplen = 0;
                build_full_path(w, dir_path, dir_path_len, name, nlen, &fp, &fplen);
                fprintf(stderr, "crg: %s: %s\n", fp, strerror(errno));
            }
            return;
        }
        have_stat = true;
        if (S_ISREG(entry_st.st_mode)) {
            is_file = true;
        } else if (S_ISDIR(entry_st.st_mode)) {
            is_dir = true;
            has_dev_ino = true;
            dev = entry_st.st_dev;
            ino = entry_st.st_ino;
        } else {
            return;
        }
    } else if (CRG_UNLIKELY(d_type == DT_UNKNOWN)) {
        int flag = cfg->follow_symlinks ? 0 : AT_SYMLINK_NOFOLLOW;
        if (fstatat(dirfd, name, &entry_st, flag) != 0) {
            return;
        }
        have_stat = true;
        if (S_ISREG(entry_st.st_mode)) {
            is_file = true;
        } else if (S_ISDIR(entry_st.st_mode)) {
            is_dir = true;
            has_dev_ino = true;
            dev = entry_st.st_dev;
            ino = entry_st.st_ino;
        } else {
            return;
        }
    } else {
        return;
    }

    if (is_dir) {
        if (!can_descend) {
            return;
        }
        if (!ctx->skip_ignore_checks && ictx != nullptr) {
            const char *rel_path = name;
            size_t rel_len = nlen;
            if (dir_path_len > rel_offset && crg_ignore_needs_rel_path(ictx, frame)) {
                const char *fp = nullptr;
                size_t fplen = 0;
                build_full_path(w, dir_path, dir_path_len, name, nlen, &fp, &fplen);
                rel_path = fp + rel_offset;
                rel_len = fplen - rel_offset;
            }
            crg_ign_decision_t dec =
                crg_ignore_eval(ictx, frame, rel_path, rel_len, name, nlen, true);
            if (dec == CRG_IGN_IGNORED || (is_hidden && dec != CRG_IGN_WHITELISTED)) {
                return;
            }
        } else if (is_hidden) {
            return;
        }
        (void)worker_push_sub(w, name, nlen, has_dev_ino, dev, ino);
        return;
    }

    if (!is_file || !can_visit_files) {
        return;
    }

    if (!has_known_size && have_stat && entry_st.st_size >= 0) {
        has_known_size = true;
        known_size = (uint64_t)entry_st.st_size;
    }

    // Zero-syscall pre-open file-size pruning (APFS getattrlistbulk / symlink stat)
    if (has_known_size) {
        if (cfg->max_filesize > 0 && known_size > cfg->max_filesize) {
            return;
        }
        if (ctx->can_skip_short_files && known_size < ctx->pat_min_len) {
            return;
        }
    }

    const char *full_path = nullptr;
    size_t full_len = 0;
    build_full_path(w, dir_path, dir_path_len, name, nlen, &full_path, &full_len);
    const char *rel_path = (full_len >= rel_offset) ? (full_path + rel_offset) : name;
    size_t rel_len = (full_len >= rel_offset) ? (full_len - rel_offset) : nlen;

    if (!ctx->skip_ignore_checks && ictx != nullptr) {
        crg_ign_decision_t dec =
            crg_ignore_eval(ictx, frame, rel_path, rel_len, name, nlen, false);
        if (dec == CRG_IGN_IGNORED || (is_hidden && dec != CRG_IGN_WHITELISTED)) {
            return;
        }
    } else if (is_hidden) {
        return;
    }

    if (!ctx->skip_file_allowed && ictx != nullptr) {
        if (!crg_ignore_file_allowed(ictx, rel_path, rel_len, name, nlen)) {
            return;
        }
    }

    crg_sort_mode_t smode = effective_sort_mode(cfg);
    bool do_sort = (smode != CRG_SORT_NONE);
    bool need_time_stat =
        (smode == CRG_SORT_MODIFIED || smode == CRG_SORT_ACCESSED || smode == CRG_SORT_CREATED);
    bool need_size_stat = (!has_known_size && cfg->max_filesize > 0 && (cfg->list_files || do_sort));

    if (CRG_UNLIKELY(need_time_stat || need_size_stat)) {
        if (!have_stat) {
            int flag = cfg->follow_symlinks ? 0 : AT_SYMLINK_NOFOLLOW;
            if (fstatat(dirfd, name, &entry_st, flag) == 0) {
                have_stat = true;
            }
        }
        if (need_size_stat && have_stat && entry_st.st_size >= 0 &&
            (uint64_t)entry_st.st_size > cfg->max_filesize) {
            return;
        }
    }

    if (CRG_UNLIKELY(do_sort)) {
        int64_t sort_sec = 0;
        int64_t sort_nsec = 0;
        if (need_time_stat && have_stat) {
            extract_sort_time(smode, dirfd, name, &entry_st, cfg->follow_symlinks, &sort_sec,
                              &sort_nsec);
        }
        (void)worker_collect_file(w, full_path, full_len, false, sort_sec, sort_nsec);
        return;
    }

    if (CRG_UNLIKELY(cfg->list_files)) {
        if (CRG_UNLIKELY(!w->found_any_local)) {
            w->found_any_local = true;
            atomic_store_explicit(&ctx->out->found_any, 1, memory_order_relaxed);
        }
        if (CRG_UNLIKELY(cfg->quiet)) {
            if (!cfg->stats) {
                atomic_store_explicit(ctx->stop_flag, 1, memory_order_relaxed);
            }
            return;
        }
        crg_fmt_path_line(&w->sw.batch_out, cfg, full_path, full_len);
        if (CRG_UNLIKELY(w->sw.batch_out.len >= CRG_BATCH_OUT_THRESHOLD)) {
            crg_output_flush_buf(ctx->out, &w->sw.batch_out, false);
        }
        return;
    }

#if defined(__linux__) && CRG_USE_IO_URING
    if (CRG_LIKELY(cfg->max_filesize == 0 && cfg->mmap_mode != CRG_MMAP_ALWAYS &&
                   !(cfg->has_max_count && cfg->max_count == 0) &&
                   (!has_known_size || known_size < CRG_URING_BUF_SIZE))) {
        if (uring_enqueue_file(ctx, w, dirfd, name, nlen, full_path, full_len)) {
            return;
        }
    }
#endif

    _Atomic uint8_t local_stop = 0;
    _Atomic uint8_t *sf = cfg->stats ? &local_stop : ctx->stop_flag;
    crg_search_file_at_sized(cfg, ctx->pat, ctx->out, &w->sw, dirfd, name, full_path, full_len,
                             false, known_size, has_known_size, sf);
}

CRG_INLINE void handle_entry(crg_walk_ctx_t *ctx, crg_worker_t *w, int dirfd,
                             crg_ignore_ctx_t *ictx, const crg_ignore_frame_t *frame,
                             const char *dir_path, uint32_t dir_path_len, uint32_t rel_offset,
                             bool can_visit_files, bool can_descend, const char *name,
                             uint32_t nlen, unsigned char d_type) {
    handle_entry_ex(ctx, w, dirfd, ictx, frame, dir_path, dir_path_len, rel_offset, can_visit_files,
                    can_descend, name, nlen, d_type, false, 0);
}

// -----------------------------------------------------------------------------
// Platform-specific directory readers
// -----------------------------------------------------------------------------

#if defined(__APPLE__)

static void parse_darwin_chunk(crg_walk_ctx_t *ctx, crg_worker_t *w, int dirfd,
                               crg_ignore_ctx_t *ictx, const crg_ignore_frame_t *frame,
                               const char *buf, size_t nbytes, bool prescan_only, crg_prescan_t *ps,
                               const char *dir_path, uint32_t dir_path_len, uint32_t rel_offset,
                               bool can_visit_files, bool can_descend) {
    size_t off = 0;
    while (off + offsetof(struct dirent, d_name) <= nbytes) {
        struct dirent de;
        memcpy(&de, buf + off, offsetof(struct dirent, d_name));
        if (CRG_UNLIKELY(de.d_reclen == 0 || off + de.d_reclen > nbytes)) {
            break;
        }
        const char *name = buf + off + offsetof(struct dirent, d_name);
        uint32_t nlen = de.d_namlen;
        off += de.d_reclen;

        if (CRG_UNLIKELY(de.d_ino == 0 || de.d_type == DT_WHT || nlen == 0)) {
            continue;
        }

        if (prescan_only) {
            if (CRG_UNLIKELY(name[0] == '.')) {
                prescan_check_name(name, nlen, ps);
            }
            continue;
        }

        if (CRG_UNLIKELY(atomic_load_explicit(ctx->stop_flag, memory_order_relaxed) != 0)) {
            return;
        }

        handle_entry(ctx, w, dirfd, ictx, frame, dir_path, dir_path_len, rel_offset,
                     can_visit_files, can_descend, name, nlen, de.d_type);
    }
}

static void read_dir_darwin(crg_walk_ctx_t *ctx, crg_worker_t *w, int dirfd, crg_ignore_ctx_t *ictx,
                            const char *dir_path, uint32_t dir_path_len, uint32_t rel_offset,
                            bool can_visit_files, bool can_descend,
                            crg_ignore_frame_t **frame_io) {
    off_t basep = 0;

    if (!ctx->need_prescan) {
        uint32_t chunks = 0;
        for (;;) {
            if (CRG_UNLIKELY(atomic_load_explicit(ctx->stop_flag, memory_order_relaxed) != 0)) {
                return;
            }
            ssize_t n = __getdirentries64(dirfd, w->dir_buf, w->dir_buf_cap, &basep);
            if (n <= 0) {
                if (n < 0 && errno == EINTR) {
                    continue;
                }
                return;
            }
            parse_darwin_chunk(ctx, w, dirfd, ictx, *frame_io, w->dir_buf, (size_t)n, false,
                               nullptr, dir_path, dir_path_len, rel_offset, can_visit_files,
                               can_descend);
            chunks++;
            if (CRG_UNLIKELY(chunks == 2u)) {
                maybe_promote_dir_buf(&w->dir_buf, &w->dir_buf_cap);
            }
        }
    }

    crg_prescan_t ps = {0};
    ssize_t n1 = 0;
    for (;;) {
        n1 = __getdirentries64(dirfd, w->dir_buf, w->dir_buf_cap, &basep);
        if (n1 < 0 && errno == EINTR) {
            continue;
        }
        break;
    }
    if (n1 <= 0) {
        return;
    }
    parse_darwin_chunk(ctx, w, dirfd, ictx, nullptr, w->dir_buf, (size_t)n1, true, &ps, nullptr, 0,
                       0, false, false);

    if (CRG_UNLIKELY(!ensure_dir_buf(&w->dir_buf2, &w->dir_buf2_cap))) {
        return;
    }

    ssize_t n2 = 0;
    for (;;) {
        n2 = __getdirentries64(dirfd, w->dir_buf2, w->dir_buf2_cap, &basep);
        if (n2 < 0 && errno == EINTR) {
            continue;
        }
        break;
    }

    const char *final_buf = w->dir_buf;
    size_t total_bytes = (size_t)n1;

    if (CRG_UNLIKELY(n2 > 0)) {
        parse_darwin_chunk(ctx, w, dirfd, ictx, nullptr, w->dir_buf2, (size_t)n2, true, &ps,
                           nullptr, 0, 0, false, false);
        size_t used = (size_t)n1 + (size_t)n2;
        if (!ensure_buf(&w->big_dir_buf, &w->big_dir_cap, used)) {
            return;
        }
        memcpy(w->big_dir_buf, w->dir_buf, (size_t)n1);
        memcpy(w->big_dir_buf + n1, w->dir_buf2, (size_t)n2);

        for (;;) {
            ssize_t nn = __getdirentries64(dirfd, w->dir_buf2, w->dir_buf2_cap, &basep);
            if (nn < 0 && errno == EINTR) {
                continue;
            }
            if (nn <= 0) {
                break;
            }
            parse_darwin_chunk(ctx, w, dirfd, ictx, nullptr, w->dir_buf2, (size_t)nn, true, &ps,
                               nullptr, 0, 0, false, false);
            if (!ensure_buf(&w->big_dir_buf, &w->big_dir_cap, used + (size_t)nn)) {
                return;
            }
            memcpy(w->big_dir_buf + used, w->dir_buf2, (size_t)nn);
            used += (size_t)nn;
            maybe_promote_dir_buf(&w->dir_buf, &w->dir_buf_cap);
            maybe_promote_dir_buf(&w->dir_buf2, &w->dir_buf2_cap);
        }
        final_buf = w->big_dir_buf;
        total_bytes = used;
    }

    apply_prescan_ignore_frame(ctx, ictx, dirfd, dir_path, dir_path_len, rel_offset, &ps, frame_io);

    parse_darwin_chunk(ctx, w, dirfd, ictx, *frame_io, final_buf, total_bytes, false, nullptr,
                       dir_path, dir_path_len, rel_offset, can_visit_files, can_descend);
}

#if defined(CRG_MACOS_BULK_WALK) && CRG_MACOS_BULK_WALK

static size_t parse_darwin_bulk_chunk(crg_walk_ctx_t *ctx, crg_worker_t *w, int dirfd,
                                      crg_ignore_ctx_t *ictx, const crg_ignore_frame_t *frame,
                                      const char *buf, size_t buf_cap, int entry_count,
                                      bool prescan_only, crg_prescan_t *ps, const char *dir_path,
                                      uint32_t dir_path_len, uint32_t rel_offset,
                                      bool can_visit_files, bool can_descend) {
    size_t off = 0;
    for (int i = 0; i < entry_count; ++i) {
        if (CRG_UNLIKELY(off + sizeof(uint32_t) > buf_cap)) {
            break;
        }
        uint32_t entry_len = 0;
        memcpy(&entry_len, buf + off, sizeof(entry_len));
        if (CRG_UNLIKELY(entry_len < sizeof(uint32_t) || off + entry_len > buf_cap)) {
            break;
        }

        const char *entry_start = buf + off;
        const char *entry_end = entry_start + entry_len;
        const char *p = entry_start + sizeof(uint32_t);
        off += entry_len;

        if (CRG_UNLIKELY(p + sizeof(attribute_set_t) > entry_end)) {
            continue;
        }
        attribute_set_t returned;
        memcpy(&returned, p, sizeof(returned));
        p += sizeof(returned);

        const char *name = nullptr;
        uint32_t nlen = 0;
        if (CRG_LIKELY((returned.commonattr & ATTR_CMN_NAME) != 0)) {
            if (CRG_UNLIKELY(p + sizeof(attrreference_t) > entry_end)) {
                continue;
            }
            const char *ref_pos = p;
            attrreference_t nref;
            memcpy(&nref, p, sizeof(nref));
            p += sizeof(nref);
            if (nref.attr_dataoffset >= 0 && nref.attr_length > 0) {
                const char *np = ref_pos + nref.attr_dataoffset;
                if (np >= entry_start && np + nref.attr_length <= entry_end) {
                    name = np;
                    nlen = nref.attr_length;
                    if (nlen > 0 && name[nlen - 1] == '\0') {
                        nlen--;
                    }
                }
            }
        }
        if (CRG_UNLIKELY(name == nullptr || nlen == 0)) {
            continue;
        }

        if (prescan_only) {
            if (CRG_UNLIKELY(name[0] == '.')) {
                prescan_check_name(name, nlen, ps);
            }
            continue;
        }

        if (CRG_UNLIKELY(atomic_load_explicit(ctx->stop_flag, memory_order_relaxed) != 0)) {
            return off;
        }

        unsigned char d_type = DT_UNKNOWN;
        if (CRG_LIKELY((returned.commonattr & ATTR_CMN_OBJTYPE) != 0)) {
            if (CRG_UNLIKELY(p + sizeof(fsobj_type_t) > entry_end)) {
                continue;
            }
            fsobj_type_t objtype = VNON;
            memcpy(&objtype, p, sizeof(objtype));
            p += sizeof(objtype);
            if (objtype == VREG) {
                d_type = DT_REG;
            } else if (objtype == VDIR) {
                d_type = DT_DIR;
            } else if (objtype == VLNK) {
                d_type = DT_LNK;
            } else {
                continue;
            }
        }

        uint32_t cmn_flags = 0;
        bool has_flags = (returned.commonattr & ATTR_CMN_FLAGS) != 0;
        if (has_flags) {
            if (CRG_UNLIKELY(p + sizeof(cmn_flags) > entry_end)) {
                continue;
            }
            memcpy(&cmn_flags, p, sizeof(cmn_flags));
            p += sizeof(cmn_flags);
        }

        uint32_t dir_entrycount = 0;
        bool has_entrycount = (returned.dirattr & ATTR_DIR_ENTRYCOUNT) != 0;
        if (has_entrycount) {
            if (CRG_UNLIKELY(p + sizeof(dir_entrycount) > entry_end)) {
                continue;
            }
            memcpy(&dir_entrycount, p, sizeof(dir_entrycount));
            p += sizeof(dir_entrycount);
        }

        uint32_t dir_mountstatus = 0;
        bool has_mountstatus = (returned.dirattr & ATTR_DIR_MOUNTSTATUS) != 0;
        if (has_mountstatus) {
            if (CRG_UNLIKELY(p + sizeof(dir_mountstatus) > entry_end)) {
                continue;
            }
            memcpy(&dir_mountstatus, p, sizeof(dir_mountstatus));
            p += sizeof(dir_mountstatus);
        }

        off_t file_datalength = 0;
        bool has_datalength = (returned.fileattr & ATTR_FILE_DATALENGTH) != 0;
        if (has_datalength) {
            if (CRG_UNLIKELY(p + sizeof(file_datalength) > entry_end)) {
                continue;
            }
            memcpy(&file_datalength, p, sizeof(file_datalength));
            p += sizeof(file_datalength);
        }

        // Skip empty directories without openat/read/close (hardened against firmlinks & mountpoints)
        if (d_type == DT_DIR && has_entrycount && dir_entrycount == 0 && has_flags &&
            has_mountstatus && (cmn_flags & SF_FIRMLINK) == 0 &&
            (dir_mountstatus & DIR_MNTSTATUS_MNTPOINT) == 0 && !ctx->cfg->show_errors) {
            continue;
        }

        bool has_sz = (d_type == DT_REG && has_datalength && file_datalength >= 0);
        uint64_t sz = has_sz ? (uint64_t)file_datalength : 0;
        handle_entry_ex(ctx, w, dirfd, ictx, frame, dir_path, dir_path_len, rel_offset,
                        can_visit_files, can_descend, name, nlen, d_type, has_sz, sz);
    }
    return off;
}

static void read_dir_darwin_bulk(crg_walk_ctx_t *ctx, crg_worker_t *w, int dirfd,
                                 crg_ignore_ctx_t *ictx, const char *dir_path,
                                 uint32_t dir_path_len, uint32_t rel_offset, bool can_visit_files,
                                 bool can_descend, crg_ignore_frame_t **frame_io) {
    struct attrlist alist;
    memset(&alist, 0, sizeof(alist));
    alist.bitmapcount = ATTR_BIT_MAP_COUNT;
    alist.commonattr = ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_NAME | ATTR_CMN_OBJTYPE | ATTR_CMN_FLAGS;
    alist.dirattr = ATTR_DIR_ENTRYCOUNT | ATTR_DIR_MOUNTSTATUS;
    alist.fileattr = ATTR_FILE_DATALENGTH;

    if (!ctx->need_prescan) {
        uint32_t chunks = 0;
        for (;;) {
            if (CRG_UNLIKELY(atomic_load_explicit(ctx->stop_flag, memory_order_relaxed) != 0)) {
                return;
            }
            int cnt = getattrlistbulk(dirfd, &alist, w->dir_buf, w->dir_buf_cap, 0);
            if (cnt < 0) {
                if (errno == EINTR) {
                    continue;
                }
                if (chunks == 0) {
                    read_dir_darwin(ctx, w, dirfd, ictx, dir_path, dir_path_len, rel_offset,
                                    can_visit_files, can_descend, frame_io);
                }
                return;
            }
            if (cnt == 0) {
                return;
            }
            (void)parse_darwin_bulk_chunk(ctx, w, dirfd, ictx, *frame_io, w->dir_buf,
                                          w->dir_buf_cap, cnt, false, nullptr, dir_path,
                                          dir_path_len, rel_offset, can_visit_files, can_descend);
            chunks++;
            if (CRG_UNLIKELY(chunks == 2u)) {
                maybe_promote_dir_buf(&w->dir_buf, &w->dir_buf_cap);
            }
        }
    }

    crg_prescan_t ps = {0};
    int c1 = 0;
    for (;;) {
        c1 = getattrlistbulk(dirfd, &alist, w->dir_buf, w->dir_buf_cap, 0);
        if (c1 < 0 && errno == EINTR) {
            continue;
        }
        break;
    }
    if (c1 < 0) {
        read_dir_darwin(ctx, w, dirfd, ictx, dir_path, dir_path_len, rel_offset, can_visit_files,
                        can_descend, frame_io);
        return;
    }
    if (c1 == 0) {
        return;
    }

    size_t b1 = parse_darwin_bulk_chunk(ctx, w, dirfd, ictx, nullptr, w->dir_buf, w->dir_buf_cap,
                                        c1, true, &ps, nullptr, 0, 0, false, false);

    if (CRG_UNLIKELY(!ensure_dir_buf(&w->dir_buf2, &w->dir_buf2_cap))) {
        return;
    }

    int c2 = 0;
    for (;;) {
        c2 = getattrlistbulk(dirfd, &alist, w->dir_buf2, w->dir_buf2_cap, 0);
        if (c2 < 0 && errno == EINTR) {
            continue;
        }
        break;
    }

    const char *final_buf = w->dir_buf;
    size_t final_bytes = b1;
    int total_entries = c1;

    if (CRG_UNLIKELY(c2 > 0)) {
        size_t b2 = parse_darwin_bulk_chunk(ctx, w, dirfd, ictx, nullptr, w->dir_buf2,
                                            w->dir_buf2_cap, c2, true, &ps, nullptr, 0, 0, false,
                                            false);
        size_t used = b1 + b2;
        if (!ensure_buf(&w->big_dir_buf, &w->big_dir_cap, used)) {
            return;
        }
        memcpy(w->big_dir_buf, w->dir_buf, b1);
        memcpy(w->big_dir_buf + b1, w->dir_buf2, b2);
        total_entries += c2;

        for (;;) {
            int cn = getattrlistbulk(dirfd, &alist, w->dir_buf2, w->dir_buf2_cap, 0);
            if (cn < 0 && errno == EINTR) {
                continue;
            }
            if (cn <= 0) {
                break;
            }
            size_t bn = parse_darwin_bulk_chunk(ctx, w, dirfd, ictx, nullptr, w->dir_buf2,
                                                w->dir_buf2_cap, cn, true, &ps, nullptr, 0, 0,
                                                false, false);
            if (!ensure_buf(&w->big_dir_buf, &w->big_dir_cap, used + bn)) {
                return;
            }
            memcpy(w->big_dir_buf + used, w->dir_buf2, bn);
            used += bn;
            total_entries += cn;
            maybe_promote_dir_buf(&w->dir_buf, &w->dir_buf_cap);
            maybe_promote_dir_buf(&w->dir_buf2, &w->dir_buf2_cap);
        }
        final_buf = w->big_dir_buf;
        final_bytes = used;
    }

    apply_prescan_ignore_frame(ctx, ictx, dirfd, dir_path, dir_path_len, rel_offset, &ps, frame_io);

    (void)parse_darwin_bulk_chunk(ctx, w, dirfd, ictx, *frame_io, final_buf, final_bytes,
                                  total_entries, false, nullptr, dir_path, dir_path_len, rel_offset,
                                  can_visit_files, can_descend);
}
#endif

#elif defined(__linux__)

static void parse_linux_chunk(crg_walk_ctx_t *ctx, crg_worker_t *w, int dirfd,
                              crg_ignore_ctx_t *ictx, const crg_ignore_frame_t *frame,
                              const char *buf, size_t nbytes, bool prescan_only, crg_prescan_t *ps,
                              const char *dir_path, uint32_t dir_path_len, uint32_t rel_offset,
                              bool can_visit_files, bool can_descend) {
    size_t off = 0;
    while (off + offsetof(struct crg_linux_dirent64, d_name) <= nbytes) {
        struct crg_linux_dirent64 de;
        memcpy(&de, buf + off, offsetof(struct crg_linux_dirent64, d_name));
        if (CRG_UNLIKELY(de.d_reclen == 0 || off + de.d_reclen > nbytes)) {
            break;
        }
        const char *name = buf + off + offsetof(struct crg_linux_dirent64, d_name);
        off += de.d_reclen;

        if (prescan_only) {
            if (CRG_UNLIKELY(name[0] == '.')) {
                uint32_t nlen = linux_dirent_namelen(name, de.d_reclen);
                if (nlen > 0) {
                    prescan_check_name(name, nlen, ps);
                }
            }
            continue;
        }

        if (CRG_UNLIKELY(atomic_load_explicit(ctx->stop_flag, memory_order_relaxed) != 0)) {
            return;
        }

        uint32_t nlen = linux_dirent_namelen(name, de.d_reclen);
        if (CRG_UNLIKELY(nlen == 0)) {
            continue;
        }

        handle_entry(ctx, w, dirfd, ictx, frame, dir_path, dir_path_len, rel_offset,
                     can_visit_files, can_descend, name, nlen, de.d_type);
    }
}

static void read_dir_linux(crg_walk_ctx_t *ctx, crg_worker_t *w, int dirfd, crg_ignore_ctx_t *ictx,
                           const char *dir_path, uint32_t dir_path_len, uint32_t rel_offset,
                           bool can_visit_files, bool can_descend, crg_ignore_frame_t **frame_io) {
    if (!ctx->need_prescan) {
        for (;;) {
            if (CRG_UNLIKELY(atomic_load_explicit(ctx->stop_flag, memory_order_relaxed) != 0)) {
#if CRG_USE_IO_URING
                w->uring.count = 0;
                w->uring.str_len = 0;
#endif
                return;
            }
            long n = syscall(SYS_getdents64, dirfd, w->dir_buf, w->dir_buf_cap);
            if (n <= 0) {
                if (n < 0 && errno == EINTR) {
                    continue;
                }
#if CRG_USE_IO_URING
                uring_flush_batch(ctx, w, dirfd);
#endif
                return;
            }
            parse_linux_chunk(ctx, w, dirfd, ictx, *frame_io, w->dir_buf, (size_t)n, false, nullptr,
                              dir_path, dir_path_len, rel_offset, can_visit_files, can_descend);
        }
    }

    crg_prescan_t ps = {0};
    long n1 = 0;
    for (;;) {
        n1 = syscall(SYS_getdents64, dirfd, w->dir_buf, w->dir_buf_cap);
        if (n1 < 0 && errno == EINTR) {
            continue;
        }
        break;
    }
    if (n1 <= 0) {
        return;
    }
    parse_linux_chunk(ctx, w, dirfd, ictx, nullptr, w->dir_buf, (size_t)n1, true, &ps, nullptr, 0,
                      0, false, false);

    if (CRG_UNLIKELY(!ensure_dir_buf(&w->dir_buf2, &w->dir_buf2_cap))) {
        return;
    }

    long n2 = 0;
    for (;;) {
        n2 = syscall(SYS_getdents64, dirfd, w->dir_buf2, w->dir_buf2_cap);
        if (n2 < 0 && errno == EINTR) {
            continue;
        }
        break;
    }

    const char *final_buf = w->dir_buf;
    size_t total_bytes = (size_t)n1;

    if (CRG_UNLIKELY(n2 > 0)) {
        parse_linux_chunk(ctx, w, dirfd, ictx, nullptr, w->dir_buf2, (size_t)n2, true, &ps, nullptr,
                          0, 0, false, false);
        size_t used = (size_t)n1 + (size_t)n2;
        if (!ensure_buf(&w->big_dir_buf, &w->big_dir_cap, used)) {
            return;
        }
        memcpy(w->big_dir_buf, w->dir_buf, (size_t)n1);
        memcpy(w->big_dir_buf + n1, w->dir_buf2, (size_t)n2);

        for (;;) {
            long nn = syscall(SYS_getdents64, dirfd, w->dir_buf2, w->dir_buf2_cap);
            if (nn < 0 && errno == EINTR) {
                continue;
            }
            if (nn <= 0) {
                break;
            }
            parse_linux_chunk(ctx, w, dirfd, ictx, nullptr, w->dir_buf2, (size_t)nn, true, &ps,
                              nullptr, 0, 0, false, false);
            if (!ensure_buf(&w->big_dir_buf, &w->big_dir_cap, used + (size_t)nn)) {
                return;
            }
            memcpy(w->big_dir_buf + used, w->dir_buf2, (size_t)nn);
            used += (size_t)nn;
        }
        final_buf = w->big_dir_buf;
        total_bytes = used;
    }

    apply_prescan_ignore_frame(ctx, ictx, dirfd, dir_path, dir_path_len, rel_offset, &ps, frame_io);

    parse_linux_chunk(ctx, w, dirfd, ictx, *frame_io, final_buf, total_bytes, false, nullptr,
                      dir_path, dir_path_len, rel_offset, can_visit_files, can_descend);
#if CRG_USE_IO_URING
    uring_flush_batch(ctx, w, dirfd);
#endif
}

#else

static void read_dir_posix(crg_walk_ctx_t *ctx, crg_worker_t *w, int dirfd, crg_ignore_ctx_t *ictx,
                           const char *dir_path, uint32_t dir_path_len, uint32_t rel_offset,
                           bool can_visit_files, bool can_descend, crg_ignore_frame_t **frame_io) {
    int dup_fd = dup(dirfd);
    if (dup_fd < 0) {
        return;
    }
    DIR *d = fdopendir(dup_fd);
    if (d == nullptr) {
        close(dup_fd);
        return;
    }
    if (ctx->need_prescan) {
        crg_prescan_t ps = {0};
        struct dirent *de;
        while ((de = readdir(d)) != nullptr) {
            if (de->d_name[0] == '.') {
                prescan_check_name(de->d_name, (uint32_t)strlen(de->d_name), &ps);
            }
        }
        apply_prescan_ignore_frame(ctx, ictx, dirfd, dir_path, dir_path_len, rel_offset, &ps,
                                   frame_io);
        rewinddir(d);
    }
    struct dirent *de;
    while ((de = readdir(d)) != nullptr) {
        if (CRG_UNLIKELY(atomic_load_explicit(ctx->stop_flag, memory_order_relaxed) != 0)) {
            break;
        }
        uint32_t nlen = (uint32_t)strlen(de->d_name);
        handle_entry(ctx, w, dirfd, ictx, *frame_io, dir_path, dir_path_len, rel_offset,
                     can_visit_files, can_descend, de->d_name, nlen, DT_UNKNOWN);
    }
    closedir(d);
}

#endif

// -----------------------------------------------------------------------------
// Job scheduling & work-stealing
// -----------------------------------------------------------------------------

static void *worker_main(void *arg);
static bool worker_init(crg_worker_t *w, crg_walk_ctx_t *ctx, uint32_t id, bool parallel);
static void worker_destroy(crg_worker_t *w, bool parallel);

CRG_INLINE void wake_workers(crg_walk_ctx_t *ctx, size_t count) {
    atomic_thread_fence(memory_order_seq_cst);
    uint32_t sleeping = atomic_load_explicit(&ctx->sleeping_count, memory_order_relaxed);
    if (CRG_LIKELY(sleeping == 0)) {
        return;
    }
    atomic_fetch_add_explicit(&ctx->park_seq, 1, memory_order_release);
    if (count > 1 && sleeping > 1) {
        futex_wake_all(&ctx->park_seq);
    } else {
        futex_wake_one(&ctx->park_seq);
    }
}

CRG_COLD static void maybe_spawn_workers(crg_walk_ctx_t *ctx, size_t pushed) {
    int64_t active = atomic_load_explicit(&ctx->active_jobs, memory_order_relaxed);
    if (active < 3 && pushed < 2) {
        return;
    }
    if (atomic_load_explicit(&ctx->done_flag, memory_order_acquire) != 0 ||
        atomic_load_explicit(ctx->stop_flag, memory_order_relaxed) != 0) {
        return;
    }

    pthread_mutex_lock(&ctx->spawn_mu);
    if (atomic_load_explicit(&ctx->done_flag, memory_order_acquire) != 0 ||
        atomic_load_explicit(ctx->stop_flag, memory_order_relaxed) != 0) {
        pthread_mutex_unlock(&ctx->spawn_mu);
        return;
    }

    uint32_t cap = atomic_load_explicit(&ctx->thread_cap, memory_order_acquire);
    uint32_t cur = atomic_load_explicit(&ctx->spawned_threads, memory_order_relaxed);
    if (cur < cap) {
        active = atomic_load_explicit(&ctx->active_jobs, memory_order_relaxed);
        if (active >= 3 || pushed >= 2) {
            uint32_t avail = cap - cur;
            int64_t want_i64 = active - (int64_t)cur;
            if (want_i64 > 0) {
                uint32_t to_spawn =
                    ((uint64_t)want_i64 < (uint64_t)avail) ? (uint32_t)want_i64 : avail;
                uint32_t new_cur = cur;
#if defined(__APPLE__)
                pthread_attr_t attr;
                bool has_attr = (pthread_attr_init(&attr) == 0);
                if (has_attr) {
                    (void)pthread_attr_set_qos_class_np(&attr, QOS_CLASS_USER_INTERACTIVE, 0);
                }
                const pthread_attr_t *attr_ptr = has_attr ? &attr : nullptr;
#else
                const pthread_attr_t *attr_ptr = nullptr;
#endif
                for (uint32_t i = 0; i < to_spawn; ++i) {
                    uint32_t idx = cur + i;
                    if (!worker_init(&ctx->workers[idx], ctx, idx, true)) {
                        break;
                    }
                    if (pthread_create(&ctx->threads[idx], attr_ptr, worker_main,
                                       &ctx->workers[idx]) != 0) {
                        worker_destroy(&ctx->workers[idx], true);
                        break;
                    }
                    new_cur = idx + 1;
                }
#if defined(__APPLE__)
                if (has_attr) {
                    pthread_attr_destroy(&attr);
                }
#endif
                if (new_cur > cur) {
                    atomic_store_explicit(&ctx->spawned_threads, new_cur, memory_order_release);
                }
            }
        }
    }
    pthread_mutex_unlock(&ctx->spawn_mu);
}

static bool push_job(crg_walk_ctx_t *ctx, crg_worker_t *w, crg_dir_job_t *job) {
    if (ctx->max_threads == 1) {
        if (CRG_UNLIKELY(w->serial_len == w->serial_cap)) {
            size_t ncap = w->serial_cap ? w->serial_cap * 2 : 256;
            crg_dir_job_t **ns =
                (crg_dir_job_t **)realloc(w->serial_stack, ncap * sizeof(crg_dir_job_t *));
            if (CRG_UNLIKELY(ns == nullptr)) {
                pin_unref(ctx, job->parent_pin);
                if (job->ignore_frame != nullptr) {
                    crg_ignore_frame_release(job->ignore_frame);
                }
                free(job);
                return false;
            }
            w->serial_stack = ns;
            w->serial_cap = ncap;
        }
        w->serial_stack[w->serial_len++] = job;
        return true;
    }

    atomic_fetch_add_explicit(&ctx->active_jobs, 1, memory_order_relaxed);
    if (CRG_UNLIKELY(!crg_deque_push(&w->deque, job))) {
        atomic_fetch_sub_explicit(&ctx->active_jobs, 1, memory_order_relaxed);
        pin_unref(ctx, job->parent_pin);
        if (job->ignore_frame != nullptr) {
            crg_ignore_frame_release(job->ignore_frame);
        }
        free(job);
        return false;
    }
    wake_workers(ctx, 1);
    return true;
}

static void finish_job_count(crg_walk_ctx_t *ctx) {
    if (ctx->max_threads == 1) {
        return;
    }
    if (atomic_fetch_sub_explicit(&ctx->active_jobs, 1, memory_order_acq_rel) == 1) {
        atomic_store_explicit(&ctx->done_flag, 1, memory_order_release);
        atomic_fetch_add_explicit(&ctx->park_seq, 1, memory_order_seq_cst);
        if (atomic_load_explicit(&ctx->sleeping_count, memory_order_relaxed) > 0) {
            futex_wake_all(&ctx->park_seq);
        }
    }
}

static crg_dir_job_t *try_steal_once(crg_walk_ctx_t *ctx, crg_worker_t *w, bool *saw_abort) {
    uint32_t n = atomic_load_explicit(&ctx->spawned_threads, memory_order_acquire);
    *saw_abort = false;
    if (n <= 1) {
        return nullptr;
    }
    uint32_t start = xorshift32(&w->rng_state) % n;

    for (uint32_t i = 0; i < n; ++i) {
        uint32_t idx = (start + i) % n;
        if (idx == w->id) {
            continue;
        }
        void *item = nullptr;
        crg_steal_res_t res = crg_deque_steal(&ctx->workers[idx].deque, &item);
        if (res == CRG_STEAL_OK) {
            return (crg_dir_job_t *)item;
        }
        if (res == CRG_STEAL_ABORT) {
            *saw_abort = true;
        }
    }
    return nullptr;
}

// -----------------------------------------------------------------------------
// Inline DFS continuation directory processor
// -----------------------------------------------------------------------------

static void process_job(crg_walk_ctx_t *ctx, crg_worker_t *w, crg_dir_job_t *job) {
    const crg_config_t *cfg = ctx->cfg;
    crg_ignore_ctx_t *ictx = job->ictx;
    crg_pinned_fd_t *parent_pin = job->parent_pin;
    uint32_t child_name_off = job->child_name_off;
    uint32_t path_len = job->path_len;
    uint32_t rel_offset = job->rel_offset;
    uint32_t depth = job->depth;
    crg_ignore_frame_t *frame = job->ignore_frame;
    dev_t root_dev = job->root_dev;
    crg_ancestor_t *ancestors = job->ancestors;
    bool has_dev_ino = job->has_dev_ino;
    dev_t cur_dev = job->dir_dev;
    ino_t cur_ino = job->dir_ino;

    if (CRG_UNLIKELY(!ensure_buf(&w->cur_path, &w->cur_path_cap, (size_t)path_len + 1u) ||
                     !ensure_dir_buf(&w->dir_buf, &w->dir_buf_cap))) {
        free(job);
        pin_unref(ctx, parent_pin);
        if (frame != nullptr) {
            crg_ignore_frame_release(frame);
        }
        finish_job_count(ctx);
        return;
    }
    if (path_len > 0) {
        memcpy(w->cur_path, job->path, path_len);
    }
    w->cur_path[path_len] = '\0';
    free(job);

    int dirfd = -1;
    bool xdev_checked = false;

    for (;;) {
        if (CRG_UNLIKELY(atomic_load_explicit(ctx->stop_flag, memory_order_relaxed) != 0)) {
            if (parent_pin != nullptr) {
                pin_unref(ctx, parent_pin);
                parent_pin = nullptr;
            }
            if (dirfd >= 0) {
                close(dirfd);
            }
            if (frame != nullptr) {
                crg_ignore_frame_release(frame);
            }
            break;
        }

        if (dirfd < 0) {
            bool nofollow = (depth > 0) && !cfg->follow_symlinks;
            bool xdev_skipped = false;
            xdev_checked = false;
            if (parent_pin != nullptr) {
                bool want_no_xdev = cfg->one_file_system && !cfg->follow_symlinks && depth > 0;
                dirfd = open_dir_fast_ex(ctx, parent_pin->fd, w->cur_path + child_name_off,
                                         nofollow, want_no_xdev, &xdev_checked, &xdev_skipped);
                pin_unref(ctx, parent_pin);
                parent_pin = nullptr;
            } else {
                const char *open_target = (path_len == 0) ? "." : w->cur_path;
                dirfd = open_dir_fast(ctx, AT_FDCWD, open_target, nofollow);
            }
            if (CRG_UNLIKELY(dirfd < 0)) {
                if (!xdev_skipped && !cfg->no_messages && (depth == 0 || cfg->show_errors)) {
                    const char *open_target = (path_len == 0) ? "." : w->cur_path;
                    fprintf(stderr, "crg: %s: %s\n", open_target, strerror(errno));
                }
                if (depth == 0) {
                    atomic_store_explicit(&ctx->out->had_error, 1, memory_order_relaxed);
                }
                if (frame != nullptr) {
                    crg_ignore_frame_release(frame);
                }
                break;
            }
        }

        // Enforce --one-file-system and -L symlink loop detection
        crg_ancestor_t *child_ancestors = ancestors;
        bool need_xdev_fstat = cfg->one_file_system && !xdev_checked;
        if (CRG_UNLIKELY(need_xdev_fstat || cfg->follow_symlinks)) {
            if (!has_dev_ino) {
                struct stat st;
                if (fstat(dirfd, &st) == 0) {
                    cur_dev = st.st_dev;
                    cur_ino = st.st_ino;
                    has_dev_ino = true;
                }
            }
            if (has_dev_ino) {
                if (need_xdev_fstat && depth > 0 && cur_dev != root_dev) {
                    close(dirfd);
                    if (frame != nullptr) {
                        crg_ignore_frame_release(frame);
                    }
                    break;
                }
                if (cfg->follow_symlinks) {
                    if (has_ancestor_loop(ancestors, cur_dev, cur_ino)) {
                        if (!cfg->no_messages && cfg->show_errors) {
                            const char *open_target = (path_len == 0) ? "." : w->cur_path;
                            fprintf(stderr,
                                    "crg: %s: File system loop found: points to an ancestor\n",
                                    open_target);
                        }
                        close(dirfd);
                        if (frame != nullptr) {
                            crg_ignore_frame_release(frame);
                        }
                        break;
                    }
                    crg_ancestor_t *node = (crg_ancestor_t *)crg_arena_alloc_aligned(
                        &w->arena, sizeof(crg_ancestor_t), alignof(crg_ancestor_t));
                    if (node != nullptr) {
                        node->parent = ancestors;
                        node->dev = cur_dev;
                        node->ino = cur_ino;
                        child_ancestors = node;
                    }
                }
            }
        }

        uint32_t child_depth = depth + 1;
        bool can_visit_files = (child_depth <= cfg->max_depth);
        bool can_descend = (child_depth < cfg->max_depth) && (child_depth < CRG_MAX_DEPTH_HARD);

        w->num_subs = 0;
        w->sub_names_len = 0;

#if defined(__APPLE__)
#if defined(CRG_MACOS_BULK_WALK) && CRG_MACOS_BULK_WALK
        read_dir_darwin_bulk(ctx, w, dirfd, ictx, w->cur_path, path_len, rel_offset,
                             can_visit_files, can_descend, &frame);
#else
        read_dir_darwin(ctx, w, dirfd, ictx, w->cur_path, path_len, rel_offset, can_visit_files,
                        can_descend, &frame);
#endif
#elif defined(__linux__)
        read_dir_linux(ctx, w, dirfd, ictx, w->cur_path, path_len, rel_offset, can_visit_files,
                       can_descend, &frame);
#else
        read_dir_posix(ctx, w, dirfd, ictx, w->cur_path, path_len, rel_offset, can_visit_files,
                       can_descend, &frame);
#endif

        // Adaptive thread-cap boost on worker 0 for mega/cold trees busy past 50 ms
        if (w->id == 0 && ctx->max_threads > ctx->base_threads) {
            w->dirs_scanned++;
            if (CRG_UNLIKELY((w->dirs_scanned & 63u) == 0) &&
                atomic_load_explicit(&ctx->thread_cap, memory_order_relaxed) < ctx->max_threads &&
                atomic_load_explicit(&ctx->active_jobs, memory_order_relaxed) >=
                    (int64_t)ctx->base_threads * 2) {
                uint64_t now_ns = monotonic_ns();
                if (ctx->start_ns != 0 && now_ns > ctx->start_ns &&
                    (now_ns - ctx->start_ns) >= CRG_BOOST_DELAY_NS) {
                    atomic_store_explicit(&ctx->thread_cap, ctx->max_threads, memory_order_release);
                    maybe_spawn_workers(ctx, ctx->max_threads);
                }
            }
        }

        if (w->num_subs == 0 ||
            CRG_UNLIKELY(atomic_load_explicit(ctx->stop_flag, memory_order_relaxed) != 0)) {
            close(dirfd);
            if (frame != nullptr) {
                crg_ignore_frame_release(frame);
            }
            break;
        }

        // Pin parent dirfd & push sibling subdirectories [1 .. num_subs - 1]
        crg_pinned_fd_t *pin = nullptr;
        size_t num_siblings = w->num_subs - 1;
        if (num_siblings > 0) {
            if (atomic_load_explicit(&ctx->pinned_fds, memory_order_relaxed) <
                ctx->max_pinned_fds) {
                pin = (crg_pinned_fd_t *)malloc(sizeof(crg_pinned_fd_t));
                if (CRG_LIKELY(pin != nullptr)) {
                    atomic_init(&pin->refs, (uint32_t)w->num_subs);
                    pin->fd = dirfd;
                    if (ctx->max_threads == 1) {
                        int32_t cur_pins =
                            atomic_load_explicit(&ctx->pinned_fds, memory_order_relaxed);
                        atomic_store_explicit(&ctx->pinned_fds, cur_pins + 1, memory_order_relaxed);
                    } else {
                        atomic_fetch_add_explicit(&ctx->pinned_fds, 1, memory_order_relaxed);
                    }
                }
            }

            if (ctx->max_threads == 1) {
                if (CRG_UNLIKELY(w->serial_len + num_siblings > w->serial_cap)) {
                    size_t ncap = w->serial_cap ? w->serial_cap * 2 : 256;
                    while (ncap < w->serial_len + num_siblings) {
                        ncap *= 2;
                    }
                    crg_dir_job_t **ns = (crg_dir_job_t **)realloc(
                        w->serial_stack, ncap * sizeof(crg_dir_job_t *));
                    if (CRG_LIKELY(ns != nullptr)) {
                        w->serial_stack = ns;
                        w->serial_cap = ncap;
                    }
                }
                for (size_t i = w->num_subs; i > 1; --i) {
                    const crg_sub_entry_t *sub = &w->subs[i - 1];
                    const char *sname = w->sub_names + sub->name_off;
                    if (frame != nullptr) {
                        crg_ignore_frame_retain(frame);
                    }
                    crg_dir_job_t *sjob = alloc_dir_job(
                        ictx, w->cur_path, path_len, sname, sub->name_len, rel_offset, child_depth,
                        frame, root_dev, child_ancestors, pin, sub->has_dev_ino, sub->dev,
                        sub->ino);
                    if (CRG_LIKELY(sjob != nullptr && w->serial_len < w->serial_cap)) {
                        w->serial_stack[w->serial_len++] = sjob;
                    } else {
                        free(sjob);
                        pin_unref(ctx, pin);
                        if (frame != nullptr) {
                            crg_ignore_frame_release(frame);
                        }
                    }
                }
            } else {
                size_t pushed = 0;
                size_t failed = 0;
                atomic_fetch_add_explicit(&ctx->active_jobs, (int64_t)num_siblings,
                                          memory_order_relaxed);
                for (size_t i = w->num_subs; i > 1; --i) {
                    const crg_sub_entry_t *sub = &w->subs[i - 1];
                    const char *sname = w->sub_names + sub->name_off;
                    if (frame != nullptr) {
                        crg_ignore_frame_retain(frame);
                    }
                    crg_dir_job_t *sjob = alloc_dir_job(
                        ictx, w->cur_path, path_len, sname, sub->name_len, rel_offset, child_depth,
                        frame, root_dev, child_ancestors, pin, sub->has_dev_ino, sub->dev,
                        sub->ino);
                    if (CRG_LIKELY(sjob != nullptr && crg_deque_push(&w->deque, sjob))) {
                        pushed++;
                    } else {
                        failed++;
                        free(sjob);
                        pin_unref(ctx, pin);
                        if (frame != nullptr) {
                            crg_ignore_frame_release(frame);
                        }
                    }
                }
                if (CRG_UNLIKELY(failed > 0)) {
                    atomic_fetch_sub_explicit(&ctx->active_jobs, (int64_t)failed,
                                              memory_order_relaxed);
                }
                if (CRG_LIKELY(pushed > 0)) {
                    if (CRG_UNLIKELY(atomic_load_explicit(&ctx->spawned_threads,
                                                          memory_order_acquire) <
                                     atomic_load_explicit(&ctx->thread_cap,
                                                          memory_order_acquire))) {
                        maybe_spawn_workers(ctx, pushed);
                    }
                    wake_workers(ctx, pushed);
                }
            }
        }

        // Inline DFS continuation into subs[0] via openat(dirfd, sub0) BEFORE closing dirfd
        const crg_sub_entry_t *sub0 = &w->subs[0];
        const char *sub0_name = w->sub_names + sub0->name_off;
        uint32_t sub0_len = sub0->name_len;

        bool next_xdev_checked = false;
        bool next_xdev_skipped = false;
        bool want_no_xdev = cfg->one_file_system && !cfg->follow_symlinks;
        int next_fd = open_dir_fast_ex(ctx, dirfd, sub0_name, !cfg->follow_symlinks, want_no_xdev,
                                       &next_xdev_checked, &next_xdev_skipped);
        if (pin != nullptr) {
            pin_unref(ctx, pin);
        } else {
            close(dirfd);
        }

        if (CRG_UNLIKELY(next_fd < 0)) {
            if (!next_xdev_skipped && !cfg->no_messages && cfg->show_errors) {
                bool ns = (path_len > 0 && w->cur_path[path_len - 1] != '/');
                fprintf(stderr, "crg: %s%s%s: %s\n", path_len > 0 ? w->cur_path : "",
                        ns ? "/" : "", sub0_name, strerror(errno));
            }
            if (frame != nullptr) {
                crg_ignore_frame_release(frame);
            }
            break;
        }

        bool need_sep = (path_len > 0 && w->cur_path[path_len - 1] != '/');
        uint32_t new_len = path_len + (need_sep ? 1u : 0u) + sub0_len;
        if (CRG_UNLIKELY(!ensure_buf(&w->cur_path, &w->cur_path_cap, (size_t)new_len + 1u))) {
            close(next_fd);
            if (frame != nullptr) {
                crg_ignore_frame_release(frame);
            }
            break;
        }
        char *dst = w->cur_path + path_len;
        if (need_sep) {
            *dst++ = '/';
        }
        memcpy(dst, sub0_name, sub0_len);
        dst[sub0_len] = '\0';

        path_len = new_len;
        depth = child_depth;
        ancestors = child_ancestors;
        has_dev_ino = sub0->has_dev_ino;
        cur_dev = sub0->dev;
        cur_ino = sub0->ino;
        xdev_checked = next_xdev_checked;
        dirfd = next_fd;
    }

    finish_job_count(ctx);
}

// -----------------------------------------------------------------------------
// Worker thread entry point
// -----------------------------------------------------------------------------

static void *worker_main(void *arg) {
    crg_worker_t *w = (crg_worker_t *)arg;
    crg_walk_ctx_t *ctx = w->ctx;

#if defined(__APPLE__)
    (void)pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
#elif defined(__linux__)
    if (ctx->linux_hybrid_affinity) {
        if (w->id < ctx->base_threads) {
            (void)sched_setaffinity(0, sizeof(ctx->linux_pcore_mask), &ctx->linux_pcore_mask);
        } else {
            (void)sched_setaffinity(0, sizeof(ctx->linux_orig_mask), &ctx->linux_orig_mask);
        }
    }
#endif

    for (;;) {
        if (CRG_UNLIKELY(atomic_load_explicit(ctx->stop_flag, memory_order_relaxed) != 0)) {
            break;
        }

        // 1. Pop from local Chase-Lev deque (LIFO = cache hot)
        crg_dir_job_t *job = (crg_dir_job_t *)crg_deque_pop(&w->deque);
        if (job != nullptr) {
            process_job(ctx, w, job);
            continue;
        }

        // 2. Steal from peer workers (FIFO = shallowest/largest subtrees)
        bool saw_abort = false;
        for (int spin = 0; spin < 16; ++spin) {
            job = try_steal_once(ctx, w, &saw_abort);
            if (job != nullptr) {
                break;
            }
            if (atomic_load_explicit(&ctx->done_flag, memory_order_acquire) != 0 ||
                atomic_load_explicit(ctx->stop_flag, memory_order_relaxed) != 0) {
                break;
            }
            if (!saw_abort) {
                if (spin < 12) {
                    cpu_relax();
                } else {
                    sched_yield();
                }
            }
        }
        if (job != nullptr) {
            process_job(ctx, w, job);
            continue;
        }

        if (atomic_load_explicit(&ctx->done_flag, memory_order_acquire) != 0 ||
            atomic_load_explicit(ctx->stop_flag, memory_order_relaxed) != 0) {
            break;
        }

        // 3. Lock-free futex / Darwin __ulock_wait parking (Dekker barrier)
        uint32_t seq = atomic_load_explicit(&ctx->park_seq, memory_order_acquire);
        atomic_fetch_add_explicit(&ctx->sleeping_count, 1, memory_order_seq_cst);

        if (atomic_load_explicit(&ctx->done_flag, memory_order_acquire) != 0 ||
            atomic_load_explicit(ctx->stop_flag, memory_order_relaxed) != 0) {
            atomic_fetch_sub_explicit(&ctx->sleeping_count, 1, memory_order_relaxed);
            break;
        }

        crg_dir_job_t *stolen = nullptr;
        for (;;) {
            bool ab = false;
            stolen = try_steal_once(ctx, w, &ab);
            if (stolen != nullptr || !ab) {
                break;
            }
        }
        if (stolen != nullptr) {
            atomic_fetch_sub_explicit(&ctx->sleeping_count, 1, memory_order_relaxed);
            process_job(ctx, w, stolen);
            continue;
        }

        if (atomic_load_explicit(&ctx->done_flag, memory_order_acquire) == 0 &&
            atomic_load_explicit(ctx->stop_flag, memory_order_relaxed) == 0) {
            futex_wait(&ctx->park_seq, seq);
        }
        atomic_fetch_sub_explicit(&ctx->sleeping_count, 1, memory_order_relaxed);
    }

    // Wake sleeping peers if we exited via stop_flag (-q)
    if (atomic_load_explicit(ctx->stop_flag, memory_order_relaxed) != 0) {
        atomic_store_explicit(&ctx->done_flag, 1, memory_order_release);
        atomic_fetch_add_explicit(&ctx->park_seq, 1, memory_order_seq_cst);
        if (atomic_load_explicit(&ctx->sleeping_count, memory_order_relaxed) > 0) {
            futex_wake_all(&ctx->park_seq);
        }
    }

    // Flush any per-worker batched tiny output (--files / -l / -c / --files-without-match)
    crg_search_worker_flush(&w->sw, ctx->out);

    return nullptr;
}

// -----------------------------------------------------------------------------
// Worker init/destroy, topology & path helpers
// -----------------------------------------------------------------------------

static bool worker_init(crg_worker_t *w, crg_walk_ctx_t *ctx, uint32_t id, bool parallel) {
    memset(w, 0, sizeof(*w));
    w->ctx = ctx;
    w->id = id;
    w->rng_state = (id + 1u) * 0x9e3779b9u + 0x85ebca6bu;
#if defined(__linux__) && CRG_USE_IO_URING
    w->uring.fd = -1;
#endif

    if (ctx->cfg->follow_symlinks || effective_sort_mode(ctx->cfg) != CRG_SORT_NONE) {
        crg_arena_init(&w->arena, CRG_ARENA_BLOCK_SIZE);
    }

    if (parallel && !crg_deque_init(&w->deque, 256)) {
        return false;
    }

    if (!crg_search_worker_init(&w->sw, ctx->pat)) {
        if (parallel) {
            crg_deque_destroy(&w->deque);
        }
        return false;
    }
    w->sw.use_batch_out = ctx->use_batch_out;

    return true;
}

#if !CRG_FAST_EXIT_ALLOWED
static void worker_drain_jobs(crg_walk_ctx_t *ctx, crg_worker_t *w, bool parallel) {
    if (parallel) {
        void *item = nullptr;
        while ((item = crg_deque_pop(&w->deque)) != nullptr) {
            crg_dir_job_t *job = (crg_dir_job_t *)item;
            pin_unref(ctx, job->parent_pin);
            if (job->ignore_frame != nullptr) {
                crg_ignore_frame_release(job->ignore_frame);
            }
            free(job);
        }
    } else if (w->serial_stack != nullptr) {
        for (size_t i = 0; i < w->serial_len; ++i) {
            crg_dir_job_t *job = w->serial_stack[i];
            pin_unref(ctx, job->parent_pin);
            if (job->ignore_frame != nullptr) {
                crg_ignore_frame_release(job->ignore_frame);
            }
            free(job);
        }
        w->serial_len = 0;
    }
}
#endif

static void worker_destroy(crg_worker_t *w, bool parallel) {
    if (parallel) {
        crg_deque_destroy(&w->deque);
    } else {
        free(w->serial_stack);
    }
    free(w->dir_buf);
    free(w->dir_buf2);
    free(w->big_dir_buf);
    free(w->cur_path);
    free(w->tmp_path);
    free(w->subs);
    free(w->sub_names);
    free(w->collected);
#if defined(__linux__) && CRG_USE_IO_URING
    uring_destroy(&w->uring);
#endif
    crg_search_worker_destroy(&w->sw);
    crg_arena_destroy(&w->arena);
}

static bool resolve_abs_path(const char *path, char out[PATH_MAX]) {
    if (realpath(path, out) != nullptr) {
        return true;
    }
    if (path[0] == '/') {
        snprintf(out, PATH_MAX, "%s", path);
        return true;
    }
    char cwd[PATH_MAX];
    if (getcwd(cwd, sizeof(cwd)) == nullptr) {
        snprintf(out, PATH_MAX, "%s", path);
        return false;
    }
    if (strcmp(path, ".") == 0) {
        snprintf(out, PATH_MAX, "%s", cwd);
    } else {
        size_t clen = strlen(cwd);
        size_t plen = strlen(path);
        bool need_sep = (clen > 0 && cwd[clen - 1] != '/');
        size_t pos = 0;
        if (clen >= PATH_MAX) {
            clen = PATH_MAX - 1;
        }
        memcpy(out, cwd, clen);
        pos = clen;
        if (need_sep && pos + 1 < PATH_MAX) {
            out[pos++] = '/';
        }
        if (pos + 1 < PATH_MAX) {
            size_t avail = PATH_MAX - 1 - pos;
            if (plen > avail) {
                plen = avail;
            }
            memcpy(out + pos, path, plen);
            pos += plen;
        }
        out[pos] = '\0';
    }
    return true;
}

static bool detect_in_git_repo(const char *abs_dir, bool check_parents) {
    char buf[PATH_MAX];
    size_t len = strlen(abs_dir);
    if (len == 0 || len + 6 >= sizeof(buf)) {
        return false;
    }
    memcpy(buf, abs_dir, len);
    buf[len] = '\0';

    for (;;) {
        size_t cur_len = strlen(buf);
        if (cur_len + 6 < sizeof(buf)) {
            if (cur_len == 1 && buf[0] == '/') {
                memcpy(buf + 1, ".git", 5);
                return access(buf, F_OK) == 0;
            }
            buf[cur_len] = '/';
            memcpy(buf + cur_len + 1, ".git", 5);
            if (access(buf, F_OK) == 0) {
                return true;
            }
            buf[cur_len] = '\0';
        }
        if (!check_parents) {
            return false;
        }
        char *slash = strrchr(buf, '/');
        if (slash == nullptr) {
            return false;
        }
        if (slash == buf) {
            buf[1] = '\0';
        } else {
            *slash = '\0';
        }
    }
}

#if defined(__linux__)
CRG_COLD static ssize_t linux_read_sysfs_small(const char *path, char *buf, size_t buf_sz) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        return -1;
    }
    ssize_t total = 0;
    while ((size_t)total + 1u < buf_sz) {
        ssize_t n = read(fd, buf + total, buf_sz - 1u - (size_t)total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            close(fd);
            return -1;
        }
        if (n == 0) {
            break;
        }
        total += n;
    }
    close(fd);
    buf[total] = '\0';
    return total;
}

CRG_COLD static bool linux_parse_uint(const char **pp, uint32_t *out) {
    const char *p = *pp;
    if (*p < '0' || *p > '9') {
        return false;
    }
    uint32_t val = 0;
    while (*p >= '0' && *p <= '9') {
        uint32_t digit = (uint32_t)(*p - '0');
        if (val <= (UINT32_MAX - digit) / 10u) {
            val = val * 10u + digit;
        } else {
            val = UINT32_MAX;
        }
        p++;
    }
    *pp = p;
    *out = val;
    return true;
}

CRG_COLD static bool linux_parse_cpulist(const char *s, cpu_set_t *out) {
    CPU_ZERO(out);
    const char *p = s;
    while (*p != '\0') {
        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r' || *p == ',') {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        uint32_t lo = 0;
        if (!linux_parse_uint(&p, &lo)) {
            return false;
        }
        uint32_t hi = lo;
        if (*p == '-') {
            p++;
            if (!linux_parse_uint(&p, &hi) || hi < lo) {
                return false;
            }
        }
        for (uint32_t c = lo; c <= hi && c < (uint32_t)CPU_SETSIZE; ++c) {
            CPU_SET((int)c, out);
        }
        while (*p == ' ' || *p == '\t') {
            p++;
        }
        if (*p == ',') {
            p++;
        } else if (*p == '\n' || *p == '\r' || *p == '\0') {
            break;
        } else {
            return false;
        }
    }
    return CPU_COUNT(out) > 0;
}

CRG_COLD static void linux_detect_hybrid_topology(crg_walk_ctx_t *ctx, uint32_t *base_out,
                                                  uint32_t *max_out) {
    cpu_set_t orig_mask;
    CPU_ZERO(&orig_mask);
    if (sched_getaffinity(0, sizeof(orig_mask), &orig_mask) != 0) {
        long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
        if (ncpu < 1) {
            ncpu = 1;
        }
        uint32_t t = (ncpu > 32) ? 32u : (uint32_t)ncpu;
        *base_out = t;
        *max_out = t;
        return;
    }

    int allowed_i = CPU_COUNT(&orig_mask);
    if (allowed_i <= 0) {
        long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
        if (ncpu < 1) {
            ncpu = 1;
        }
        uint32_t t = (ncpu > 32) ? 32u : (uint32_t)ncpu;
        *base_out = t;
        *max_out = t;
        return;
    }
    uint32_t allowed_cpus = (uint32_t)allowed_i;

    cpu_set_t pcore_mask;
    CPU_ZERO(&pcore_mask);
    bool found_pcores = false;

    char cpulist_buf[512];
    if (linux_read_sysfs_small("/sys/devices/cpu_core/cpus", cpulist_buf, sizeof(cpulist_buf)) >
        0) {
        cpu_set_t raw_pcores;
        if (linux_parse_cpulist(cpulist_buf, &raw_pcores)) {
            CPU_AND(&pcore_mask, &raw_pcores, &orig_mask);
            found_pcores = true;
        }
    }

    if (!found_pcores && allowed_cpus >= 2 && allowed_cpus <= 256) {
        int cpu_ids[256];
        uint32_t caps[256];
        uint32_t seen = 0;
        uint32_t valid = 0;
        uint32_t min_cap = UINT32_MAX;
        uint32_t max_cap = 0;
        bool cap_supported = true;

        for (int cpu = 0; cpu < CPU_SETSIZE && seen < allowed_cpus; ++cpu) {
            if (!CPU_ISSET(cpu, &orig_mask)) {
                continue;
            }
            seen++;
            char path[64];
            snprintf(path, sizeof(path), "/sys/devices/system/cpu/cpu%d/cpu_capacity", cpu);
            char cap_buf[32];
            if (linux_read_sysfs_small(path, cap_buf, sizeof(cap_buf)) <= 0) {
                if (valid == 0) {
                    cap_supported = false;
                    break;
                }
                continue;
            }
            const char *p = cap_buf;
            while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') {
                p++;
            }
            uint32_t cap = 0;
            if (!linux_parse_uint(&p, &cap) || cap == 0) {
                continue;
            }
            cpu_ids[valid] = cpu;
            caps[valid] = cap;
            valid++;
            if (cap < min_cap) {
                min_cap = cap;
            }
            if (cap > max_cap) {
                max_cap = cap;
            }
        }

        if (cap_supported && valid >= 2 && min_cap < max_cap) {
            CPU_ZERO(&pcore_mask);
            for (uint32_t i = 0; i < valid; ++i) {
                if (caps[i] == max_cap) {
                    CPU_SET(cpu_ids[i], &pcore_mask);
                }
            }
            found_pcores = true;
        }
    }

    uint32_t pcore_count = found_pcores ? (uint32_t)CPU_COUNT(&pcore_mask) : 0u;
    if (pcore_count >= 2 && pcore_count < allowed_cpus) {
        ctx->linux_hybrid_affinity = true;
        ctx->linux_pcore_mask = pcore_mask;
        ctx->linux_orig_mask = orig_mask;
        *base_out = (pcore_count > 12u) ? 12u : pcore_count;
        *max_out = (allowed_cpus > 18u) ? 18u : allowed_cpus;
        if (*max_out < *base_out) {
            *max_out = *base_out;
        }
        return;
    }

    *base_out = (allowed_cpus > 12u) ? 12u : allowed_cpus;
    *max_out = (allowed_cpus > 18u) ? 18u : allowed_cpus;
}
#endif

static void choose_thread_counts(crg_walk_ctx_t *ctx, uint32_t *base_out, uint32_t *max_out) {
    const crg_config_t *cfg = ctx->cfg;
    if (cfg->threads > 0) {
        *base_out = cfg->threads;
        *max_out = cfg->threads;
        return;
    }
    if (cfg->max_depth <= 1 && cfg->path_count <= 1) {
        *base_out = 1;
        *max_out = 1;
        return;
    }
#if defined(__linux__)
    linux_detect_hybrid_topology(ctx, base_out, max_out);
#elif defined(__APPLE__)
    int32_t logical_cpu = 0;
    size_t sz = sizeof(logical_cpu);
    long ncpu = 0;
    if (sysctlbyname("hw.logicalcpu", &logical_cpu, &sz, nullptr, 0) == 0 && logical_cpu > 0) {
        ncpu = (long)logical_cpu;
    } else {
        ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    }
    if (ncpu < 1) {
        ncpu = 1;
    }
    uint32_t base = (ncpu > 12) ? 12u : (uint32_t)ncpu;
    uint32_t max_t = (ncpu > 18) ? 18u : (uint32_t)ncpu;
    if (max_t < base) {
        max_t = base;
    }
    *base_out = base;
    *max_out = max_t;
#else
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    if (ncpu < 1) {
        ncpu = 1;
    }
    *base_out = (ncpu > 12) ? 12u : (uint32_t)ncpu;
    *max_out = (ncpu > 18) ? 18u : (uint32_t)ncpu;
#endif
}

static int cmp_path_components(const char *a, const char *b) {
    for (;;) {
        unsigned char ca = (unsigned char)*a;
        unsigned char cb = (unsigned char)*b;
        if (ca == cb) {
            if (ca == '\0') {
                return 0;
            }
            a++;
            b++;
            continue;
        }
        int va = (ca == '\0') ? -2 : (ca == '/') ? -1 : (int)ca;
        int vb = (cb == '\0') ? -2 : (cb == '/') ? -1 : (int)cb;
        return (va < vb) ? -1 : 1;
    }
}

static int cmp_collected_file(const void *a, const void *b) {
    const crg_collected_file_t *fa = (const crg_collected_file_t *)a;
    const crg_collected_file_t *fb = (const crg_collected_file_t *)b;
    return cmp_path_components(fa->path, fb->path);
}

static int cmp_collected_file_rev(const void *a, const void *b) {
    const crg_collected_file_t *fa = (const crg_collected_file_t *)a;
    const crg_collected_file_t *fb = (const crg_collected_file_t *)b;
    return cmp_path_components(fb->path, fa->path);
}

static int cmp_collected_time(const void *a, const void *b) {
    const crg_collected_file_t *fa = (const crg_collected_file_t *)a;
    const crg_collected_file_t *fb = (const crg_collected_file_t *)b;
    if (fa->sort_sec != fb->sort_sec) {
        return (fa->sort_sec < fb->sort_sec) ? -1 : 1;
    }
    if (fa->sort_nsec != fb->sort_nsec) {
        return (fa->sort_nsec < fb->sort_nsec) ? -1 : 1;
    }
    return cmp_path_components(fa->path, fb->path);
}

static int cmp_collected_time_rev(const void *a, const void *b) {
    return -cmp_collected_time(a, b);
}

static void search_explicit_file(const crg_config_t *cfg, const crg_pattern_t *pat,
                                 crg_output_t *out, crg_search_worker_t *sw, const char *path,
                                 size_t path_len, mode_t mode, uint64_t known_size,
                                 bool has_known_size, _Atomic uint8_t *stop_flag) {
    if (cfg->list_files) {
        atomic_store_explicit(&out->found_any, 1, memory_order_relaxed);
        if (cfg->quiet) {
            if (!cfg->stats) {
                atomic_store_explicit(stop_flag, 1, memory_order_relaxed);
            }
            return;
        }
        if (sw->use_batch_out) {
            crg_fmt_path_line(&sw->batch_out, cfg, path, path_len);
            if (CRG_UNLIKELY(sw->batch_out.len >= CRG_BATCH_OUT_THRESHOLD)) {
                crg_output_flush_buf(out, &sw->batch_out, false);
            }
        } else {
            crg_buf_reset(&sw->out_buf);
            crg_fmt_path_line(&sw->out_buf, cfg, path, path_len);
            crg_output_flush_file(out, sw->out_buf.data, sw->out_buf.len, false);
        }
        return;
    }
    _Atomic uint8_t local_stop = 0;
    _Atomic uint8_t *sf = cfg->stats ? &local_stop : stop_flag;
    if (S_ISREG(mode)) {
        crg_search_file_at_sized(cfg, pat, out, sw, AT_FDCWD, path, path, path_len, true,
                                 known_size, has_known_size, sf);
    } else {
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) {
            if (!cfg->no_messages) {
                fprintf(stderr, "crg: %s: %s\n", path, strerror(errno));
            }
            atomic_store_explicit(&out->had_error, 1, memory_order_relaxed);
            return;
        }
        crg_search_fd(cfg, pat, out, sw, fd, path, path_len, true, sf);
        close(fd);
    }
}

// -----------------------------------------------------------------------------
// Public entry point
// -----------------------------------------------------------------------------

int crg_walk_and_search(const crg_config_t *cfg, const crg_pattern_t *pat, crg_output_t *out,
                        _Atomic uint8_t *stop_flag) {
    // Fast path 1: stdin (zero extra threads)
    if (cfg->search_stdin && !cfg->list_files) {
        crg_search_worker_t sw;
        (void)crg_search_worker_init(&sw, pat);
        crg_search_fd(cfg, pat, out, &sw, STDIN_FILENO, "<stdin>", 7, true, stop_flag);
        crg_search_worker_destroy(&sw);
        return 0;
    }

    // Fast path 2: single explicit non-directory file or "-" (zero extra threads, except >= 8 MiB parallel)
    if (cfg->path_count == 1) {
        const char *raw_path = cfg->paths[0];
        if (strcmp(raw_path, "-") == 0) {
            crg_config_t local_cfg = *cfg;
            if (!local_cfg.filename_set) {
                local_cfg.show_filename = false;
                local_cfg.heading = false;
            }
            crg_search_worker_t sw;
            (void)crg_search_worker_init(&sw, pat);
            crg_search_fd(&local_cfg, pat, out, &sw, STDIN_FILENO, "<stdin>", 7, true, stop_flag);
            crg_search_worker_destroy(&sw);
            return 0;
        }
        struct stat st;
        int rc = stat(raw_path, &st);
        if (rc != 0 && !cfg->follow_symlinks) {
            rc = lstat(raw_path, &st);
        }
        if (rc != 0) {
            if (!cfg->no_messages) {
                fprintf(stderr, "crg: %s: %s\n", raw_path, strerror(errno));
            }
            atomic_store_explicit(&out->had_error, 1, memory_order_relaxed);
            return 0;
        }
        if (!S_ISDIR(st.st_mode)) {
            crg_config_t local_cfg = *cfg;
            if (!local_cfg.filename_set) {
                local_cfg.show_filename = false;
                local_cfg.heading = false;
            }
            crg_search_worker_t sw;
            (void)crg_search_worker_init(&sw, pat);
            bool has_sz = S_ISREG(st.st_mode) && st.st_size >= 0;
            uint64_t sz = has_sz ? (uint64_t)st.st_size : 0;
            search_explicit_file(&local_cfg, pat, out, &sw, raw_path, strlen(raw_path), st.st_mode,
                                 sz, has_sz, stop_flag);
            crg_search_worker_destroy(&sw);
            return 0;
        }
    }

    // General directory walker (+ mixed explicit files)
    crg_walk_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.cfg = cfg;
    ctx.pat = pat;
    ctx.out = out;
    ctx.stop_flag = stop_flag;

    crg_sort_mode_t smode = effective_sort_mode(cfg);
    bool do_sort = (smode != CRG_SORT_NONE);

    ctx.pat_min_len = (pat != nullptr) ? crg_pattern_min_len(pat) : 0;
    ctx.can_skip_short_files = (ctx.pat_min_len > 0) && !cfg->invert_match && !cfg->passthru &&
                               !cfg->files_without_match && !cfg->include_zero &&
                               !cfg->list_files && !cfg->stats && !cfg->json_output;
    ctx.use_batch_out = !do_sort && !cfg->heading && !cfg->json_output &&
                        (cfg->list_files || cfg->files_with_matches || cfg->files_without_match ||
                         cfg->count_only || cfg->count_matches);

    ctx.need_prescan = !cfg->no_ignore && !(cfg->no_ignore_dot && cfg->no_ignore_vcs);
    ctx.skip_ignore_checks =
        cfg->no_ignore && cfg->glob_count == 0 && (cfg->no_ignore_files || cfg->ignore_file_count == 0);
    ctx.skip_file_allowed =
        (cfg->glob_count == 0 && cfg->type_count == 0 && cfg->type_not_count == 0);

#if defined(__linux__)
    atomic_init(&ctx.use_noatime, 1);
    atomic_init(&ctx.use_openat2, (cfg->one_file_system && !cfg->follow_symlinks) ? 1 : 0);
#if CRG_USE_IO_URING
    atomic_init(&ctx.uring_disabled, 0);
#endif
#endif

    choose_thread_counts(&ctx, &ctx.base_threads, &ctx.max_threads);
    bool parallel = (ctx.max_threads > 1);
    if (ctx.max_threads > ctx.base_threads) {
        ctx.start_ns = monotonic_ns();
    }

    int32_t max_pins = CRG_MAX_PINNED_FDS;
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY) {
        int64_t safe = (int64_t)rl.rlim_cur - ((int64_t)ctx.max_threads * 4 + 64);
        if (safe < 0) {
            safe = 0;
        }
        if (safe < max_pins) {
            max_pins = (int32_t)safe;
        }
    }
    ctx.max_pinned_fds = max_pins;

    atomic_init(&ctx.thread_cap, ctx.base_threads);
    atomic_init(&ctx.spawned_threads, 1);
    atomic_init(&ctx.active_jobs, 0);
    atomic_init(&ctx.pinned_fds, 0);
    atomic_init(&ctx.done_flag, 0);
    atomic_init(&ctx.sleeping_count, 0);
    atomic_init(&ctx.park_seq, 0);
    pthread_mutex_init(&ctx.spawn_mu, nullptr);

    void *wmem = nullptr;
    if (posix_memalign(&wmem, CRG_CACHE_LINE, (size_t)ctx.max_threads * sizeof(crg_worker_t)) !=
            0 ||
        wmem == nullptr) {
        pthread_mutex_destroy(&ctx.spawn_mu);
        return 1;
    }
    ctx.workers = (crg_worker_t *)wmem;

    if (parallel) {
        ctx.threads = (pthread_t *)calloc(ctx.max_threads, sizeof(pthread_t));
        if (ctx.threads == nullptr) {
            free(ctx.workers);
            pthread_mutex_destroy(&ctx.spawn_mu);
            return 1;
        }
    }

    if (!worker_init(&ctx.workers[0], &ctx, 0, parallel)) {
        free(ctx.threads);
        free(ctx.workers);
        pthread_mutex_destroy(&ctx.spawn_mu);
        return 1;
    }

    const char *default_root = ".";
    const char *const *roots = (cfg->path_count > 0) ? (const char *const *)cfg->paths : &default_root;
    size_t num_roots = (cfg->path_count > 0) ? cfg->path_count : 1;

    ctx.root_ictxs = (crg_ignore_ctx_t **)calloc(num_roots, sizeof(crg_ignore_ctx_t *));
    if (ctx.root_ictxs == nullptr) {
        worker_destroy(&ctx.workers[0], parallel);
        free(ctx.threads);
        free(ctx.workers);
        pthread_mutex_destroy(&ctx.spawn_mu);
        return 1;
    }

    size_t seeded = 0;
    for (size_t i = 0; i < num_roots; ++i) {
        if (CRG_UNLIKELY(atomic_load_explicit(stop_flag, memory_order_relaxed) != 0)) {
            break;
        }
        const char *raw_root = roots[i];
        if (strcmp(raw_root, "-") == 0) {
            crg_search_fd(cfg, pat, out, &ctx.workers[0].sw, STDIN_FILENO, "<stdin>", 7, true,
                          stop_flag);
            continue;
        }

        struct stat rst;
        int rc = stat(raw_root, &rst);
        if (rc != 0 && !cfg->follow_symlinks) {
            rc = lstat(raw_root, &rst);
        }
        if (rc != 0) {
            if (!cfg->no_messages) {
                fprintf(stderr, "crg: %s: %s\n", raw_root, strerror(errno));
            }
            atomic_store_explicit(&out->had_error, 1, memory_order_relaxed);
            continue;
        }

        if (!S_ISDIR(rst.st_mode)) {
            if (do_sort) {
                int64_t sort_sec = 0;
                int64_t sort_nsec = 0;
                if (smode != CRG_SORT_PATH) {
                    extract_sort_time(smode, AT_FDCWD, raw_root, &rst, cfg->follow_symlinks,
                                      &sort_sec, &sort_nsec);
                }
                (void)worker_collect_file(&ctx.workers[0], raw_root, strlen(raw_root), true,
                                          sort_sec, sort_nsec);
            } else {
                bool has_sz = S_ISREG(rst.st_mode) && rst.st_size >= 0;
                uint64_t sz = has_sz ? (uint64_t)rst.st_size : 0;
                search_explicit_file(cfg, pat, out, &ctx.workers[0].sw, raw_root, strlen(raw_root),
                                     rst.st_mode, sz, has_sz, stop_flag);
            }
            continue;
        }

        char abs_buf[PATH_MAX];
        (void)resolve_abs_path(raw_root, abs_buf);

        // Strip leading "./" ONLY when defaulting to "." (no explicit paths passed),
        // matching rg: `rg TODO` -> `src/main.c`, `rg TODO .` -> `./src/main.c`.
        char disp_buf[PATH_MAX];
        size_t rlen = strlen(raw_root);
        if (rlen >= sizeof(disp_buf)) {
            rlen = sizeof(disp_buf) - 1;
        }
        memcpy(disp_buf, raw_root, rlen);
        disp_buf[rlen] = '\0';
        while (rlen > 1 && disp_buf[rlen - 1] == '/') {
            disp_buf[--rlen] = '\0';
        }
        if (!cfg->has_explicit_paths && rlen == 1 && disp_buf[0] == '.') {
            disp_buf[0] = '\0';
            rlen = 0;
        }

        uint32_t dlen = (uint32_t)rlen;
        uint32_t rel_offset = 0;
        if (dlen > 0) {
            rel_offset = (disp_buf[dlen - 1] == '/') ? dlen : (dlen + 1u);
        }

        crg_ignore_ctx_t *ictx = nullptr;
        crg_ignore_frame_t *root_frame = nullptr;
        if (!ctx.skip_ignore_checks || !ctx.skip_file_allowed) {
            bool in_git = false;
            if (!cfg->no_ignore && !cfg->no_ignore_vcs) {
                in_git = detect_in_git_repo(abs_buf, !cfg->no_ignore_parent);
            }
            ictx = crg_ignore_ctx_new(cfg, abs_buf, in_git);
            if (ictx != nullptr) {
                ctx.root_ictxs[ctx.root_ictx_count++] = ictx;
                root_frame = crg_ignore_root_frame(ictx);
                if (root_frame != nullptr) {
                    crg_ignore_frame_retain(root_frame);
                }
            }
        }

        crg_dir_job_t *rjob =
            alloc_dir_job(ictx, disp_buf, dlen, "", 0, rel_offset, 0, root_frame, rst.st_dev,
                          nullptr, nullptr, true, rst.st_dev, rst.st_ino);
        if (rjob == nullptr) {
            if (root_frame != nullptr) {
                crg_ignore_frame_release(root_frame);
            }
            continue;
        }
        if (push_job(&ctx, &ctx.workers[0], rjob)) {
            seeded++;
        }
    }

    // Run parallel or serial traversal
    uint32_t joined_workers = 1;
    if (seeded > 0) {
        if (!parallel) {
            crg_worker_t *w0 = &ctx.workers[0];
            while (w0->serial_len > 0) {
                if (CRG_UNLIKELY(atomic_load_explicit(stop_flag, memory_order_relaxed) != 0)) {
                    break;
                }
                crg_dir_job_t *job = w0->serial_stack[--w0->serial_len];
                process_job(&ctx, w0, job);
            }
            crg_search_worker_flush(&w0->sw, out);
        } else {
            if (seeded > 1 &&
                atomic_load_explicit(&ctx.spawned_threads, memory_order_acquire) <
                    atomic_load_explicit(&ctx.thread_cap, memory_order_acquire)) {
                maybe_spawn_workers(&ctx, seeded);
            }
            (void)worker_main(&ctx.workers[0]);

            for (;;) {
                uint32_t cur_spawned =
                    atomic_load_explicit(&ctx.spawned_threads, memory_order_acquire);
                if (joined_workers >= cur_spawned) {
                    break;
                }
                while (joined_workers < cur_spawned) {
                    pthread_join(ctx.threads[joined_workers], nullptr);
                    joined_workers++;
                }
            }
        }
    } else {
        // Flush any batched output from explicit files when no directories were seeded
        crg_search_worker_flush(&ctx.workers[0].sw, out);
    }

    // --sort / --sortr: merge all collected paths, sort, and search/list sequentially
    if (CRG_UNLIKELY(do_sort)) {
        size_t total_files = 0;
        for (uint32_t i = 0; i < joined_workers; ++i) {
            total_files += ctx.workers[i].collected_len;
        }
        if (total_files > 0) {
            crg_collected_file_t *all =
                (crg_collected_file_t *)malloc(total_files * sizeof(crg_collected_file_t));
            if (all != nullptr) {
                size_t k = 0;
                for (uint32_t i = 0; i < joined_workers; ++i) {
                    size_t n = ctx.workers[i].collected_len;
                    if (n > 0) {
                        memcpy(all + k, ctx.workers[i].collected, n * sizeof(crg_collected_file_t));
                        k += n;
                    }
                }
                int (*cmp_fn)(const void *, const void *);
                if (smode == CRG_SORT_PATH) {
                    cmp_fn = cfg->sort_reverse ? cmp_collected_file_rev : cmp_collected_file;
                } else {
                    cmp_fn = cfg->sort_reverse ? cmp_collected_time_rev : cmp_collected_time;
                }
                qsort(all, total_files, sizeof(crg_collected_file_t), cmp_fn);

                crg_worker_t *w0 = &ctx.workers[0];
                crg_buf_reset(&w0->sw.out_buf);
                for (size_t i = 0; i < total_files; ++i) {
                    if (CRG_UNLIKELY(!cfg->stats &&
                                     atomic_load_explicit(stop_flag, memory_order_relaxed) != 0)) {
                        break;
                    }
                    if (cfg->list_files) {
                        atomic_store_explicit(&out->found_any, 1, memory_order_relaxed);
                        if (cfg->quiet) {
                            if (!cfg->stats) {
                                atomic_store_explicit(stop_flag, 1, memory_order_relaxed);
                                break;
                            }
                            continue;
                        }
                        crg_fmt_path_line(&w0->sw.out_buf, cfg, all[i].path, all[i].len);
                        if (w0->sw.out_buf.len >= 32768) {
                            crg_output_flush_file(out, w0->sw.out_buf.data, w0->sw.out_buf.len,
                                                  false);
                            crg_buf_reset(&w0->sw.out_buf);
                        }
                    } else {
                        _Atomic uint8_t local_stop = 0;
                        _Atomic uint8_t *sf = cfg->stats ? &local_stop : stop_flag;
                        crg_search_file_at(cfg, pat, out, &w0->sw, AT_FDCWD, all[i].path,
                                           all[i].path, all[i].len, all[i].is_explicit, sf);
                    }
                }
                if (cfg->list_files && !cfg->quiet && w0->sw.out_buf.len > 0) {
                    crg_output_flush_file(out, w0->sw.out_buf.data, w0->sw.out_buf.len, false);
                    crg_buf_reset(&w0->sw.out_buf);
                }
                free(all);
            }
        }
    }

#if CRG_FAST_EXIT_ALLOWED
    return 0;
#else
#if defined(__linux__)
    if (parallel && seeded > 0 && ctx.linux_hybrid_affinity) {
        (void)sched_setaffinity(0, sizeof(ctx.linux_orig_mask), &ctx.linux_orig_mask);
    }
#endif
    for (uint32_t i = 0; i < joined_workers; ++i) {
        worker_drain_jobs(&ctx, &ctx.workers[i], parallel);
    }
    for (uint32_t i = 0; i < joined_workers; ++i) {
        worker_destroy(&ctx.workers[i], parallel);
    }
    for (size_t i = 0; i < ctx.root_ictx_count; ++i) {
        crg_ignore_ctx_destroy(ctx.root_ictxs[i]);
    }
    free(ctx.root_ictxs);
    free(ctx.threads);
    free(ctx.workers);
    pthread_mutex_destroy(&ctx.spawn_mu);
    return 0;
#endif
}
