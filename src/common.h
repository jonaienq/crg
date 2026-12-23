#pragma once

#include <stdalign.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdckdint.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#if defined(__APPLE__) && defined(__aarch64__)
#define CRG_CACHE_LINE 128
#define CRG_PAGE_SIZE 16384
#else
#define CRG_CACHE_LINE 64
#define CRG_PAGE_SIZE 4096
#endif

#define CRG_LIKELY(x) __builtin_expect(!!(x), 1)
#define CRG_UNLIKELY(x) __builtin_expect(!!(x), 0)
#define CRG_INLINE static inline __attribute__((always_inline))
#define CRG_COLD __attribute__((cold, noinline))

#if defined(__has_feature)
#define CRG_HAS_ASAN_FEAT __has_feature(address_sanitizer)
#define CRG_HAS_TSAN_FEAT __has_feature(thread_sanitizer)
#define CRG_HAS_UBSAN_FEAT __has_feature(undefined_behavior_sanitizer)
#define CRG_HAS_MSAN_FEAT __has_feature(memory_sanitizer)
#else
#define CRG_HAS_ASAN_FEAT 0
#define CRG_HAS_TSAN_FEAT 0
#define CRG_HAS_UBSAN_FEAT 0
#define CRG_HAS_MSAN_FEAT 0
#endif

#if defined(NDEBUG) && !defined(CRG_PGO_GENERATE) && !defined(__SANITIZE_ADDRESS__) &&             \
    !defined(__SANITIZE_THREAD__) && !defined(__SANITIZE_UNDEFINED__) && !CRG_HAS_ASAN_FEAT &&     \
    !CRG_HAS_TSAN_FEAT && !CRG_HAS_UBSAN_FEAT && !CRG_HAS_MSAN_FEAT
#define CRG_FAST_EXIT_ALLOWED 1
#else
#define CRG_FAST_EXIT_ALLOWED 0
#endif

#ifndef CRG_VERSION
#define CRG_VERSION "0.1.0"
#endif

constexpr uint32_t CRG_MAX_DEPTH_HARD = 4096;

typedef struct {
    const char *ptr;
    size_t len;
} crg_strview_t;

CRG_INLINE unsigned char crg_ascii_tolower(unsigned char c) {
    return (c >= 'A' && c <= 'Z') ? (unsigned char)(c + 32) : c;
}

CRG_INLINE bool crg_ascii_has_upper(const char *s, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (c >= 'A' && c <= 'Z') {
            return true;
        }
    }
    return false;
}

CRG_INLINE bool crg_is_word_byte(unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
}

CRG_INLINE uint64_t crg_hash_bytes(const char *data, size_t len) {
    uint64_t h = 0xcbf29ce484222325ULL;
    const unsigned char *p = (const unsigned char *)data;
    for (size_t i = 0; i < len; ++i) {
        h ^= p[i];
        h *= 0x100000001b3ULL;
    }
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccdULL;
    h ^= h >> 33;
    return h;
}

CRG_INLINE uint64_t crg_hash_bytes_ci(const char *data, size_t len) {
    uint64_t h = 0xcbf29ce484222325ULL;
    const unsigned char *p = (const unsigned char *)data;
    for (size_t i = 0; i < len; ++i) {
        h ^= crg_ascii_tolower(p[i]);
        h *= 0x100000001b3ULL;
    }
    h ^= h >> 33;
    h *= 0xff51afd7ed558ccdULL;
    h ^= h >> 33;
    return h;
}

typedef struct crg_arena_block {
    struct crg_arena_block *prev;
    size_t cap;
    size_t used;
    alignas(16) unsigned char data[];
} crg_arena_block_t;

typedef struct {
    crg_arena_block_t *head;
    size_t default_block_size;
} crg_arena_t;

static inline void crg_arena_init(crg_arena_t *a, size_t block_size) {
    a->head = nullptr;
    a->default_block_size = block_size < 4096 ? 4096 : block_size;
}

static inline void crg_arena_destroy(crg_arena_t *a) {
    crg_arena_block_t *b = a->head;
    while (b != nullptr) {
        crg_arena_block_t *prev = b->prev;
        free(b);
        b = prev;
    }
    a->head = nullptr;
}

[[nodiscard]] static inline void *crg_arena_alloc_aligned(crg_arena_t *a, size_t size,
                                                          size_t align) {
    if (align < 8) {
        align = 8;
    }
    crg_arena_block_t *b = a->head;
    size_t aligned_used = 0;
    if (b != nullptr) {
        aligned_used = (b->used + (align - 1)) & ~(align - 1);
    }
    if (b == nullptr || aligned_used + size > b->cap) {
        size_t need = size + align;
        size_t cap = a->default_block_size;
        if (need > cap) {
            cap = (need + CRG_PAGE_SIZE - 1) & ~(size_t)(CRG_PAGE_SIZE - 1);
        }
        crg_arena_block_t *nb = (crg_arena_block_t *)malloc(sizeof(crg_arena_block_t) + cap);
        if (CRG_UNLIKELY(nb == nullptr)) {
            return nullptr;
        }
        nb->prev = b;
        nb->cap = cap;
        nb->used = 0;
        a->head = nb;
        b = nb;
        aligned_used = 0;
    }
    void *ptr = b->data + aligned_used;
    b->used = aligned_used + size;
    return ptr;
}

[[nodiscard]] static inline void *crg_arena_alloc(crg_arena_t *a, size_t size) {
    return crg_arena_alloc_aligned(a, size, 8);
}

[[nodiscard]] static inline char *crg_arena_strndup(crg_arena_t *a, const char *s, size_t len) {
    char *dst = (char *)crg_arena_alloc_aligned(a, len + 1, 1);
    if (CRG_UNLIKELY(dst == nullptr)) {
        return nullptr;
    }
    if (len > 0) {
        memcpy(dst, s, len);
    }
    dst[len] = '\0';
    return dst;
}
