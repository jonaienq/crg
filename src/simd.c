#include "simd.h"

#include <limits.h>
#include <string.h>

// Pure expression lowercase helper: avoids GCC's `always_inline` target-option mismatch
// when expanded inside __attribute__((target("avx2" / "avx512f,avx512bw"))) functions.
#define CRG_SIMD_TOLOWER_U8(c)                                                                  \
    ((unsigned char)(((unsigned char)(c) >= 'A' && (unsigned char)(c) <= 'Z')                   \
                         ? ((unsigned char)(c) + 32u)                                           \
                         : (unsigned char)(c)))

/* ============================================================================
 * Byte Frequency Table (English prose + source code heuristic, lower = rarer)
 * Used by crg_lit_finder_init to choose the 2 rarest byte positions in needle.
 * ============================================================================ */
static const uint8_t k_byte_freq[256] = {
    // 0x00..0x0F (control bytes; \t=0x09, \n=0x0A, \r=0x0D are common)
    10,  2,   2,   2,   2,   2,   2,   2,   2,   220, 245, 2,   2,   190, 2,   2,
    // 0x10..0x1F
    2,   2,   2,   2,   2,   2,   2,   2,   2,   2,   2,   2,   2,   2,   2,   2,
    // 0x20..0x2F: ' ' ! " # $ % & ' ( ) * + , - . /
    255, 115, 160, 120, 90,  85,  125, 145, 175, 175, 150, 130, 180, 175, 185, 180,
    // 0x30..0x3F: 0 1 2 3 4 5 6 7 8 9 : ; < = > ?
    165, 160, 150, 145, 140, 140, 135, 135, 135, 135, 165, 170, 145, 170, 150, 100,
    // 0x40..0x4F: @ A B C D E F G H I J K L M N O
    80,  160, 115, 145, 135, 165, 125, 120, 130, 155, 70,  95,  140, 135, 150, 155,
    // 0x50..0x5F: P Q R S T U V W X Y Z [ \ ] ^ _
    130, 65,  145, 155, 165, 130, 100, 115, 85,  110, 60,  135, 120, 135, 75,  195,
    // 0x60..0x6F: ` a b c d e f g h i j k l m n o
    85,  235, 145, 190, 195, 250, 170, 160, 210, 230, 95,  125, 200, 175, 228, 232,
    // 0x70..0x7F: p q r s t u v w x y z { | } ~ DEL
    168, 85,  220, 225, 240, 185, 135, 155, 110, 150, 80,  155, 115, 155, 70,  5,
    // 0x80..0xFF: non-ASCII UTF-8 bytes (rare in ASCII-heavy source code)
    15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,
    15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,
    15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,
    15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,
    20,  20,  20,  20,  20,  20,  20,  20,  20,  20,  20,  20,  20,  20,  20,  20,
    20,  20,  20,  20,  20,  20,  20,  20,  20,  20,  20,  20,  20,  20,  20,  20,
    20,  20,  20,  20,  20,  20,  20,  20,  20,  20,  20,  20,  20,  20,  20,  20,
    15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  10,
};

void crg_lit_finder_init(crg_lit_finder_t *f, const char *needle, size_t len, bool ci) {
    f->needle = needle;
    f->len = len;
    f->case_insensitive = ci;
    if (len == 0) {
        f->rare_off0 = 0;
        f->rare_off1 = 0;
        f->rare_b0 = 0;
        f->rare_b1 = 0;
        return;
    }
    if (len == 1) {
        uint8_t b = (uint8_t)needle[0];
        if (ci) {
            b = crg_ascii_tolower(b);
        }
        f->rare_off0 = 0;
        f->rare_off1 = 0;
        f->rare_b0 = b;
        f->rare_b1 = b;
        return;
    }

    size_t best0 = 0;
    uint8_t best0_rank = 255;
    for (size_t i = 0; i < len; ++i) {
        uint8_t b = (uint8_t)needle[i];
        if (ci) {
            b = crg_ascii_tolower(b);
        }
        uint8_t r = k_byte_freq[b];
        if (r < best0_rank) {
            best0_rank = r;
            best0 = i;
        }
    }

    uint8_t b0_val = (uint8_t)needle[best0];
    if (ci) {
        b0_val = crg_ascii_tolower(b0_val);
    }

    size_t best1 = (best0 == 0) ? (len - 1) : 0;
    uint8_t best1_rank = 255;
    bool best1_diff = false;
    for (size_t i = 0; i < len; ++i) {
        if (i == best0) {
            continue;
        }
        uint8_t b = (uint8_t)needle[i];
        if (ci) {
            b = crg_ascii_tolower(b);
        }
        uint8_t r = k_byte_freq[b];
        bool diff = (b != b0_val);
        if ((diff && !best1_diff) || (diff == best1_diff && r < best1_rank)) {
            best1_rank = r;
            best1 = i;
            best1_diff = diff;
        }
    }

    uint8_t b1_val = (uint8_t)needle[best1];
    if (ci) {
        b1_val = crg_ascii_tolower(b1_val);
    }

    f->rare_off0 = best0;
    f->rare_off1 = best1;
    f->rare_b0 = b0_val;
    f->rare_b1 = b1_val;
}

/* ============================================================================
 * 2-Byte Character-Class + Literal Transition Prefilter Helpers
 * ============================================================================ */
static void class_lit_fill_lut(crg_class_lit_t *cl) {
    memset(cl->lo_lut, 0, sizeof(cl->lo_lut));
    memset(cl->hi_lut, 0, sizeof(cl->hi_lut));
    for (unsigned h = 0; h < 8; ++h) {
        cl->hi_lut[h] = (uint8_t)(1u << h);
    }
    for (unsigned c = 0; c < 128; ++c) {
        bool match = false;
        switch (cl->cc) {
        case CRG_CC_DIGIT:
            match = (c >= '0' && c <= '9');
            break;
        case CRG_CC_SPACE:
            match = (c == ' ' || (c >= 0x09u && c <= 0x0Du));
            break;
        case CRG_CC_WORD:
            match = ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                     (c >= '0' && c <= '9') || c == '_');
            break;
        case CRG_CC_ALPHA:
            match = ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'));
            break;
        case CRG_CC_UPPER:
            match = (c >= 'A' && c <= 'Z');
            break;
        case CRG_CC_LOWER:
            match = (c >= 'a' && c <= 'z');
            break;
        case CRG_CC_RANGE:
            match = (c >= cl->range_lo && c <= cl->range_hi);
            break;
        case CRG_CC_LUT:
            break;
        }
        if (match) {
            cl->lo_lut[c & 0x0Fu] |= (uint8_t)(1u << (c >> 4));
        }
    }
}

void crg_class_lit_init(crg_class_lit_t *cl, crg_char_class_t cc, uint8_t lit, bool lit_is_second,
                        bool ci, bool allow_non_ascii) {
    memset(cl, 0, sizeof(*cl));
    cl->cc = cc;
    cl->lit = ci ? crg_ascii_tolower(lit) : lit;
    cl->lit_is_second = lit_is_second;
    cl->case_insensitive = ci;
    cl->allow_non_ascii = allow_non_ascii;
    switch (cc) {
    case CRG_CC_DIGIT:
        cl->range_lo = '0';
        cl->range_hi = '9';
        break;
    case CRG_CC_UPPER:
        cl->range_lo = 'A';
        cl->range_hi = 'Z';
        break;
    case CRG_CC_LOWER:
        cl->range_lo = 'a';
        cl->range_hi = 'z';
        break;
    default:
        break;
    }
    class_lit_fill_lut(cl);
}

void crg_class_lit_init_range(crg_class_lit_t *cl, uint8_t lo, uint8_t hi, uint8_t lit,
                              bool lit_is_second, bool ci, bool allow_non_ascii) {
    memset(cl, 0, sizeof(*cl));
    cl->cc = CRG_CC_RANGE;
    cl->lit = ci ? crg_ascii_tolower(lit) : lit;
    cl->range_lo = lo;
    cl->range_hi = (hi >= lo) ? hi : lo;
    cl->lit_is_second = lit_is_second;
    cl->case_insensitive = ci;
    cl->allow_non_ascii = allow_non_ascii;
    class_lit_fill_lut(cl);
}

void crg_class_lit_init_ascii_set(crg_class_lit_t *cl, const uint8_t ascii_bitmap[16], uint8_t lit,
                                  bool lit_is_second, bool ci, bool allow_non_ascii) {
    memset(cl, 0, sizeof(*cl));
    cl->cc = CRG_CC_LUT;
    cl->lit = ci ? crg_ascii_tolower(lit) : lit;
    cl->lit_is_second = lit_is_second;
    cl->case_insensitive = ci;
    cl->allow_non_ascii = allow_non_ascii;
    for (unsigned h = 0; h < 8; ++h) {
        cl->hi_lut[h] = (uint8_t)(1u << h);
    }
    for (unsigned c = 0; c < 128; ++c) {
        if ((ascii_bitmap[c >> 3] & (uint8_t)(1u << (c & 7u))) != 0) {
            cl->lo_lut[c & 0x0Fu] |= (uint8_t)(1u << (c >> 4));
        }
    }
}

[[maybe_unused]] static inline bool class_lit_match_byte_scalar(const crg_class_lit_t *cl,
                                                                uint8_t c) {
    if (c >= 0x80u) {
        return cl->allow_non_ascii;
    }
    switch (cl->cc) {
    case CRG_CC_DIGIT:
        return (uint8_t)(c - (uint8_t)'0') <= 9u;
    case CRG_CC_SPACE:
        return c == (uint8_t)' ' || (uint8_t)(c - 0x09u) <= 4u;
    case CRG_CC_WORD:
        return (uint8_t)((c | 0x20u) - (uint8_t)'a') <= 25u ||
               (uint8_t)(c - (uint8_t)'0') <= 9u || c == (uint8_t)'_';
    case CRG_CC_ALPHA:
        return (uint8_t)((c | 0x20u) - (uint8_t)'a') <= 25u;
    case CRG_CC_UPPER:
        return (uint8_t)(c - (uint8_t)'A') <= 25u;
    case CRG_CC_LOWER:
        return (uint8_t)(c - (uint8_t)'a') <= 25u;
    case CRG_CC_RANGE:
        return (uint8_t)(c - cl->range_lo) <= (uint8_t)(cl->range_hi - cl->range_lo);
    case CRG_CC_LUT:
        return (cl->lo_lut[c & 0x0Fu] & cl->hi_lut[c >> 4]) != 0;
    }
    return false;
}

[[maybe_unused]] static inline const char *class_lit_scan_tail(const crg_class_lit_t *cl,
                                                               const char *haystack, size_t start,
                                                               size_t limit) {
    const unsigned char *p = (const unsigned char *)haystack;
    const size_t lit_off = cl->lit_is_second ? 1u : 0u;
    const size_t cc_off = cl->lit_is_second ? 0u : 1u;
    const uint8_t lit = cl->lit;
    const uint8_t ci_mask = (cl->case_insensitive && lit >= 'a' && lit <= 'z') ? 0x20u : 0x00u;

    for (size_t i = start; i < limit; ++i) {
        if ((uint8_t)(p[i + lit_off] | ci_mask) == lit &&
            class_lit_match_byte_scalar(cl, p[i + cc_off])) {
            return haystack + i;
        }
    }
    return nullptr;
}

[[maybe_unused]] static const char *memchr_set_scalar(const char *hay, const uint8_t *set,
                                                      size_t set_len, size_t len) {
    if (len == 0 || set_len == 0) {
        return nullptr;
    }
    uint8_t tab[256] = {0};
    for (size_t k = 0; k < set_len; ++k) {
        tab[set[k]] = 1u;
    }
    const unsigned char *p = (const unsigned char *)hay;
    for (size_t i = 0; i < len; ++i) {
        if (tab[p[i]] != 0) {
            return hay + i;
        }
    }
    return nullptr;
}

/* ============================================================================
 * Slim (8-bucket) & Fat (16-bucket) Teddy Multi-Literal Prefilter
 * ============================================================================ */
bool crg_teddy_init(crg_teddy_t *t, const char *const *pats, const size_t *lens, size_t count,
                    bool ci) {
    if (t == nullptr || pats == nullptr || lens == nullptr || count == 0 ||
        count > CRG_TEDDY_MAX_PATTERNS) {
        return false;
    }

    memset(t, 0, sizeof(*t));
    size_t min_len = SIZE_MAX;
    for (size_t i = 0; i < count; ++i) {
        if (pats[i] == nullptr || lens[i] == 0) {
            return false;
        }
        if (lens[i] < min_len) {
            min_len = lens[i];
        }
    }

    // 3-byte fingerprint when min_len >= 3 and count >= 4 (cuts false positives ~10-50x);
    // 2-byte fingerprint when min_len >= 2; 1-byte otherwise.
    if (min_len >= 3 && count >= 4) {
        t->fp_len = 3u;
    } else if (min_len >= 2) {
        t->fp_len = 2u;
    } else {
        t->fp_len = 1u;
    }
    t->fat = (count > 8);
    t->case_insensitive = ci;
    t->min_len = min_len;
    t->count = count;

    const size_t num_buckets = t->fat ? 16u : 8u;
    for (size_t i = 0; i < count; ++i) {
        uint8_t bucket = (uint8_t)(i % num_buckets);
        uint8_t half_off = (bucket >= 8u) ? 16u : 0u;
        uint8_t bit = (uint8_t)(1u << (bucket & 7u));
        t->pats[i] = pats[i];
        t->pat_lens[i] = lens[i];
        t->bucket_ids[bucket][t->bucket_counts[bucket]++] = (uint8_t)i;

        for (uint8_t pos = 0; pos < t->fp_len; ++pos) {
            uint8_t c = (uint8_t)pats[i][pos];
            if (ci) {
                c = crg_ascii_tolower(c);
            }
            t->lo_masks[pos][half_off + (c & 0x0Fu)] |= bit;
            t->hi_masks[pos][half_off + (c >> 4)] |= bit;
            if (ci && c >= 'a' && c <= 'z') {
                uint8_t cu = (uint8_t)(c - 32u);
                t->lo_masks[pos][half_off + (cu & 0x0Fu)] |= bit;
                t->hi_masks[pos][half_off + (cu >> 4)] |= bit;
            }
        }
    }

    return true;
}

// Shared scalar Teddy verification at a single candidate position `pos`.
// Checks all buckets set in 16-bit `bm`; returns longest match at `pos` (deterministic).
static inline bool teddy_verify_at_scalar_eq(const crg_teddy_t *t, const char *haystack, size_t len,
                                             size_t pos, uint16_t bm, size_t *out_start,
                                             size_t *out_end) {
    const size_t rem = len - pos;
    bool found = false;
    size_t best_len = 0;
    unsigned m = (unsigned)bm;
    while (m != 0) {
        unsigned b = (unsigned)__builtin_ctz(m);
        m &= m - 1u;
        const uint8_t cnt = t->bucket_counts[b];
        const uint8_t *ids = t->bucket_ids[b];
        for (uint8_t j = 0; j < cnt; ++j) {
            uint8_t pid = ids[j];
            size_t plen = t->pat_lens[pid];
            if (plen > rem || (found && plen <= best_len)) {
                continue;
            }
            bool eq = false;
            if (t->case_insensitive) {
                eq = crg_simd_eq_ci(haystack + pos, t->pats[pid], plen);
            } else {
                eq = (memcmp(haystack + pos, t->pats[pid], plen) == 0);
            }
            if (eq) {
                found = true;
                best_len = plen;
            }
        }
    }
    if (found) {
        *out_start = pos;
        *out_end = pos + best_len;
        return true;
    }
    return false;
}

// Compute full 16-bit candidate bucket mask at position `pos` (for scalar tail & SVE2 verify)
static inline uint16_t teddy_mask_at_scalar(const crg_teddy_t *t, const unsigned char *p,
                                            size_t pos) {
    uint8_t c0 = p[pos];
    uint8_t lo = t->lo_masks[0][c0 & 0x0Fu] & t->hi_masks[0][c0 >> 4];
    uint8_t hi = t->fat ? (uint8_t)(t->lo_masks[0][16u + (c0 & 0x0Fu)] &
                                    t->hi_masks[0][16u + (c0 >> 4)])
                        : 0u;
    if (t->fp_len >= 2u) {
        uint8_t c1 = p[pos + 1];
        lo &= t->lo_masks[1][c1 & 0x0Fu] & t->hi_masks[1][c1 >> 4];
        if (t->fat) {
            hi &= t->lo_masks[1][16u + (c1 & 0x0Fu)] & t->hi_masks[1][16u + (c1 >> 4)];
        }
        if (t->fp_len == 3u) {
            uint8_t c2 = p[pos + 2];
            lo &= t->lo_masks[2][c2 & 0x0Fu] & t->hi_masks[2][c2 >> 4];
            if (t->fat) {
                hi &= t->lo_masks[2][16u + (c2 & 0x0Fu)] & t->hi_masks[2][16u + (c2 >> 4)];
            }
        }
    }
    return (uint16_t)((unsigned)lo | ((unsigned)hi << 8));
}

// Scalar Teddy scan for tail positions [start_pos .. limit)
[[maybe_unused]] static inline bool teddy_scan_tail(const crg_teddy_t *t, const char *haystack,
                                                    size_t len, size_t start_pos, size_t limit,
                                                    size_t *out_start, size_t *out_end) {
    const unsigned char *p = (const unsigned char *)haystack;
    for (size_t pos = start_pos; pos < limit; ++pos) {
        uint16_t bm = teddy_mask_at_scalar(t, p, pos);
        if (CRG_UNLIKELY(bm != 0)) {
            if (teddy_verify_at_scalar_eq(t, haystack, len, pos, bm, out_start, out_end)) {
                return true;
            }
        }
    }
    return false;
}

/* ============================================================================
 * Multi-Architecture SIMD Primitives
 *   - x86-64: AVX-512BW (64B) / AVX2 (32B) / SSE2 (16B)
 *             Compile-time direct calls when built with -march=native,
 *             portable one-time runtime CPU dispatch (glibc + static musl safe)
 *             when built without AVX2/AVX-512.
 *   - ARM64:  SVE2 (predicated, zero scalar tail) via compile-time direct calls
 *             when __ARM_FEATURE_SVE2, one-time startup runtime dispatch via
 *             getauxval(AT_HWCAP2) & HWCAP2_SVE2 on portable Linux aarch64 builds,
 *             and NEON (16B, 64B unrolled) everywhere else (Apple Silicon, etc.).
 *   - RISC-V: RVV 1.0 (<riscv_vector.h>) predicated byte search.
 *   - Other:  Portable scalar C23 fallback.
 * ============================================================================ */

#if defined(__x86_64__)
#include <immintrin.h>

#if defined(__AVX512BW__)
#define CRG_X86_COMPILE_AVX512 1
#define CRG_X86_COMPILE_AVX2 0
#define CRG_X86_RUNTIME_DISPATCH 0
#define CRG_TARGET_AVX512
#elif defined(__AVX2__)
#define CRG_X86_COMPILE_AVX512 0
#define CRG_X86_COMPILE_AVX2 1
#define CRG_X86_RUNTIME_DISPATCH 0
#define CRG_TARGET_AVX2
#else
#define CRG_X86_COMPILE_AVX512 0
#define CRG_X86_COMPILE_AVX2 0
#define CRG_X86_RUNTIME_DISPATCH 1
#define CRG_TARGET_AVX512 __attribute__((target("avx512f,avx512bw")))
#define CRG_TARGET_AVX2 __attribute__((target("avx2")))
#include <pthread.h>
#if !defined(CRG_X86_USE_BUILTIN_CPU)
#if defined(__has_builtin)
#if __has_builtin(__builtin_cpu_supports)
#define CRG_X86_USE_BUILTIN_CPU 1
#else
#define CRG_X86_USE_BUILTIN_CPU 0
#endif
#elif defined(__GNUC__)
#define CRG_X86_USE_BUILTIN_CPU 1
#else
#define CRG_X86_USE_BUILTIN_CPU 0
#endif
#endif
#if !CRG_X86_USE_BUILTIN_CPU
#include <cpuid.h>
#endif
#endif

// Exact branchless ASCII tolower for ALL 256 byte values (0x00..0xFF):
#define CRG_SSE2_TOLOWER(v)                                                                     \
    _mm_or_si128(                                                                               \
        (v),                                                                                    \
        _mm_and_si128(                                                                          \
            _mm_cmpgt_epi8(_mm_set1_epi8((char)(-128 + 26)),                                    \
                           _mm_sub_epi8((v), _mm_set1_epi8((char)('A' - 128)))),                \
            _mm_set1_epi8(0x20)))

#define CRG_AVX2_TOLOWER(v)                                                                     \
    _mm256_or_si256(                                                                            \
        (v),                                                                                    \
        _mm256_and_si256(                                                                       \
            _mm256_cmpgt_epi8(_mm256_set1_epi8((char)(-128 + 26)),                              \
                              _mm256_sub_epi8((v), _mm256_set1_epi8((char)('A' - 128)))),       \
            _mm256_set1_epi8(0x20)))

/* ----------------------------------------------------------------------------
 * x86-64 AVX-512BW (64 B/cycle, with 32B AVX2 + 16B SSE2 + scalar tails)
 * ---------------------------------------------------------------------------- */
#if CRG_X86_COMPILE_AVX512 || CRG_X86_RUNTIME_DISPATCH

static inline CRG_TARGET_AVX512 __m512i avx512_ascii_tolower(__m512i v) {
    __mmask64 ge_a = _mm512_cmpge_epu8_mask(v, _mm512_set1_epi8('A'));
    __mmask64 le_z = _mm512_cmple_epu8_mask(v, _mm512_set1_epi8('Z'));
    __mmask64 is_upper = (__mmask64)(ge_a & le_z);
    return _mm512_mask_add_epi8(v, is_upper, v, _mm512_set1_epi8(0x20));
}

static CRG_TARGET_AVX512 const char *simd_memchr_avx512(const char *hay, uint8_t needle,
                                                        size_t len) {
    if (len == 0) {
        return nullptr;
    }
    const unsigned char *p = (const unsigned char *)hay;
    size_t i = 0;
    if (len >= 64) {
        __m512i vn = _mm512_set1_epi8((char)needle);
        for (; i + 64 <= len; i += 64) {
            __m512i chunk = _mm512_loadu_si512((const void *)(p + i));
            uint64_t mask = (uint64_t)_mm512_cmpeq_epi8_mask(chunk, vn);
            if (mask != 0) {
                return (const char *)(p + i + (size_t)__builtin_ctzll((unsigned long long)mask));
            }
        }
    }
    if (i + 32 <= len) {
        __m256i vn = _mm256_set1_epi8((char)needle);
        __m256i chunk = _mm256_loadu_si256((const __m256i *)(const void *)(p + i));
        uint32_t mask = (uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(chunk, vn));
        if (mask != 0) {
            return (const char *)(p + i + (size_t)__builtin_ctz(mask));
        }
        i += 32;
    }
    if (i + 16 <= len) {
        __m128i vn = _mm_set1_epi8((char)needle);
        __m128i chunk = _mm_loadu_si128((const __m128i *)(const void *)(p + i));
        uint32_t mask = (uint32_t)_mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vn));
        if (mask != 0) {
            return (const char *)(p + i + (size_t)__builtin_ctz(mask));
        }
        i += 16;
    }
    for (; i < len; ++i) {
        if (p[i] == needle) {
            return (const char *)(p + i);
        }
    }
    return nullptr;
}

static CRG_TARGET_AVX512 const char *simd_memrchr_avx512(const char *hay, uint8_t needle,
                                                         size_t len) {
    if (len == 0) {
        return nullptr;
    }
    const unsigned char *p = (const unsigned char *)hay;
    size_t i = len;
    if (i >= 64) {
        __m512i tv = _mm512_set1_epi8((char)needle);
        while (i >= 64) {
            i -= 64;
            __m512i chunk = _mm512_loadu_si512((const void *)(p + i));
            uint64_t mask = (uint64_t)_mm512_cmpeq_epi8_mask(chunk, tv);
            if (mask != 0) {
                int hi_bit = 63 - __builtin_clzll((unsigned long long)mask);
                return (const char *)(p + i + (size_t)hi_bit);
            }
        }
    }
    if (i >= 32) {
        i -= 32;
        __m256i tv = _mm256_set1_epi8((char)needle);
        __m256i chunk = _mm256_loadu_si256((const __m256i *)(const void *)(p + i));
        uint32_t mask = (uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(chunk, tv));
        if (mask != 0) {
            int hi_bit = 31 - __builtin_clz(mask);
            return (const char *)(p + i + (size_t)hi_bit);
        }
    }
    if (i >= 16) {
        i -= 16;
        __m128i tv = _mm_set1_epi8((char)needle);
        __m128i chunk = _mm_loadu_si128((const __m128i *)(const void *)(p + i));
        uint32_t mask = (uint32_t)_mm_movemask_epi8(_mm_cmpeq_epi8(chunk, tv));
        if (mask != 0) {
            int hi_bit = 31 - __builtin_clz(mask);
            return (const char *)(p + i + (size_t)hi_bit);
        }
    }
    while (i > 0) {
        --i;
        if (p[i] == needle) {
            return (const char *)(p + i);
        }
    }
    return nullptr;
}

static CRG_TARGET_AVX512 const char *simd_memchr2_avx512(const char *hay, uint8_t b1, uint8_t b2,
                                                         size_t len) {
    if (len == 0) {
        return nullptr;
    }
    const unsigned char *p = (const unsigned char *)hay;
    size_t i = 0;
    if (len >= 64) {
        __m512i v1 = _mm512_set1_epi8((char)b1);
        __m512i v2 = _mm512_set1_epi8((char)b2);
        for (; i + 64 <= len; i += 64) {
            __m512i chunk = _mm512_loadu_si512((const void *)(p + i));
            uint64_t mask = (uint64_t)(_mm512_cmpeq_epi8_mask(chunk, v1) |
                                       _mm512_cmpeq_epi8_mask(chunk, v2));
            if (mask != 0) {
                return (const char *)(p + i + (size_t)__builtin_ctzll((unsigned long long)mask));
            }
        }
    }
    if (i + 32 <= len) {
        __m256i v1 = _mm256_set1_epi8((char)b1);
        __m256i v2 = _mm256_set1_epi8((char)b2);
        __m256i chunk = _mm256_loadu_si256((const __m256i *)(const void *)(p + i));
        __m256i eq = _mm256_or_si256(_mm256_cmpeq_epi8(chunk, v1), _mm256_cmpeq_epi8(chunk, v2));
        uint32_t mask = (uint32_t)_mm256_movemask_epi8(eq);
        if (mask != 0) {
            return (const char *)(p + i + (size_t)__builtin_ctz(mask));
        }
        i += 32;
    }
    if (i + 16 <= len) {
        __m128i v1 = _mm_set1_epi8((char)b1);
        __m128i v2 = _mm_set1_epi8((char)b2);
        __m128i chunk = _mm_loadu_si128((const __m128i *)(const void *)(p + i));
        __m128i eq = _mm_or_si128(_mm_cmpeq_epi8(chunk, v1), _mm_cmpeq_epi8(chunk, v2));
        uint32_t mask = (uint32_t)_mm_movemask_epi8(eq);
        if (mask != 0) {
            return (const char *)(p + i + (size_t)__builtin_ctz(mask));
        }
        i += 16;
    }
    for (; i < len; ++i) {
        if (p[i] == b1 || p[i] == b2) {
            return (const char *)(p + i);
        }
    }
    return nullptr;
}

static CRG_TARGET_AVX512 size_t simd_count_nl_avx512(const char *buf, size_t len) {
    const unsigned char *p = (const unsigned char *)buf;
    size_t total = 0;
    size_t i = 0;
    if (len >= 64) {
        __m512i vnl = _mm512_set1_epi8('\n');
        for (; i + 256 <= len; i += 256) {
            uint64_t m0 = (uint64_t)_mm512_cmpeq_epi8_mask(_mm512_loadu_si512((const void *)(p + i)), vnl);
            uint64_t m1 = (uint64_t)_mm512_cmpeq_epi8_mask(_mm512_loadu_si512((const void *)(p + i + 64)), vnl);
            uint64_t m2 = (uint64_t)_mm512_cmpeq_epi8_mask(_mm512_loadu_si512((const void *)(p + i + 128)), vnl);
            uint64_t m3 = (uint64_t)_mm512_cmpeq_epi8_mask(_mm512_loadu_si512((const void *)(p + i + 192)), vnl);
            total += (size_t)__builtin_popcountll((unsigned long long)m0) +
                     (size_t)__builtin_popcountll((unsigned long long)m1) +
                     (size_t)__builtin_popcountll((unsigned long long)m2) +
                     (size_t)__builtin_popcountll((unsigned long long)m3);
        }
        for (; i + 64 <= len; i += 64) {
            uint64_t m0 = (uint64_t)_mm512_cmpeq_epi8_mask(_mm512_loadu_si512((const void *)(p + i)), vnl);
            total += (size_t)__builtin_popcountll((unsigned long long)m0);
        }
    }
    if (i + 32 <= len) {
        __m256i vnl = _mm256_set1_epi8('\n');
        uint32_t m = (uint32_t)_mm256_movemask_epi8(
            _mm256_cmpeq_epi8(_mm256_loadu_si256((const __m256i *)(const void *)(p + i)), vnl));
        total += (size_t)__builtin_popcount(m);
        i += 32;
    }
    if (i + 16 <= len) {
        __m128i vnl = _mm_set1_epi8('\n');
        uint32_t m = (uint32_t)_mm_movemask_epi8(
            _mm_cmpeq_epi8(_mm_loadu_si128((const __m128i *)(const void *)(p + i)), vnl));
        total += (size_t)__builtin_popcount(m);
        i += 16;
    }
    for (; i < len; ++i) {
        total += (p[i] == '\n') ? 1u : 0u;
    }
    return total;
}

static CRG_TARGET_AVX512 bool simd_eq_ci_avx512(const char *a, const char *b, size_t len) {
    size_t i = 0;
    for (; i + 64 <= len; i += 64) {
        __m512i va = avx512_ascii_tolower(_mm512_loadu_si512((const void *)(a + i)));
        __m512i vb = avx512_ascii_tolower(_mm512_loadu_si512((const void *)(b + i)));
        if (_mm512_cmpeq_epi8_mask(va, vb) != UINT64_MAX) {
            return false;
        }
    }
    if (i + 32 <= len) {
        __m256i va = CRG_AVX2_TOLOWER(_mm256_loadu_si256((const __m256i *)(const void *)(a + i)));
        __m256i vb = CRG_AVX2_TOLOWER(_mm256_loadu_si256((const __m256i *)(const void *)(b + i)));
        if ((uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(va, vb)) != 0xFFFFFFFFu) {
            return false;
        }
        i += 32;
    }
    if (i + 16 <= len) {
        __m128i va = CRG_SSE2_TOLOWER(_mm_loadu_si128((const __m128i *)(const void *)(a + i)));
        __m128i vb = CRG_SSE2_TOLOWER(_mm_loadu_si128((const __m128i *)(const void *)(b + i)));
        if (_mm_movemask_epi8(_mm_cmpeq_epi8(va, vb)) != 0xFFFF) {
            return false;
        }
        i += 16;
    }
    for (; i < len; ++i) {
        if (CRG_SIMD_TOLOWER_U8(a[i]) != CRG_SIMD_TOLOWER_U8(b[i])) {
            return false;
        }
    }
    return true;
}

static CRG_TARGET_AVX512 const char *simd_find_lit_avx512(const crg_lit_finder_t *f,
                                                          const char *hay, size_t len) {
    const size_t nlen = f->len;
    if (nlen == 0) {
        return hay;
    }
    if (nlen > len) {
        return nullptr;
    }
    if (nlen == 1) {
        if (f->case_insensitive && f->rare_b0 >= 'a' && f->rare_b0 <= 'z') {
            return simd_memchr2_avx512(hay, f->rare_b0, (uint8_t)(f->rare_b0 ^ 0x20u), len);
        }
        return simd_memchr_avx512(hay, f->rare_b0, len);
    }

    const size_t off0 = f->rare_off0;
    const size_t off1 = f->rare_off1;
    const uint8_t b0 = f->rare_b0;
    const uint8_t b1 = f->rare_b1;
    const size_t limit = len - nlen + 1;
    size_t i = 0;

    if (!f->case_insensitive) {
        if (limit >= 64) {
            __m512i vb0 = _mm512_set1_epi8((char)b0);
            __m512i vb1 = _mm512_set1_epi8((char)b1);
            for (; i + 64 <= limit; i += 64) {
                __m512i c0 = _mm512_loadu_si512((const void *)(hay + i + off0));
                __m512i c1 = _mm512_loadu_si512((const void *)(hay + i + off1));
                uint64_t mask = (uint64_t)(_mm512_cmpeq_epi8_mask(c0, vb0) &
                                           _mm512_cmpeq_epi8_mask(c1, vb1));
                while (CRG_UNLIKELY(mask != 0)) {
                    int bit = __builtin_ctzll((unsigned long long)mask);
                    const char *cand = hay + i + (size_t)bit;
                    if (nlen == 2 || memcmp(cand, f->needle, nlen) == 0) {
                        return cand;
                    }
                    mask &= mask - 1;
                }
            }
        }
        if (i + 32 <= limit) {
            __m256i vb0 = _mm256_set1_epi8((char)b0);
            __m256i vb1 = _mm256_set1_epi8((char)b1);
            __m256i c0 = _mm256_loadu_si256((const __m256i *)(const void *)(hay + i + off0));
            __m256i c1 = _mm256_loadu_si256((const __m256i *)(const void *)(hay + i + off1));
            uint32_t mask = (uint32_t)_mm256_movemask_epi8(
                _mm256_and_si256(_mm256_cmpeq_epi8(c0, vb0), _mm256_cmpeq_epi8(c1, vb1)));
            while (CRG_UNLIKELY(mask != 0)) {
                int bit = __builtin_ctz(mask);
                const char *cand = hay + i + (size_t)bit;
                if (nlen == 2 || memcmp(cand, f->needle, nlen) == 0) {
                    return cand;
                }
                mask &= mask - 1;
            }
            i += 32;
        }
        if (i + 16 <= limit) {
            __m128i vb0 = _mm_set1_epi8((char)b0);
            __m128i vb1 = _mm_set1_epi8((char)b1);
            __m128i c0 = _mm_loadu_si128((const __m128i *)(const void *)(hay + i + off0));
            __m128i c1 = _mm_loadu_si128((const __m128i *)(const void *)(hay + i + off1));
            uint32_t mask = (uint32_t)_mm_movemask_epi8(
                _mm_and_si128(_mm_cmpeq_epi8(c0, vb0), _mm_cmpeq_epi8(c1, vb1)));
            while (CRG_UNLIKELY(mask != 0)) {
                int bit = __builtin_ctz(mask);
                const char *cand = hay + i + (size_t)bit;
                if (nlen == 2 || memcmp(cand, f->needle, nlen) == 0) {
                    return cand;
                }
                mask &= mask - 1;
            }
            i += 16;
        }
        for (; i < limit; ++i) {
            if ((uint8_t)hay[i + off0] == b0 && (uint8_t)hay[i + off1] == b1) {
                if (nlen == 2 || memcmp(hay + i, f->needle, nlen) == 0) {
                    return hay + i;
                }
            }
        }
        return nullptr;
    }

    // Case-insensitive: exact (v | m) == b trick where m = is_ascii_lower(b) ? 0x20 : 0x00
    const uint8_t m0 = (b0 >= 'a' && b0 <= 'z') ? 0x20u : 0x00u;
    const uint8_t m1 = (b1 >= 'a' && b1 <= 'z') ? 0x20u : 0x00u;

    if (limit >= 64) {
        __m512i vb0 = _mm512_set1_epi8((char)b0);
        __m512i vb1 = _mm512_set1_epi8((char)b1);
        __m512i vm0 = _mm512_set1_epi8((char)m0);
        __m512i vm1 = _mm512_set1_epi8((char)m1);
        for (; i + 64 <= limit; i += 64) {
            __m512i c0 = _mm512_or_si512(_mm512_loadu_si512((const void *)(hay + i + off0)), vm0);
            __m512i c1 = _mm512_or_si512(_mm512_loadu_si512((const void *)(hay + i + off1)), vm1);
            uint64_t mask = (uint64_t)(_mm512_cmpeq_epi8_mask(c0, vb0) &
                                       _mm512_cmpeq_epi8_mask(c1, vb1));
            while (CRG_UNLIKELY(mask != 0)) {
                int bit = __builtin_ctzll((unsigned long long)mask);
                const char *cand = hay + i + (size_t)bit;
                if (nlen == 2 || simd_eq_ci_avx512(cand, f->needle, nlen)) {
                    return cand;
                }
                mask &= mask - 1;
            }
        }
    }
    if (i + 32 <= limit) {
        __m256i vb0 = _mm256_set1_epi8((char)b0);
        __m256i vb1 = _mm256_set1_epi8((char)b1);
        __m256i vm0 = _mm256_set1_epi8((char)m0);
        __m256i vm1 = _mm256_set1_epi8((char)m1);
        __m256i c0 = _mm256_or_si256(
            _mm256_loadu_si256((const __m256i *)(const void *)(hay + i + off0)), vm0);
        __m256i c1 = _mm256_or_si256(
            _mm256_loadu_si256((const __m256i *)(const void *)(hay + i + off1)), vm1);
        uint32_t mask = (uint32_t)_mm256_movemask_epi8(
            _mm256_and_si256(_mm256_cmpeq_epi8(c0, vb0), _mm256_cmpeq_epi8(c1, vb1)));
        while (CRG_UNLIKELY(mask != 0)) {
            int bit = __builtin_ctz(mask);
            const char *cand = hay + i + (size_t)bit;
            if (nlen == 2 || simd_eq_ci_avx512(cand, f->needle, nlen)) {
                return cand;
            }
            mask &= mask - 1;
        }
        i += 32;
    }
    if (i + 16 <= limit) {
        __m128i vb0 = _mm_set1_epi8((char)b0);
        __m128i vb1 = _mm_set1_epi8((char)b1);
        __m128i vm0 = _mm_set1_epi8((char)m0);
        __m128i vm1 = _mm_set1_epi8((char)m1);
        __m128i c0 = _mm_or_si128(
            _mm_loadu_si128((const __m128i *)(const void *)(hay + i + off0)), vm0);
        __m128i c1 = _mm_or_si128(
            _mm_loadu_si128((const __m128i *)(const void *)(hay + i + off1)), vm1);
        uint32_t mask = (uint32_t)_mm_movemask_epi8(
            _mm_and_si128(_mm_cmpeq_epi8(c0, vb0), _mm_cmpeq_epi8(c1, vb1)));
        while (CRG_UNLIKELY(mask != 0)) {
            int bit = __builtin_ctz(mask);
            const char *cand = hay + i + (size_t)bit;
            if (nlen == 2 || simd_eq_ci_avx512(cand, f->needle, nlen)) {
                return cand;
            }
            mask &= mask - 1;
        }
        i += 16;
    }
    for (; i < limit; ++i) {
        if (((uint8_t)hay[i + off0] | m0) == b0 && ((uint8_t)hay[i + off1] | m1) == b1) {
            if (nlen == 2 || simd_eq_ci_avx512(hay + i, f->needle, nlen)) {
                return hay + i;
            }
        }
    }
    return nullptr;
}

static CRG_TARGET_AVX512 const char *simd_memchr_set_avx512(const char *hay, const uint8_t *set,
                                                            size_t set_len, size_t len) {
    if (len == 0 || set_len == 0) {
        return nullptr;
    }
    if (set_len == 1) {
        return simd_memchr_avx512(hay, set[0], len);
    }
    if (set_len == 2) {
        return simd_memchr2_avx512(hay, set[0], set[1], len);
    }
    bool all_ascii = true;
    for (size_t k = 0; k < set_len; ++k) {
        if (set[k] >= 0x80u) {
            all_ascii = false;
            break;
        }
    }
    const unsigned char *p = (const unsigned char *)hay;
    size_t i = 0;
    if (all_ascii) {
        alignas(16) uint8_t lo_tab[16] = {0};
        alignas(16) uint8_t hi_tab[16] = {0};
        for (unsigned h = 0; h < 8; ++h) {
            hi_tab[h] = (uint8_t)(1u << h);
        }
        for (size_t k = 0; k < set_len; ++k) {
            lo_tab[set[k] & 0x0Fu] |= (uint8_t)(1u << (set[k] >> 4));
        }
        if (len >= 64) {
            __m512i vlo = _mm512_broadcast_i32x4(_mm_load_si128((const __m128i *)(const void *)lo_tab));
            __m512i vhi = _mm512_broadcast_i32x4(_mm_load_si128((const __m128i *)(const void *)hi_tab));
            __m512i nib = _mm512_set1_epi8(0x0F);
            for (; i + 64 <= len; i += 64) {
                __m512i v = _mm512_loadu_si512((const void *)(p + i));
                __m512i rlo = _mm512_shuffle_epi8(vlo, _mm512_and_si512(v, nib));
                __m512i rhi = _mm512_shuffle_epi8(vhi, _mm512_and_si512(_mm512_srli_epi16(v, 4), nib));
                uint64_t mask = (uint64_t)_mm512_test_epi8_mask(rlo, rhi);
                if (mask != 0) {
                    return (const char *)(p + i + (size_t)__builtin_ctzll((unsigned long long)mask));
                }
            }
        }
        for (; i < len; ++i) {
            if ((lo_tab[p[i] & 0x0Fu] & hi_tab[p[i] >> 4]) != 0) {
                return (const char *)(p + i);
            }
        }
        return nullptr;
    }
    return memchr_set_scalar(hay, set, set_len, len);
}

static inline CRG_TARGET_AVX512 __mmask64 avx512_class_mask(const crg_class_lit_t *cl, __m512i vc,
                                                            __m512i lo_lut, __m512i hi_lut,
                                                            __m512i nib) {
    __mmask64 m = 0;
    switch (cl->cc) {
    case CRG_CC_DIGIT:
    case CRG_CC_UPPER:
    case CRG_CC_LOWER:
    case CRG_CC_RANGE: {
        __m512i vlo = _mm512_set1_epi8((char)cl->range_lo);
        __m512i vspan = _mm512_set1_epi8((char)(uint8_t)(cl->range_hi - cl->range_lo));
        m = _mm512_cmple_epu8_mask(_mm512_sub_epi8(vc, vlo), vspan);
        break;
    }
    case CRG_CC_ALPHA: {
        __m512i vlow = _mm512_or_si512(vc, _mm512_set1_epi8(0x20));
        m = _mm512_cmple_epu8_mask(_mm512_sub_epi8(vlow, _mm512_set1_epi8('a')),
                                   _mm512_set1_epi8(25));
        break;
    }
    case CRG_CC_SPACE: {
        __mmask64 m_ctrl = _mm512_cmple_epu8_mask(_mm512_sub_epi8(vc, _mm512_set1_epi8(0x09)),
                                                  _mm512_set1_epi8(4));
        __mmask64 m_sp = _mm512_cmpeq_epi8_mask(vc, _mm512_set1_epi8(' '));
        m = (__mmask64)(m_ctrl | m_sp);
        break;
    }
    case CRG_CC_WORD:
    case CRG_CC_LUT: {
        __m512i rlo = _mm512_shuffle_epi8(lo_lut, _mm512_and_si512(vc, nib));
        __m512i rhi = _mm512_shuffle_epi8(hi_lut, _mm512_and_si512(_mm512_srli_epi16(vc, 4), nib));
        m = _mm512_test_epi8_mask(rlo, rhi);
        break;
    }
    }
    if (cl->allow_non_ascii) {
        m = (__mmask64)(m | _mm512_cmpge_epu8_mask(vc, _mm512_set1_epi8((char)0x80u)));
    }
    return m;
}

static CRG_TARGET_AVX512 const char *simd_find_class_lit_avx512(const crg_class_lit_t *cl,
                                                                const char *hay, size_t len) {
    if (len < 2) {
        return nullptr;
    }
    const size_t limit = len - 1;
    const size_t lit_off = cl->lit_is_second ? 1u : 0u;
    const size_t cc_off = cl->lit_is_second ? 0u : 1u;
    const uint8_t lit = cl->lit;
    const uint8_t ci_mask = (cl->case_insensitive && lit >= 'a' && lit <= 'z') ? 0x20u : 0x00u;
    size_t i = 0;

    if (limit >= 64) {
        __m512i vlit = _mm512_set1_epi8((char)lit);
        __m512i vci = _mm512_set1_epi8((char)ci_mask);
        __m512i lo_lut =
            _mm512_broadcast_i32x4(_mm_load_si128((const __m128i *)(const void *)cl->lo_lut));
        __m512i hi_lut =
            _mm512_broadcast_i32x4(_mm_load_si128((const __m128i *)(const void *)cl->hi_lut));
        __m512i nib = _mm512_set1_epi8(0x0F);

        for (; i + 64 <= limit; i += 64) {
            __m512i vl = _mm512_loadu_si512((const void *)(hay + i + lit_off));
            if (ci_mask != 0) {
                vl = _mm512_or_si512(vl, vci);
            }
            __mmask64 lm = _mm512_cmpeq_epi8_mask(vl, vlit);
            __m512i vc = _mm512_loadu_si512((const void *)(hay + i + cc_off));
            __mmask64 cm = avx512_class_mask(cl, vc, lo_lut, hi_lut, nib);
            uint64_t mask = (uint64_t)(lm & cm);
            if (CRG_UNLIKELY(mask != 0)) {
                return hay + i + (size_t)__builtin_ctzll((unsigned long long)mask);
            }
        }
    }

    return class_lit_scan_tail(cl, hay, i, limit);
}

static CRG_TARGET_AVX512 bool simd_teddy_find_avx512(const crg_teddy_t *t, const char *haystack,
                                                     size_t len, size_t *out_start,
                                                     size_t *out_end) {
    if (t->count == 0 || len < t->min_len) {
        return false;
    }
    const size_t limit = len - t->min_len + 1;
    const unsigned char *p = (const unsigned char *)haystack;
    size_t i = 0;
    __m512i nib = _mm512_set1_epi8(0x0F);

    if (t->fat) {
        // 16-bucket Fat Teddy: 32 haystack bytes x 16 buckets simultaneously in 512-bit vpshufb
        if (limit >= 32) {
            __m512i lo0 = _mm512_broadcast_i64x4(
                _mm256_load_si256((const __m256i *)(const void *)t->lo_masks[0]));
            __m512i hi0 = _mm512_broadcast_i64x4(
                _mm256_load_si256((const __m256i *)(const void *)t->hi_masks[0]));
            __m512i lo1 = (t->fp_len >= 2u)
                              ? _mm512_broadcast_i64x4(
                                    _mm256_load_si256((const __m256i *)(const void *)t->lo_masks[1]))
                              : lo0;
            __m512i hi1 = (t->fp_len >= 2u)
                              ? _mm512_broadcast_i64x4(
                                    _mm256_load_si256((const __m256i *)(const void *)t->hi_masks[1]))
                              : hi0;
            __m512i lo2 = (t->fp_len == 3u)
                              ? _mm512_broadcast_i64x4(
                                    _mm256_load_si256((const __m256i *)(const void *)t->lo_masks[2]))
                              : lo0;
            __m512i hi2 = (t->fp_len == 3u)
                              ? _mm512_broadcast_i64x4(
                                    _mm256_load_si256((const __m256i *)(const void *)t->hi_masks[2]))
                              : hi0;

            for (; i + 32 <= limit; i += 32) {
                __m256i h0_a =
                    _mm256_broadcastsi128_si256(_mm_loadu_si128((const __m128i *)(const void *)(p + i)));
                __m256i h0_b = _mm256_broadcastsi128_si256(
                    _mm_loadu_si128((const __m128i *)(const void *)(p + i + 16)));
                __m512i v0 = _mm512_inserti64x4(_mm512_castsi256_si512(h0_a), h0_b, 1);
                __m512i cand = _mm512_and_si512(
                    _mm512_shuffle_epi8(lo0, _mm512_and_si512(v0, nib)),
                    _mm512_shuffle_epi8(hi0, _mm512_and_si512(_mm512_srli_epi16(v0, 4), nib)));

                if (t->fp_len >= 2u) {
                    __m256i h1_a = _mm256_broadcastsi128_si256(
                        _mm_loadu_si128((const __m128i *)(const void *)(p + i + 1)));
                    __m256i h1_b = _mm256_broadcastsi128_si256(
                        _mm_loadu_si128((const __m128i *)(const void *)(p + i + 17)));
                    __m512i v1 = _mm512_inserti64x4(_mm512_castsi256_si512(h1_a), h1_b, 1);
                    __m512i r1 = _mm512_and_si512(
                        _mm512_shuffle_epi8(lo1, _mm512_and_si512(v1, nib)),
                        _mm512_shuffle_epi8(hi1, _mm512_and_si512(_mm512_srli_epi16(v1, 4), nib)));
                    cand = _mm512_and_si512(cand, r1);
                    if (t->fp_len == 3u) {
                        __m256i h2_a = _mm256_broadcastsi128_si256(
                            _mm_loadu_si128((const __m128i *)(const void *)(p + i + 2)));
                        __m256i h2_b = _mm256_broadcastsi128_si256(
                            _mm_loadu_si128((const __m128i *)(const void *)(p + i + 18)));
                        __m512i v2 = _mm512_inserti64x4(_mm512_castsi256_si512(h2_a), h2_b, 1);
                        __m512i r2 = _mm512_and_si512(
                            _mm512_shuffle_epi8(lo2, _mm512_and_si512(v2, nib)),
                            _mm512_shuffle_epi8(hi2,
                                                _mm512_and_si512(_mm512_srli_epi16(v2, 4), nib)));
                        cand = _mm512_and_si512(cand, r2);
                    }
                }

                uint64_t nz64 = (uint64_t)_mm512_test_epi8_mask(cand, cand);
                if (CRG_UNLIKELY(nz64 != 0)) {
                    alignas(64) uint8_t lm[64];
                    _mm512_store_si512((void *)lm, cand);
                    uint32_t nz_lo = (uint32_t)((nz64 | (nz64 >> 16)) & 0xFFFFULL);
                    uint32_t nz_hi = (uint32_t)(((nz64 >> 32) | (nz64 >> 48)) & 0xFFFFULL);
                    uint32_t nz32 = nz_lo | (nz_hi << 16);
                    while (nz32 != 0) {
                        unsigned bit = (unsigned)__builtin_ctz(nz32);
                        nz32 &= nz32 - 1u;
                        uint16_t bm =
                            (bit < 16u)
                                ? (uint16_t)((unsigned)lm[bit] | ((unsigned)lm[bit + 16u] << 8))
                                : (uint16_t)((unsigned)lm[bit + 16u] |
                                             ((unsigned)lm[bit + 32u] << 8));
                        if (teddy_verify_at_scalar_eq(t, haystack, len, i + (size_t)bit, bm,
                                                      out_start, out_end)) {
                            return true;
                        }
                    }
                }
            }
        }
        return teddy_scan_tail(t, haystack, len, i, limit, out_start, out_end);
    }

    // 8-bucket Slim Teddy: 64 haystack bytes per iteration
    if (limit >= 64) {
        __m512i lo0 =
            _mm512_broadcast_i32x4(_mm_load_si128((const __m128i *)(const void *)t->lo_masks[0]));
        __m512i hi0 =
            _mm512_broadcast_i32x4(_mm_load_si128((const __m128i *)(const void *)t->hi_masks[0]));

        if (t->fp_len == 3u) {
            __m512i lo1 = _mm512_broadcast_i32x4(
                _mm_load_si128((const __m128i *)(const void *)t->lo_masks[1]));
            __m512i hi1 = _mm512_broadcast_i32x4(
                _mm_load_si128((const __m128i *)(const void *)t->hi_masks[1]));
            __m512i lo2 = _mm512_broadcast_i32x4(
                _mm_load_si128((const __m128i *)(const void *)t->lo_masks[2]));
            __m512i hi2 = _mm512_broadcast_i32x4(
                _mm_load_si128((const __m128i *)(const void *)t->hi_masks[2]));

            for (; i + 64 <= limit; i += 64) {
                __m512i v0 = _mm512_loadu_si512((const void *)(p + i));
                __m512i v1 = _mm512_loadu_si512((const void *)(p + i + 1));
                __m512i v2 = _mm512_loadu_si512((const void *)(p + i + 2));
                __m512i r0 = _mm512_and_si512(
                    _mm512_shuffle_epi8(lo0, _mm512_and_si512(v0, nib)),
                    _mm512_shuffle_epi8(hi0, _mm512_and_si512(_mm512_srli_epi16(v0, 4), nib)));
                __m512i r1 = _mm512_and_si512(
                    _mm512_shuffle_epi8(lo1, _mm512_and_si512(v1, nib)),
                    _mm512_shuffle_epi8(hi1, _mm512_and_si512(_mm512_srli_epi16(v1, 4), nib)));
                __m512i r2 = _mm512_and_si512(
                    _mm512_shuffle_epi8(lo2, _mm512_and_si512(v2, nib)),
                    _mm512_shuffle_epi8(hi2, _mm512_and_si512(_mm512_srli_epi16(v2, 4), nib)));
                __m512i cand = _mm512_and_si512(_mm512_and_si512(r0, r1), r2);
                uint64_t nz = (uint64_t)_mm512_test_epi8_mask(cand, cand);
                if (CRG_UNLIKELY(nz != 0)) {
                    alignas(64) uint8_t lane_masks[64];
                    _mm512_store_si512((void *)lane_masks, cand);
                    while (nz != 0) {
                        int bit = __builtin_ctzll((unsigned long long)nz);
                        nz &= nz - 1;
                        if (teddy_verify_at_scalar_eq(t, haystack, len, i + (size_t)bit,
                                                      (uint16_t)lane_masks[bit], out_start,
                                                      out_end)) {
                            return true;
                        }
                    }
                }
            }
        } else if (t->fp_len == 2u) {
            __m512i lo1 = _mm512_broadcast_i32x4(
                _mm_load_si128((const __m128i *)(const void *)t->lo_masks[1]));
            __m512i hi1 = _mm512_broadcast_i32x4(
                _mm_load_si128((const __m128i *)(const void *)t->hi_masks[1]));

            for (; i + 64 <= limit; i += 64) {
                __m512i v0 = _mm512_loadu_si512((const void *)(p + i));
                __m512i v1 = _mm512_loadu_si512((const void *)(p + i + 1));
                __m512i r0 = _mm512_and_si512(
                    _mm512_shuffle_epi8(lo0, _mm512_and_si512(v0, nib)),
                    _mm512_shuffle_epi8(hi0, _mm512_and_si512(_mm512_srli_epi16(v0, 4), nib)));
                __m512i r1 = _mm512_and_si512(
                    _mm512_shuffle_epi8(lo1, _mm512_and_si512(v1, nib)),
                    _mm512_shuffle_epi8(hi1, _mm512_and_si512(_mm512_srli_epi16(v1, 4), nib)));
                __m512i cand = _mm512_and_si512(r0, r1);
                uint64_t nz = (uint64_t)_mm512_test_epi8_mask(cand, cand);
                if (CRG_UNLIKELY(nz != 0)) {
                    alignas(64) uint8_t lane_masks[64];
                    _mm512_store_si512((void *)lane_masks, cand);
                    while (nz != 0) {
                        int bit = __builtin_ctzll((unsigned long long)nz);
                        nz &= nz - 1;
                        if (teddy_verify_at_scalar_eq(t, haystack, len, i + (size_t)bit,
                                                      (uint16_t)lane_masks[bit], out_start,
                                                      out_end)) {
                            return true;
                        }
                    }
                }
            }
        } else {
            for (; i + 64 <= limit; i += 64) {
                __m512i v0 = _mm512_loadu_si512((const void *)(p + i));
                __m512i cand = _mm512_and_si512(
                    _mm512_shuffle_epi8(lo0, _mm512_and_si512(v0, nib)),
                    _mm512_shuffle_epi8(hi0, _mm512_and_si512(_mm512_srli_epi16(v0, 4), nib)));
                uint64_t nz = (uint64_t)_mm512_test_epi8_mask(cand, cand);
                if (CRG_UNLIKELY(nz != 0)) {
                    alignas(64) uint8_t lane_masks[64];
                    _mm512_store_si512((void *)lane_masks, cand);
                    while (nz != 0) {
                        int bit = __builtin_ctzll((unsigned long long)nz);
                        nz &= nz - 1;
                        if (teddy_verify_at_scalar_eq(t, haystack, len, i + (size_t)bit,
                                                      (uint16_t)lane_masks[bit], out_start,
                                                      out_end)) {
                            return true;
                        }
                    }
                }
            }
        }
    }

    if (i + 32 <= limit) {
        __m256i lo0 = _mm256_broadcastsi128_si256(
            _mm_load_si128((const __m128i *)(const void *)t->lo_masks[0]));
        __m256i hi0 = _mm256_broadcastsi128_si256(
            _mm_load_si128((const __m128i *)(const void *)t->hi_masks[0]));
        __m256i nib256 = _mm256_set1_epi8(0x0F);
        __m256i zero = _mm256_setzero_si256();
        __m256i v0 = _mm256_loadu_si256((const __m256i *)(const void *)(p + i));
        __m256i cand = _mm256_and_si256(
            _mm256_shuffle_epi8(lo0, _mm256_and_si256(v0, nib256)),
            _mm256_shuffle_epi8(hi0, _mm256_and_si256(_mm256_srli_epi16(v0, 4), nib256)));
        if (t->fp_len >= 2u) {
            __m256i lo1 = _mm256_broadcastsi128_si256(
                _mm_load_si128((const __m128i *)(const void *)t->lo_masks[1]));
            __m256i hi1 = _mm256_broadcastsi128_si256(
                _mm_load_si128((const __m128i *)(const void *)t->hi_masks[1]));
            __m256i v1 = _mm256_loadu_si256((const __m256i *)(const void *)(p + i + 1));
            __m256i r1 = _mm256_and_si256(
                _mm256_shuffle_epi8(lo1, _mm256_and_si256(v1, nib256)),
                _mm256_shuffle_epi8(hi1, _mm256_and_si256(_mm256_srli_epi16(v1, 4), nib256)));
            cand = _mm256_and_si256(cand, r1);
            if (t->fp_len == 3u) {
                __m256i lo2 = _mm256_broadcastsi128_si256(
                    _mm_load_si128((const __m128i *)(const void *)t->lo_masks[2]));
                __m256i hi2 = _mm256_broadcastsi128_si256(
                    _mm_load_si128((const __m128i *)(const void *)t->hi_masks[2]));
                __m256i v2 = _mm256_loadu_si256((const __m256i *)(const void *)(p + i + 2));
                __m256i r2 = _mm256_and_si256(
                    _mm256_shuffle_epi8(lo2, _mm256_and_si256(v2, nib256)),
                    _mm256_shuffle_epi8(hi2, _mm256_and_si256(_mm256_srli_epi16(v2, 4), nib256)));
                cand = _mm256_and_si256(cand, r2);
            }
        }
        uint32_t nz = ~(uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(cand, zero));
        if (CRG_UNLIKELY(nz != 0)) {
            alignas(32) uint8_t lane_masks[32];
            _mm256_store_si256((__m256i *)(void *)lane_masks, cand);
            while (nz != 0) {
                int bit = __builtin_ctz(nz);
                nz &= nz - 1;
                if (teddy_verify_at_scalar_eq(t, haystack, len, i + (size_t)bit,
                                              (uint16_t)lane_masks[bit], out_start, out_end)) {
                    return true;
                }
            }
        }
        i += 32;
    }

    return teddy_scan_tail(t, haystack, len, i, limit, out_start, out_end);
}

#endif /* CRG_X86_COMPILE_AVX512 || CRG_X86_RUNTIME_DISPATCH */

/* ----------------------------------------------------------------------------
 * x86-64 AVX2 (32 B/cycle, with 16B SSE2 + scalar tails)
 * ---------------------------------------------------------------------------- */
#if CRG_X86_COMPILE_AVX2 || CRG_X86_RUNTIME_DISPATCH

static CRG_TARGET_AVX2 const char *simd_memchr_avx2(const char *hay, uint8_t needle, size_t len) {
    if (len == 0) {
        return nullptr;
    }
    const unsigned char *p = (const unsigned char *)hay;
    size_t i = 0;
    if (len >= 32) {
        __m256i vn = _mm256_set1_epi8((char)needle);
        for (; i + 32 <= len; i += 32) {
            __m256i chunk = _mm256_loadu_si256((const __m256i *)(const void *)(p + i));
            uint32_t mask = (uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(chunk, vn));
            if (mask != 0) {
                return (const char *)(p + i + (size_t)__builtin_ctz(mask));
            }
        }
    }
    if (i + 16 <= len) {
        __m128i vn = _mm_set1_epi8((char)needle);
        __m128i chunk = _mm_loadu_si128((const __m128i *)(const void *)(p + i));
        uint32_t mask = (uint32_t)_mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vn));
        if (mask != 0) {
            return (const char *)(p + i + (size_t)__builtin_ctz(mask));
        }
        i += 16;
    }
    for (; i < len; ++i) {
        if (p[i] == needle) {
            return (const char *)(p + i);
        }
    }
    return nullptr;
}

static CRG_TARGET_AVX2 const char *simd_memrchr_avx2(const char *hay, uint8_t needle, size_t len) {
    if (len == 0) {
        return nullptr;
    }
    const unsigned char *p = (const unsigned char *)hay;
    size_t i = len;
    if (i >= 32) {
        __m256i tv = _mm256_set1_epi8((char)needle);
        while (i >= 32) {
            i -= 32;
            __m256i chunk = _mm256_loadu_si256((const __m256i *)(const void *)(p + i));
            uint32_t mask = (uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(chunk, tv));
            if (mask != 0) {
                int hi_bit = 31 - __builtin_clz(mask);
                return (const char *)(p + i + (size_t)hi_bit);
            }
        }
    }
    if (i >= 16) {
        i -= 16;
        __m128i tv = _mm_set1_epi8((char)needle);
        __m128i chunk = _mm_loadu_si128((const __m128i *)(const void *)(p + i));
        uint32_t mask = (uint32_t)_mm_movemask_epi8(_mm_cmpeq_epi8(chunk, tv));
        if (mask != 0) {
            int hi_bit = 31 - __builtin_clz(mask);
            return (const char *)(p + i + (size_t)hi_bit);
        }
    }
    while (i > 0) {
        --i;
        if (p[i] == needle) {
            return (const char *)(p + i);
        }
    }
    return nullptr;
}

static CRG_TARGET_AVX2 const char *simd_memchr2_avx2(const char *hay, uint8_t b1, uint8_t b2,
                                                     size_t len) {
    if (len == 0) {
        return nullptr;
    }
    const unsigned char *p = (const unsigned char *)hay;
    size_t i = 0;
    if (len >= 32) {
        __m256i v1 = _mm256_set1_epi8((char)b1);
        __m256i v2 = _mm256_set1_epi8((char)b2);
        for (; i + 32 <= len; i += 32) {
            __m256i chunk = _mm256_loadu_si256((const __m256i *)(const void *)(p + i));
            __m256i eq =
                _mm256_or_si256(_mm256_cmpeq_epi8(chunk, v1), _mm256_cmpeq_epi8(chunk, v2));
            uint32_t mask = (uint32_t)_mm256_movemask_epi8(eq);
            if (mask != 0) {
                return (const char *)(p + i + (size_t)__builtin_ctz(mask));
            }
        }
    }
    if (i + 16 <= len) {
        __m128i v1 = _mm_set1_epi8((char)b1);
        __m128i v2 = _mm_set1_epi8((char)b2);
        __m128i chunk = _mm_loadu_si128((const __m128i *)(const void *)(p + i));
        __m128i eq = _mm_or_si128(_mm_cmpeq_epi8(chunk, v1), _mm_cmpeq_epi8(chunk, v2));
        uint32_t mask = (uint32_t)_mm_movemask_epi8(eq);
        if (mask != 0) {
            return (const char *)(p + i + (size_t)__builtin_ctz(mask));
        }
        i += 16;
    }
    for (; i < len; ++i) {
        if (p[i] == b1 || p[i] == b2) {
            return (const char *)(p + i);
        }
    }
    return nullptr;
}

static CRG_TARGET_AVX2 size_t simd_count_nl_avx2(const char *buf, size_t len) {
    const unsigned char *p = (const unsigned char *)buf;
    size_t total = 0;
    size_t i = 0;
    if (len >= 32) {
        __m256i vnl = _mm256_set1_epi8('\n');
        __m256i zero = _mm256_setzero_si256();
        while (i + 128 <= len) {
            size_t blocks = (len - i) / 128;
            if (blocks > 255) {
                blocks = 255;
            }
            __m256i acc0 = zero;
            __m256i acc1 = zero;
            __m256i acc2 = zero;
            __m256i acc3 = zero;
            for (size_t b = 0; b < blocks; ++b, i += 128) {
                acc0 = _mm256_sub_epi8(
                    acc0, _mm256_cmpeq_epi8(
                              _mm256_loadu_si256((const __m256i *)(const void *)(p + i)), vnl));
                acc1 = _mm256_sub_epi8(
                    acc1,
                    _mm256_cmpeq_epi8(
                        _mm256_loadu_si256((const __m256i *)(const void *)(p + i + 32)), vnl));
                acc2 = _mm256_sub_epi8(
                    acc2,
                    _mm256_cmpeq_epi8(
                        _mm256_loadu_si256((const __m256i *)(const void *)(p + i + 64)), vnl));
                acc3 = _mm256_sub_epi8(
                    acc3,
                    _mm256_cmpeq_epi8(
                        _mm256_loadu_si256((const __m256i *)(const void *)(p + i + 96)), vnl));
            }
            __m256i sum = _mm256_add_epi64(
                _mm256_add_epi64(_mm256_sad_epu8(acc0, zero), _mm256_sad_epu8(acc1, zero)),
                _mm256_add_epi64(_mm256_sad_epu8(acc2, zero), _mm256_sad_epu8(acc3, zero)));
            __m128i lo = _mm256_castsi256_si128(sum);
            __m128i hi = _mm256_extracti128_si256(sum, 1);
            __m128i s128 = _mm_add_epi64(lo, hi);
            total += (size_t)_mm_cvtsi128_si64(s128) +
                     (size_t)_mm_cvtsi128_si64(_mm_srli_si128(s128, 8));
        }
        for (; i + 32 <= len; i += 32) {
            uint32_t m = (uint32_t)_mm256_movemask_epi8(
                _mm256_cmpeq_epi8(_mm256_loadu_si256((const __m256i *)(const void *)(p + i)), vnl));
            total += (size_t)__builtin_popcount(m);
        }
    }
    if (i + 16 <= len) {
        __m128i vnl = _mm_set1_epi8('\n');
        uint32_t m = (uint32_t)_mm_movemask_epi8(
            _mm_cmpeq_epi8(_mm_loadu_si128((const __m128i *)(const void *)(p + i)), vnl));
        total += (size_t)__builtin_popcount(m);
        i += 16;
    }
    for (; i < len; ++i) {
        total += (p[i] == '\n') ? 1u : 0u;
    }
    return total;
}

static CRG_TARGET_AVX2 bool simd_eq_ci_avx2(const char *a, const char *b, size_t len) {
    size_t i = 0;
    for (; i + 32 <= len; i += 32) {
        __m256i va = CRG_AVX2_TOLOWER(_mm256_loadu_si256((const __m256i *)(const void *)(a + i)));
        __m256i vb = CRG_AVX2_TOLOWER(_mm256_loadu_si256((const __m256i *)(const void *)(b + i)));
        if ((uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(va, vb)) != 0xFFFFFFFFu) {
            return false;
        }
    }
    if (i + 16 <= len) {
        __m128i va = CRG_SSE2_TOLOWER(_mm_loadu_si128((const __m128i *)(const void *)(a + i)));
        __m128i vb = CRG_SSE2_TOLOWER(_mm_loadu_si128((const __m128i *)(const void *)(b + i)));
        if (_mm_movemask_epi8(_mm_cmpeq_epi8(va, vb)) != 0xFFFF) {
            return false;
        }
        i += 16;
    }
    for (; i < len; ++i) {
        if (CRG_SIMD_TOLOWER_U8(a[i]) != CRG_SIMD_TOLOWER_U8(b[i])) {
            return false;
        }
    }
    return true;
}

static CRG_TARGET_AVX2 const char *simd_find_lit_avx2(const crg_lit_finder_t *f, const char *hay,
                                                      size_t len) {
    const size_t nlen = f->len;
    if (nlen == 0) {
        return hay;
    }
    if (nlen > len) {
        return nullptr;
    }
    if (nlen == 1) {
        if (f->case_insensitive && f->rare_b0 >= 'a' && f->rare_b0 <= 'z') {
            return simd_memchr2_avx2(hay, f->rare_b0, (uint8_t)(f->rare_b0 ^ 0x20u), len);
        }
        return simd_memchr_avx2(hay, f->rare_b0, len);
    }

    const size_t off0 = f->rare_off0;
    const size_t off1 = f->rare_off1;
    const uint8_t b0 = f->rare_b0;
    const uint8_t b1 = f->rare_b1;
    const size_t limit = len - nlen + 1;
    size_t i = 0;

    if (!f->case_insensitive) {
        if (limit >= 32) {
            __m256i vb0 = _mm256_set1_epi8((char)b0);
            __m256i vb1 = _mm256_set1_epi8((char)b1);
            for (; i + 32 <= limit; i += 32) {
                __m256i c0 = _mm256_loadu_si256((const __m256i *)(const void *)(hay + i + off0));
                __m256i c1 = _mm256_loadu_si256((const __m256i *)(const void *)(hay + i + off1));
                uint32_t mask = (uint32_t)_mm256_movemask_epi8(
                    _mm256_and_si256(_mm256_cmpeq_epi8(c0, vb0), _mm256_cmpeq_epi8(c1, vb1)));
                while (CRG_UNLIKELY(mask != 0)) {
                    int bit = __builtin_ctz(mask);
                    const char *cand = hay + i + (size_t)bit;
                    if (nlen == 2 || memcmp(cand, f->needle, nlen) == 0) {
                        return cand;
                    }
                    mask &= mask - 1;
                }
            }
        }
        if (i + 16 <= limit) {
            __m128i vb0 = _mm_set1_epi8((char)b0);
            __m128i vb1 = _mm_set1_epi8((char)b1);
            __m128i c0 = _mm_loadu_si128((const __m128i *)(const void *)(hay + i + off0));
            __m128i c1 = _mm_loadu_si128((const __m128i *)(const void *)(hay + i + off1));
            uint32_t mask = (uint32_t)_mm_movemask_epi8(
                _mm_and_si128(_mm_cmpeq_epi8(c0, vb0), _mm_cmpeq_epi8(c1, vb1)));
            while (CRG_UNLIKELY(mask != 0)) {
                int bit = __builtin_ctz(mask);
                const char *cand = hay + i + (size_t)bit;
                if (nlen == 2 || memcmp(cand, f->needle, nlen) == 0) {
                    return cand;
                }
                mask &= mask - 1;
            }
            i += 16;
        }
        for (; i < limit; ++i) {
            if ((uint8_t)hay[i + off0] == b0 && (uint8_t)hay[i + off1] == b1) {
                if (nlen == 2 || memcmp(hay + i, f->needle, nlen) == 0) {
                    return hay + i;
                }
            }
        }
        return nullptr;
    }

    const uint8_t m0 = (b0 >= 'a' && b0 <= 'z') ? 0x20u : 0x00u;
    const uint8_t m1 = (b1 >= 'a' && b1 <= 'z') ? 0x20u : 0x00u;

    if (limit >= 32) {
        __m256i vb0 = _mm256_set1_epi8((char)b0);
        __m256i vb1 = _mm256_set1_epi8((char)b1);
        __m256i vm0 = _mm256_set1_epi8((char)m0);
        __m256i vm1 = _mm256_set1_epi8((char)m1);
        for (; i + 32 <= limit; i += 32) {
            __m256i c0 = _mm256_or_si256(
                _mm256_loadu_si256((const __m256i *)(const void *)(hay + i + off0)), vm0);
            __m256i c1 = _mm256_or_si256(
                _mm256_loadu_si256((const __m256i *)(const void *)(hay + i + off1)), vm1);
            uint32_t mask = (uint32_t)_mm256_movemask_epi8(
                _mm256_and_si256(_mm256_cmpeq_epi8(c0, vb0), _mm256_cmpeq_epi8(c1, vb1)));
            while (CRG_UNLIKELY(mask != 0)) {
                int bit = __builtin_ctz(mask);
                const char *cand = hay + i + (size_t)bit;
                if (nlen == 2 || simd_eq_ci_avx2(cand, f->needle, nlen)) {
                    return cand;
                }
                mask &= mask - 1;
            }
        }
    }
    if (i + 16 <= limit) {
        __m128i vb0 = _mm_set1_epi8((char)b0);
        __m128i vb1 = _mm_set1_epi8((char)b1);
        __m128i vm0 = _mm_set1_epi8((char)m0);
        __m128i vm1 = _mm_set1_epi8((char)m1);
        __m128i c0 = _mm_or_si128(
            _mm_loadu_si128((const __m128i *)(const void *)(hay + i + off0)), vm0);
        __m128i c1 = _mm_or_si128(
            _mm_loadu_si128((const __m128i *)(const void *)(hay + i + off1)), vm1);
        uint32_t mask = (uint32_t)_mm_movemask_epi8(
            _mm_and_si128(_mm_cmpeq_epi8(c0, vb0), _mm_cmpeq_epi8(c1, vb1)));
        while (CRG_UNLIKELY(mask != 0)) {
            int bit = __builtin_ctz(mask);
            const char *cand = hay + i + (size_t)bit;
            if (nlen == 2 || simd_eq_ci_avx2(cand, f->needle, nlen)) {
                return cand;
            }
            mask &= mask - 1;
        }
        i += 16;
    }
    for (; i < limit; ++i) {
        if (((uint8_t)hay[i + off0] | m0) == b0 && ((uint8_t)hay[i + off1] | m1) == b1) {
            if (nlen == 2 || simd_eq_ci_avx2(hay + i, f->needle, nlen)) {
                return hay + i;
            }
        }
    }
    return nullptr;
}

static CRG_TARGET_AVX2 const char *simd_memchr_set_avx2(const char *hay, const uint8_t *set,
                                                        size_t set_len, size_t len) {
    if (len == 0 || set_len == 0) {
        return nullptr;
    }
    if (set_len == 1) {
        return simd_memchr_avx2(hay, set[0], len);
    }
    if (set_len == 2) {
        return simd_memchr2_avx2(hay, set[0], set[1], len);
    }
    bool all_ascii = true;
    for (size_t k = 0; k < set_len; ++k) {
        if (set[k] >= 0x80u) {
            all_ascii = false;
            break;
        }
    }
    const unsigned char *p = (const unsigned char *)hay;
    size_t i = 0;
    if (all_ascii) {
        alignas(16) uint8_t lo_tab[16] = {0};
        alignas(16) uint8_t hi_tab[16] = {0};
        for (unsigned h = 0; h < 8; ++h) {
            hi_tab[h] = (uint8_t)(1u << h);
        }
        for (size_t k = 0; k < set_len; ++k) {
            lo_tab[set[k] & 0x0Fu] |= (uint8_t)(1u << (set[k] >> 4));
        }
        if (len >= 32) {
            __m256i vlo = _mm256_broadcastsi128_si256(
                _mm_load_si128((const __m128i *)(const void *)lo_tab));
            __m256i vhi = _mm256_broadcastsi128_si256(
                _mm_load_si128((const __m128i *)(const void *)hi_tab));
            __m256i nib = _mm256_set1_epi8(0x0F);
            __m256i zero = _mm256_setzero_si256();
            for (; i + 32 <= len; i += 32) {
                __m256i v = _mm256_loadu_si256((const __m256i *)(const void *)(p + i));
                __m256i r = _mm256_and_si256(
                    _mm256_shuffle_epi8(vlo, _mm256_and_si256(v, nib)),
                    _mm256_shuffle_epi8(vhi, _mm256_and_si256(_mm256_srli_epi16(v, 4), nib)));
                if (CRG_UNLIKELY(!_mm256_testz_si256(r, r))) {
                    uint32_t nz = ~(uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(r, zero));
                    return (const char *)(p + i + (size_t)__builtin_ctz(nz));
                }
            }
        }
        for (; i < len; ++i) {
            if ((lo_tab[p[i] & 0x0Fu] & hi_tab[p[i] >> 4]) != 0) {
                return (const char *)(p + i);
            }
        }
        return nullptr;
    }
    return memchr_set_scalar(hay, set, set_len, len);
}

static inline CRG_TARGET_AVX2 __m256i avx2_class_mask(const crg_class_lit_t *cl, __m256i vc,
                                                      __m256i lo_lut, __m256i hi_lut, __m256i nib,
                                                      __m256i zero) {
    __m256i cm = zero;
    switch (cl->cc) {
    case CRG_CC_DIGIT:
    case CRG_CC_UPPER:
    case CRG_CC_LOWER:
    case CRG_CC_RANGE: {
        __m256i vlo = _mm256_set1_epi8((char)cl->range_lo);
        __m256i vspan = _mm256_set1_epi8((char)(uint8_t)(cl->range_hi - cl->range_lo));
        cm = _mm256_cmpeq_epi8(_mm256_subs_epu8(_mm256_sub_epi8(vc, vlo), vspan), zero);
        break;
    }
    case CRG_CC_ALPHA: {
        __m256i vlow = _mm256_or_si256(vc, _mm256_set1_epi8(0x20));
        cm = _mm256_cmpeq_epi8(
            _mm256_subs_epu8(_mm256_sub_epi8(vlow, _mm256_set1_epi8('a')), _mm256_set1_epi8(25)),
            zero);
        break;
    }
    case CRG_CC_SPACE: {
        __m256i m_ctrl = _mm256_cmpeq_epi8(
            _mm256_subs_epu8(_mm256_sub_epi8(vc, _mm256_set1_epi8(0x09)), _mm256_set1_epi8(4)),
            zero);
        __m256i m_sp = _mm256_cmpeq_epi8(vc, _mm256_set1_epi8(' '));
        cm = _mm256_or_si256(m_ctrl, m_sp);
        break;
    }
    case CRG_CC_WORD:
    case CRG_CC_LUT: {
        __m256i r = _mm256_and_si256(
            _mm256_shuffle_epi8(lo_lut, _mm256_and_si256(vc, nib)),
            _mm256_shuffle_epi8(hi_lut, _mm256_and_si256(_mm256_srli_epi16(vc, 4), nib)));
        // 0xFF where r != 0, 0x00 where r == 0
        cm = _mm256_andnot_si256(_mm256_cmpeq_epi8(r, zero), _mm256_set1_epi8((char)0xFF));
        break;
    }
    }
    if (cl->allow_non_ascii) {
        // Signed vc < 0 iff unsigned vc >= 0x80
        cm = _mm256_or_si256(cm, _mm256_cmpgt_epi8(zero, vc));
    }
    return cm;
}

static CRG_TARGET_AVX2 const char *simd_find_class_lit_avx2(const crg_class_lit_t *cl,
                                                            const char *hay, size_t len) {
    if (len < 2) {
        return nullptr;
    }
    const size_t limit = len - 1;
    const size_t lit_off = cl->lit_is_second ? 1u : 0u;
    const size_t cc_off = cl->lit_is_second ? 0u : 1u;
    const uint8_t lit = cl->lit;
    const uint8_t ci_mask = (cl->case_insensitive && lit >= 'a' && lit <= 'z') ? 0x20u : 0x00u;
    size_t i = 0;

    if (limit >= 32) {
        __m256i vlit = _mm256_set1_epi8((char)lit);
        __m256i vci = _mm256_set1_epi8((char)ci_mask);
        __m256i lo_lut = _mm256_broadcastsi128_si256(
            _mm_load_si128((const __m128i *)(const void *)cl->lo_lut));
        __m256i hi_lut = _mm256_broadcastsi128_si256(
            _mm_load_si128((const __m128i *)(const void *)cl->hi_lut));
        __m256i nib = _mm256_set1_epi8(0x0F);
        __m256i zero = _mm256_setzero_si256();

        for (; i + 32 <= limit; i += 32) {
            __m256i vl = _mm256_loadu_si256((const __m256i *)(const void *)(hay + i + lit_off));
            if (ci_mask != 0) {
                vl = _mm256_or_si256(vl, vci);
            }
            __m256i eq_lit = _mm256_cmpeq_epi8(vl, vlit);
            __m256i vc = _mm256_loadu_si256((const __m256i *)(const void *)(hay + i + cc_off));
            __m256i eq_cc = avx2_class_mask(cl, vc, lo_lut, hi_lut, nib, zero);
            uint32_t mask = (uint32_t)_mm256_movemask_epi8(_mm256_and_si256(eq_lit, eq_cc));
            if (CRG_UNLIKELY(mask != 0)) {
                return hay + i + (size_t)__builtin_ctz(mask);
            }
        }
    }

    return class_lit_scan_tail(cl, hay, i, limit);
}

static CRG_TARGET_AVX2 bool simd_teddy_find_avx2(const crg_teddy_t *t, const char *haystack,
                                                 size_t len, size_t *out_start, size_t *out_end) {
    if (t->count == 0 || len < t->min_len) {
        return false;
    }
    const size_t limit = len - t->min_len + 1;
    const unsigned char *p = (const unsigned char *)haystack;
    size_t i = 0;
    __m256i nib = _mm256_set1_epi8(0x0F);
    __m256i zero = _mm256_setzero_si256();

    if (t->fat) {
        // Classic Hyperscan 16-bucket Fat Teddy:
        // Duplicate 16 haystack bytes into both 128-bit lanes so ONE vpshufb checks
        // buckets 0..7 (lane 0) and buckets 8..15 (lane 1) simultaneously!
        if (limit >= 16) {
            __m256i lo0 = _mm256_load_si256((const __m256i *)(const void *)t->lo_masks[0]);
            __m256i hi0 = _mm256_load_si256((const __m256i *)(const void *)t->hi_masks[0]);
            __m256i lo1 = (t->fp_len >= 2u)
                              ? _mm256_load_si256((const __m256i *)(const void *)t->lo_masks[1])
                              : lo0;
            __m256i hi1 = (t->fp_len >= 2u)
                              ? _mm256_load_si256((const __m256i *)(const void *)t->hi_masks[1])
                              : hi0;
            __m256i lo2 = (t->fp_len == 3u)
                              ? _mm256_load_si256((const __m256i *)(const void *)t->lo_masks[2])
                              : lo0;
            __m256i hi2 = (t->fp_len == 3u)
                              ? _mm256_load_si256((const __m256i *)(const void *)t->hi_masks[2])
                              : hi0;
            __m128i zero128 = _mm_setzero_si128();

            for (; i + 16 <= limit; i += 16) {
                __m256i v0 = _mm256_broadcastsi128_si256(
                    _mm_loadu_si128((const __m128i *)(const void *)(p + i)));
                __m256i cand = _mm256_and_si256(
                    _mm256_shuffle_epi8(lo0, _mm256_and_si256(v0, nib)),
                    _mm256_shuffle_epi8(hi0, _mm256_and_si256(_mm256_srli_epi16(v0, 4), nib)));

                if (t->fp_len >= 2u) {
                    __m256i v1 = _mm256_broadcastsi128_si256(
                        _mm_loadu_si128((const __m128i *)(const void *)(p + i + 1)));
                    __m256i r1 = _mm256_and_si256(
                        _mm256_shuffle_epi8(lo1, _mm256_and_si256(v1, nib)),
                        _mm256_shuffle_epi8(hi1, _mm256_and_si256(_mm256_srli_epi16(v1, 4), nib)));
                    cand = _mm256_and_si256(cand, r1);
                    if (t->fp_len == 3u) {
                        __m256i v2 = _mm256_broadcastsi128_si256(
                            _mm_loadu_si128((const __m128i *)(const void *)(p + i + 2)));
                        __m256i r2 = _mm256_and_si256(
                            _mm256_shuffle_epi8(lo2, _mm256_and_si256(v2, nib)),
                            _mm256_shuffle_epi8(hi2,
                                                _mm256_and_si256(_mm256_srli_epi16(v2, 4), nib)));
                        cand = _mm256_and_si256(cand, r2);
                    }
                }

                if (CRG_UNLIKELY(!_mm256_testz_si256(cand, cand))) {
                    __m128i c_lo = _mm256_castsi256_si128(cand);
                    __m128i c_hi = _mm256_extracti128_si256(cand, 1);
                    uint32_t nz = (~(uint32_t)_mm_movemask_epi8(
                                      _mm_cmpeq_epi8(_mm_or_si128(c_lo, c_hi), zero128))) &
                                  0xFFFFu;
                    alignas(16) uint8_t lm_lo[16];
                    alignas(16) uint8_t lm_hi[16];
                    _mm_store_si128((__m128i *)(void *)lm_lo, c_lo);
                    _mm_store_si128((__m128i *)(void *)lm_hi, c_hi);
                    while (nz != 0) {
                        int bit = __builtin_ctz(nz);
                        nz &= nz - 1;
                        uint16_t bm =
                            (uint16_t)((unsigned)lm_lo[bit] | ((unsigned)lm_hi[bit] << 8));
                        if (teddy_verify_at_scalar_eq(t, haystack, len, i + (size_t)bit, bm,
                                                      out_start, out_end)) {
                            return true;
                        }
                    }
                }
            }
        }
        return teddy_scan_tail(t, haystack, len, i, limit, out_start, out_end);
    }

    // 8-bucket Slim Teddy: 32 haystack bytes per iteration
    if (limit >= 32) {
        __m256i lo0 = _mm256_broadcastsi128_si256(
            _mm_load_si128((const __m128i *)(const void *)t->lo_masks[0]));
        __m256i hi0 = _mm256_broadcastsi128_si256(
            _mm_load_si128((const __m128i *)(const void *)t->hi_masks[0]));

        if (t->fp_len == 3u) {
            __m256i lo1 = _mm256_broadcastsi128_si256(
                _mm_load_si128((const __m128i *)(const void *)t->lo_masks[1]));
            __m256i hi1 = _mm256_broadcastsi128_si256(
                _mm_load_si128((const __m128i *)(const void *)t->hi_masks[1]));
            __m256i lo2 = _mm256_broadcastsi128_si256(
                _mm_load_si128((const __m128i *)(const void *)t->lo_masks[2]));
            __m256i hi2 = _mm256_broadcastsi128_si256(
                _mm_load_si128((const __m128i *)(const void *)t->hi_masks[2]));

            for (; i + 32 <= limit; i += 32) {
                __m256i v0 = _mm256_loadu_si256((const __m256i *)(const void *)(p + i));
                __m256i v1 = _mm256_loadu_si256((const __m256i *)(const void *)(p + i + 1));
                __m256i v2 = _mm256_loadu_si256((const __m256i *)(const void *)(p + i + 2));
                __m256i r0 = _mm256_and_si256(
                    _mm256_shuffle_epi8(lo0, _mm256_and_si256(v0, nib)),
                    _mm256_shuffle_epi8(hi0, _mm256_and_si256(_mm256_srli_epi16(v0, 4), nib)));
                __m256i r1 = _mm256_and_si256(
                    _mm256_shuffle_epi8(lo1, _mm256_and_si256(v1, nib)),
                    _mm256_shuffle_epi8(hi1, _mm256_and_si256(_mm256_srli_epi16(v1, 4), nib)));
                __m256i r2 = _mm256_and_si256(
                    _mm256_shuffle_epi8(lo2, _mm256_and_si256(v2, nib)),
                    _mm256_shuffle_epi8(hi2, _mm256_and_si256(_mm256_srli_epi16(v2, 4), nib)));
                __m256i cand = _mm256_and_si256(_mm256_and_si256(r0, r1), r2);
                if (CRG_UNLIKELY(!_mm256_testz_si256(cand, cand))) {
                    uint32_t nz = ~(uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(cand, zero));
                    alignas(32) uint8_t lane_masks[32];
                    _mm256_store_si256((__m256i *)(void *)lane_masks, cand);
                    while (nz != 0) {
                        int bit = __builtin_ctz(nz);
                        nz &= nz - 1;
                        if (teddy_verify_at_scalar_eq(t, haystack, len, i + (size_t)bit,
                                                      (uint16_t)lane_masks[bit], out_start,
                                                      out_end)) {
                            return true;
                        }
                    }
                }
            }
        } else if (t->fp_len == 2u) {
            __m256i lo1 = _mm256_broadcastsi128_si256(
                _mm_load_si128((const __m128i *)(const void *)t->lo_masks[1]));
            __m256i hi1 = _mm256_broadcastsi128_si256(
                _mm_load_si128((const __m128i *)(const void *)t->hi_masks[1]));

            for (; i + 32 <= limit; i += 32) {
                __m256i v0 = _mm256_loadu_si256((const __m256i *)(const void *)(p + i));
                __m256i v1 = _mm256_loadu_si256((const __m256i *)(const void *)(p + i + 1));
                __m256i r0 = _mm256_and_si256(
                    _mm256_shuffle_epi8(lo0, _mm256_and_si256(v0, nib)),
                    _mm256_shuffle_epi8(hi0, _mm256_and_si256(_mm256_srli_epi16(v0, 4), nib)));
                __m256i r1 = _mm256_and_si256(
                    _mm256_shuffle_epi8(lo1, _mm256_and_si256(v1, nib)),
                    _mm256_shuffle_epi8(hi1, _mm256_and_si256(_mm256_srli_epi16(v1, 4), nib)));
                __m256i cand = _mm256_and_si256(r0, r1);
                if (CRG_UNLIKELY(!_mm256_testz_si256(cand, cand))) {
                    uint32_t nz = ~(uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(cand, zero));
                    alignas(32) uint8_t lane_masks[32];
                    _mm256_store_si256((__m256i *)(void *)lane_masks, cand);
                    while (nz != 0) {
                        int bit = __builtin_ctz(nz);
                        nz &= nz - 1;
                        if (teddy_verify_at_scalar_eq(t, haystack, len, i + (size_t)bit,
                                                      (uint16_t)lane_masks[bit], out_start,
                                                      out_end)) {
                            return true;
                        }
                    }
                }
            }
        } else {
            for (; i + 32 <= limit; i += 32) {
                __m256i v0 = _mm256_loadu_si256((const __m256i *)(const void *)(p + i));
                __m256i cand = _mm256_and_si256(
                    _mm256_shuffle_epi8(lo0, _mm256_and_si256(v0, nib)),
                    _mm256_shuffle_epi8(hi0, _mm256_and_si256(_mm256_srli_epi16(v0, 4), nib)));
                if (CRG_UNLIKELY(!_mm256_testz_si256(cand, cand))) {
                    uint32_t nz = ~(uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(cand, zero));
                    alignas(32) uint8_t lane_masks[32];
                    _mm256_store_si256((__m256i *)(void *)lane_masks, cand);
                    while (nz != 0) {
                        int bit = __builtin_ctz(nz);
                        nz &= nz - 1;
                        if (teddy_verify_at_scalar_eq(t, haystack, len, i + (size_t)bit,
                                                      (uint16_t)lane_masks[bit], out_start,
                                                      out_end)) {
                            return true;
                        }
                    }
                }
            }
        }
    }

    return teddy_scan_tail(t, haystack, len, i, limit, out_start, out_end);
}

#endif /* CRG_X86_COMPILE_AVX2 || CRG_X86_RUNTIME_DISPATCH */

/* ----------------------------------------------------------------------------
 * x86-64 SSE2 baseline (16 B/cycle, guaranteed on every x86-64 CPU)
 * ---------------------------------------------------------------------------- */
#if CRG_X86_RUNTIME_DISPATCH

static const char *simd_memchr_sse2(const char *hay, uint8_t needle, size_t len) {
    if (len == 0) {
        return nullptr;
    }
    const unsigned char *p = (const unsigned char *)hay;
    size_t i = 0;
    if (len >= 16) {
        __m128i vn = _mm_set1_epi8((char)needle);
        for (; i + 16 <= len; i += 16) {
            __m128i chunk = _mm_loadu_si128((const __m128i *)(const void *)(p + i));
            uint32_t mask = (uint32_t)_mm_movemask_epi8(_mm_cmpeq_epi8(chunk, vn));
            if (mask != 0) {
                return (const char *)(p + i + (size_t)__builtin_ctz(mask));
            }
        }
    }
    for (; i < len; ++i) {
        if (p[i] == needle) {
            return (const char *)(p + i);
        }
    }
    return nullptr;
}

static const char *simd_memrchr_sse2(const char *hay, uint8_t needle, size_t len) {
    if (len == 0) {
        return nullptr;
    }
    const unsigned char *p = (const unsigned char *)hay;
    size_t i = len;
    if (i >= 16) {
        __m128i tv = _mm_set1_epi8((char)needle);
        while (i >= 16) {
            i -= 16;
            __m128i chunk = _mm_loadu_si128((const __m128i *)(const void *)(p + i));
            uint32_t mask = (uint32_t)_mm_movemask_epi8(_mm_cmpeq_epi8(chunk, tv));
            if (mask != 0) {
                int hi_bit = 31 - __builtin_clz(mask);
                return (const char *)(p + i + (size_t)hi_bit);
            }
        }
    }
    while (i > 0) {
        --i;
        if (p[i] == needle) {
            return (const char *)(p + i);
        }
    }
    return nullptr;
}

static const char *simd_memchr2_sse2(const char *hay, uint8_t b1, uint8_t b2, size_t len) {
    if (len == 0) {
        return nullptr;
    }
    const unsigned char *p = (const unsigned char *)hay;
    size_t i = 0;
    if (len >= 16) {
        __m128i v1 = _mm_set1_epi8((char)b1);
        __m128i v2 = _mm_set1_epi8((char)b2);
        for (; i + 16 <= len; i += 16) {
            __m128i chunk = _mm_loadu_si128((const __m128i *)(const void *)(p + i));
            __m128i eq = _mm_or_si128(_mm_cmpeq_epi8(chunk, v1), _mm_cmpeq_epi8(chunk, v2));
            uint32_t mask = (uint32_t)_mm_movemask_epi8(eq);
            if (mask != 0) {
                return (const char *)(p + i + (size_t)__builtin_ctz(mask));
            }
        }
    }
    for (; i < len; ++i) {
        if (p[i] == b1 || p[i] == b2) {
            return (const char *)(p + i);
        }
    }
    return nullptr;
}

static size_t simd_count_nl_sse2(const char *buf, size_t len) {
    const unsigned char *p = (const unsigned char *)buf;
    size_t total = 0;
    size_t i = 0;
    if (len >= 16) {
        __m128i vnl = _mm_set1_epi8('\n');
        __m128i zero = _mm_setzero_si128();
        while (i + 64 <= len) {
            size_t blocks = (len - i) / 64;
            if (blocks > 255) {
                blocks = 255;
            }
            __m128i acc0 = zero;
            __m128i acc1 = zero;
            __m128i acc2 = zero;
            __m128i acc3 = zero;
            for (size_t b = 0; b < blocks; ++b, i += 64) {
                acc0 = _mm_sub_epi8(
                    acc0, _mm_cmpeq_epi8(_mm_loadu_si128((const __m128i *)(const void *)(p + i)),
                                         vnl));
                acc1 = _mm_sub_epi8(
                    acc1,
                    _mm_cmpeq_epi8(_mm_loadu_si128((const __m128i *)(const void *)(p + i + 16)),
                                   vnl));
                acc2 = _mm_sub_epi8(
                    acc2,
                    _mm_cmpeq_epi8(_mm_loadu_si128((const __m128i *)(const void *)(p + i + 32)),
                                   vnl));
                acc3 = _mm_sub_epi8(
                    acc3,
                    _mm_cmpeq_epi8(_mm_loadu_si128((const __m128i *)(const void *)(p + i + 48)),
                                   vnl));
            }
            __m128i s = _mm_add_epi64(
                _mm_add_epi64(_mm_sad_epu8(acc0, zero), _mm_sad_epu8(acc1, zero)),
                _mm_add_epi64(_mm_sad_epu8(acc2, zero), _mm_sad_epu8(acc3, zero)));
            total += (size_t)_mm_cvtsi128_si64(s) +
                     (size_t)_mm_cvtsi128_si64(_mm_srli_si128(s, 8));
        }
        for (; i + 16 <= len; i += 16) {
            uint32_t m = (uint32_t)_mm_movemask_epi8(
                _mm_cmpeq_epi8(_mm_loadu_si128((const __m128i *)(const void *)(p + i)), vnl));
            total += (size_t)__builtin_popcount(m);
        }
    }
    for (; i < len; ++i) {
        total += (p[i] == '\n') ? 1u : 0u;
    }
    return total;
}

static bool simd_eq_ci_sse2(const char *a, const char *b, size_t len) {
    size_t i = 0;
    for (; i + 16 <= len; i += 16) {
        __m128i va = CRG_SSE2_TOLOWER(_mm_loadu_si128((const __m128i *)(const void *)(a + i)));
        __m128i vb = CRG_SSE2_TOLOWER(_mm_loadu_si128((const __m128i *)(const void *)(b + i)));
        if (_mm_movemask_epi8(_mm_cmpeq_epi8(va, vb)) != 0xFFFF) {
            return false;
        }
    }
    for (; i < len; ++i) {
        if (CRG_SIMD_TOLOWER_U8(a[i]) != CRG_SIMD_TOLOWER_U8(b[i])) {
            return false;
        }
    }
    return true;
}

static const char *simd_find_lit_sse2(const crg_lit_finder_t *f, const char *hay, size_t len) {
    const size_t nlen = f->len;
    if (nlen == 0) {
        return hay;
    }
    if (nlen > len) {
        return nullptr;
    }
    if (nlen == 1) {
        if (f->case_insensitive && f->rare_b0 >= 'a' && f->rare_b0 <= 'z') {
            return simd_memchr2_sse2(hay, f->rare_b0, (uint8_t)(f->rare_b0 ^ 0x20u), len);
        }
        return simd_memchr_sse2(hay, f->rare_b0, len);
    }

    const size_t off0 = f->rare_off0;
    const size_t off1 = f->rare_off1;
    const uint8_t b0 = f->rare_b0;
    const uint8_t b1 = f->rare_b1;
    const size_t limit = len - nlen + 1;
    size_t i = 0;

    if (!f->case_insensitive) {
        if (limit >= 16) {
            __m128i vb0 = _mm_set1_epi8((char)b0);
            __m128i vb1 = _mm_set1_epi8((char)b1);
            for (; i + 16 <= limit; i += 16) {
                __m128i c0 = _mm_loadu_si128((const __m128i *)(const void *)(hay + i + off0));
                __m128i c1 = _mm_loadu_si128((const __m128i *)(const void *)(hay + i + off1));
                uint32_t mask = (uint32_t)_mm_movemask_epi8(
                    _mm_and_si128(_mm_cmpeq_epi8(c0, vb0), _mm_cmpeq_epi8(c1, vb1)));
                while (CRG_UNLIKELY(mask != 0)) {
                    int bit = __builtin_ctz(mask);
                    const char *cand = hay + i + (size_t)bit;
                    if (nlen == 2 || memcmp(cand, f->needle, nlen) == 0) {
                        return cand;
                    }
                    mask &= mask - 1;
                }
            }
        }
        for (; i < limit; ++i) {
            if ((uint8_t)hay[i + off0] == b0 && (uint8_t)hay[i + off1] == b1) {
                if (nlen == 2 || memcmp(hay + i, f->needle, nlen) == 0) {
                    return hay + i;
                }
            }
        }
        return nullptr;
    }

    const uint8_t m0 = (b0 >= 'a' && b0 <= 'z') ? 0x20u : 0x00u;
    const uint8_t m1 = (b1 >= 'a' && b1 <= 'z') ? 0x20u : 0x00u;

    if (limit >= 16) {
        __m128i vb0 = _mm_set1_epi8((char)b0);
        __m128i vb1 = _mm_set1_epi8((char)b1);
        __m128i vm0 = _mm_set1_epi8((char)m0);
        __m128i vm1 = _mm_set1_epi8((char)m1);
        for (; i + 16 <= limit; i += 16) {
            __m128i c0 = _mm_or_si128(
                _mm_loadu_si128((const __m128i *)(const void *)(hay + i + off0)), vm0);
            __m128i c1 = _mm_or_si128(
                _mm_loadu_si128((const __m128i *)(const void *)(hay + i + off1)), vm1);
            uint32_t mask = (uint32_t)_mm_movemask_epi8(
                _mm_and_si128(_mm_cmpeq_epi8(c0, vb0), _mm_cmpeq_epi8(c1, vb1)));
            while (CRG_UNLIKELY(mask != 0)) {
                int bit = __builtin_ctz(mask);
                const char *cand = hay + i + (size_t)bit;
                if (nlen == 2 || simd_eq_ci_sse2(cand, f->needle, nlen)) {
                    return cand;
                }
                mask &= mask - 1;
            }
        }
    }
    for (; i < limit; ++i) {
        if (((uint8_t)hay[i + off0] | m0) == b0 && ((uint8_t)hay[i + off1] | m1) == b1) {
            if (nlen == 2 || simd_eq_ci_sse2(hay + i, f->needle, nlen)) {
                return hay + i;
            }
        }
    }
    return nullptr;
}

static const char *simd_memchr_set_sse2(const char *hay, const uint8_t *set, size_t set_len,
                                        size_t len) {
    if (len == 0 || set_len == 0) {
        return nullptr;
    }
    if (set_len == 1) {
        return simd_memchr_sse2(hay, set[0], len);
    }
    if (set_len == 2) {
        return simd_memchr2_sse2(hay, set[0], set[1], len);
    }
    if (set_len <= 4 && len >= 16) {
        const unsigned char *p = (const unsigned char *)hay;
        size_t i = 0;
        __m128i v0 = _mm_set1_epi8((char)set[0]);
        __m128i v1 = _mm_set1_epi8((char)set[1]);
        __m128i v2 = _mm_set1_epi8((char)set[2]);
        __m128i v3 = _mm_set1_epi8((char)set[set_len == 4 ? 3 : 0]);
        for (; i + 16 <= len; i += 16) {
            __m128i c = _mm_loadu_si128((const __m128i *)(const void *)(p + i));
            __m128i eq = _mm_or_si128(_mm_or_si128(_mm_cmpeq_epi8(c, v0), _mm_cmpeq_epi8(c, v1)),
                                      _mm_or_si128(_mm_cmpeq_epi8(c, v2), _mm_cmpeq_epi8(c, v3)));
            uint32_t mask = (uint32_t)_mm_movemask_epi8(eq);
            if (mask != 0) {
                return (const char *)(p + i + (size_t)__builtin_ctz(mask));
            }
        }
        return memchr_set_scalar(hay + i, set, set_len, len - i);
    }
    return memchr_set_scalar(hay, set, set_len, len);
}

static const char *simd_find_class_lit_sse2(const crg_class_lit_t *cl, const char *hay,
                                            size_t len) {
    if (len < 2) {
        return nullptr;
    }
    const size_t limit = len - 1;
    if (cl->cc == CRG_CC_LUT || limit < 16) {
        return class_lit_scan_tail(cl, hay, 0, limit);
    }

    const size_t lit_off = cl->lit_is_second ? 1u : 0u;
    const size_t cc_off = cl->lit_is_second ? 0u : 1u;
    const uint8_t lit = cl->lit;
    const uint8_t ci_mask = (cl->case_insensitive && lit >= 'a' && lit <= 'z') ? 0x20u : 0x00u;
    __m128i vlit = _mm_set1_epi8((char)lit);
    __m128i vci = _mm_set1_epi8((char)ci_mask);
    __m128i zero = _mm_setzero_si128();
    size_t i = 0;

    for (; i + 16 <= limit; i += 16) {
        __m128i vl = _mm_loadu_si128((const __m128i *)(const void *)(hay + i + lit_off));
        if (ci_mask != 0) {
            vl = _mm_or_si128(vl, vci);
        }
        __m128i eq_lit = _mm_cmpeq_epi8(vl, vlit);
        __m128i vc = _mm_loadu_si128((const __m128i *)(const void *)(hay + i + cc_off));
        __m128i eq_cc = zero;
        switch (cl->cc) {
        case CRG_CC_DIGIT:
        case CRG_CC_UPPER:
        case CRG_CC_LOWER:
        case CRG_CC_RANGE:
            eq_cc = _mm_cmpeq_epi8(
                _mm_subs_epu8(_mm_sub_epi8(vc, _mm_set1_epi8((char)cl->range_lo)),
                              _mm_set1_epi8((char)(uint8_t)(cl->range_hi - cl->range_lo))),
                zero);
            break;
        case CRG_CC_ALPHA:
            eq_cc = _mm_cmpeq_epi8(
                _mm_subs_epu8(_mm_sub_epi8(_mm_or_si128(vc, _mm_set1_epi8(0x20)),
                                           _mm_set1_epi8('a')),
                              _mm_set1_epi8(25)),
                zero);
            break;
        case CRG_CC_SPACE:
            eq_cc = _mm_or_si128(
                _mm_cmpeq_epi8(
                    _mm_subs_epu8(_mm_sub_epi8(vc, _mm_set1_epi8(0x09)), _mm_set1_epi8(4)), zero),
                _mm_cmpeq_epi8(vc, _mm_set1_epi8(' ')));
            break;
        case CRG_CC_WORD: {
            __m128i is_alpha = _mm_cmpeq_epi8(
                _mm_subs_epu8(_mm_sub_epi8(_mm_or_si128(vc, _mm_set1_epi8(0x20)),
                                           _mm_set1_epi8('a')),
                              _mm_set1_epi8(25)),
                zero);
            __m128i is_dig = _mm_cmpeq_epi8(
                _mm_subs_epu8(_mm_sub_epi8(vc, _mm_set1_epi8('0')), _mm_set1_epi8(9)), zero);
            eq_cc = _mm_or_si128(_mm_or_si128(is_alpha, is_dig),
                                 _mm_cmpeq_epi8(vc, _mm_set1_epi8('_')));
            break;
        }
        case CRG_CC_LUT:
            break;
        }
        if (cl->allow_non_ascii) {
            eq_cc = _mm_or_si128(eq_cc, _mm_cmpgt_epi8(zero, vc));
        }
        uint32_t mask = (uint32_t)_mm_movemask_epi8(_mm_and_si128(eq_lit, eq_cc));
        if (CRG_UNLIKELY(mask != 0)) {
            return hay + i + (size_t)__builtin_ctz(mask);
        }
    }

    return class_lit_scan_tail(cl, hay, i, limit);
}

// SSE2 baseline does not guarantee SSSE3 (pshufb), so Teddy uses fast nibble-table scalar lookup.
static bool simd_teddy_find_sse2(const crg_teddy_t *t, const char *haystack, size_t len,
                                 size_t *out_start, size_t *out_end) {
    if (t->count == 0 || len < t->min_len) {
        return false;
    }
    return teddy_scan_tail(t, haystack, len, 0, len - t->min_len + 1, out_start, out_end);
}

typedef struct {
    const char *(*memchr_fn)(const char *, uint8_t, size_t);
    const char *(*memrchr_fn)(const char *, uint8_t, size_t);
    const char *(*memchr2_fn)(const char *, uint8_t, uint8_t, size_t);
    const char *(*memchr_set_fn)(const char *, const uint8_t *, size_t, size_t);
    size_t (*count_nl_fn)(const char *, size_t);
    bool (*eq_ci_fn)(const char *, const char *, size_t);
    const char *(*find_lit_fn)(const crg_lit_finder_t *, const char *, size_t);
    const char *(*find_class_lit_fn)(const crg_class_lit_t *, const char *, size_t);
    bool (*teddy_find_fn)(const crg_teddy_t *, const char *, size_t, size_t *, size_t *);
} crg_x86_simd_dispatch_t;

static crg_x86_simd_dispatch_t g_simd_dispatch = {
    .memchr_fn = simd_memchr_sse2,
    .memrchr_fn = simd_memrchr_sse2,
    .memchr2_fn = simd_memchr2_sse2,
    .memchr_set_fn = simd_memchr_set_sse2,
    .count_nl_fn = simd_count_nl_sse2,
    .eq_ci_fn = simd_eq_ci_sse2,
    .find_lit_fn = simd_find_lit_sse2,
    .find_class_lit_fn = simd_find_class_lit_sse2,
    .teddy_find_fn = simd_teddy_find_sse2,
};
static pthread_once_t g_simd_once = PTHREAD_ONCE_INIT;
static _Atomic bool g_simd_ready = false;

#if !CRG_X86_USE_BUILTIN_CPU
static uint64_t x86_xgetbv0(void) {
    uint32_t eax = 0;
    uint32_t edx = 0;
    __asm__ volatile(".byte 0x0f, 0x01, 0xd0" : "=a"(eax), "=d"(edx) : "c"(0u));
    return ((uint64_t)edx << 32) | eax;
}
#endif

static void simd_dispatch_init(void) {
    bool has_avx512bw = false;
    bool has_avx2 = false;

#if CRG_X86_USE_BUILTIN_CPU
#if defined(__GNUC__) && !defined(__clang__)
    __builtin_cpu_init();
#endif
    has_avx512bw = __builtin_cpu_supports("avx512bw") != 0;
    has_avx2 = __builtin_cpu_supports("avx2") != 0;
#else
    unsigned int max_leaf = __get_cpuid_max(0, nullptr);
    if (max_leaf >= 7) {
        unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
        __cpuid_count(1, 0, eax, ebx, ecx, edx);
        bool has_osxsave = (ecx & (1u << 27)) != 0;
        bool has_avx = (ecx & (1u << 28)) != 0;
        if (has_osxsave && has_avx) {
            uint64_t xcr0 = x86_xgetbv0();
            bool os_avx = (xcr0 & 0x6ULL) == 0x6ULL;
            bool os_avx512 = (xcr0 & 0xE6ULL) == 0xE6ULL;
            __cpuid_count(7, 0, eax, ebx, ecx, edx);
            has_avx2 = os_avx && ((ebx & (1u << 5)) != 0);
            has_avx512bw =
                os_avx512 && ((ebx & (1u << 16)) != 0) && ((ebx & (1u << 30)) != 0);
        }
    }
#endif

    if (has_avx512bw) {
        g_simd_dispatch.memchr_fn = simd_memchr_avx512;
        g_simd_dispatch.memrchr_fn = simd_memrchr_avx512;
        g_simd_dispatch.memchr2_fn = simd_memchr2_avx512;
        g_simd_dispatch.memchr_set_fn = simd_memchr_set_avx512;
        g_simd_dispatch.count_nl_fn = simd_count_nl_avx512;
        g_simd_dispatch.eq_ci_fn = simd_eq_ci_avx512;
        g_simd_dispatch.find_lit_fn = simd_find_lit_avx512;
        g_simd_dispatch.find_class_lit_fn = simd_find_class_lit_avx512;
        g_simd_dispatch.teddy_find_fn = simd_teddy_find_avx512;
    } else if (has_avx2) {
        g_simd_dispatch.memchr_fn = simd_memchr_avx2;
        g_simd_dispatch.memrchr_fn = simd_memrchr_avx2;
        g_simd_dispatch.memchr2_fn = simd_memchr2_avx2;
        g_simd_dispatch.memchr_set_fn = simd_memchr_set_avx2;
        g_simd_dispatch.count_nl_fn = simd_count_nl_avx2;
        g_simd_dispatch.eq_ci_fn = simd_eq_ci_avx2;
        g_simd_dispatch.find_lit_fn = simd_find_lit_avx2;
        g_simd_dispatch.find_class_lit_fn = simd_find_class_lit_avx2;
        g_simd_dispatch.teddy_find_fn = simd_teddy_find_avx2;
    }
    atomic_store_explicit(&g_simd_ready, true, memory_order_release);
}

static __attribute__((constructor)) void simd_dispatch_ctor(void) {
    pthread_once(&g_simd_once, simd_dispatch_init);
}

CRG_INLINE void simd_dispatch_ensure(void) {
    if (CRG_UNLIKELY(!atomic_load_explicit(&g_simd_ready, memory_order_acquire))) {
        pthread_once(&g_simd_once, simd_dispatch_init);
    }
}

const char *crg_simd_memchr(const char *haystack, uint8_t needle, size_t len) {
    simd_dispatch_ensure();
    return g_simd_dispatch.memchr_fn(haystack, needle, len);
}

const char *crg_simd_memrchr(const char *haystack, uint8_t needle, size_t len) {
    simd_dispatch_ensure();
    return g_simd_dispatch.memrchr_fn(haystack, needle, len);
}

const char *crg_simd_memchr2(const char *haystack, uint8_t b1, uint8_t b2, size_t len) {
    simd_dispatch_ensure();
    return g_simd_dispatch.memchr2_fn(haystack, b1, b2, len);
}

const char *crg_simd_memchr_set(const char *haystack, const uint8_t *set, size_t set_len,
                                size_t len) {
    simd_dispatch_ensure();
    return g_simd_dispatch.memchr_set_fn(haystack, set, set_len, len);
}

size_t crg_simd_count_nl(const char *buf, size_t len) {
    simd_dispatch_ensure();
    return g_simd_dispatch.count_nl_fn(buf, len);
}

bool crg_simd_eq_ci(const char *a, const char *b, size_t len) {
    simd_dispatch_ensure();
    return g_simd_dispatch.eq_ci_fn(a, b, len);
}

const char *crg_simd_find_lit(const crg_lit_finder_t *f, const char *haystack, size_t len) {
    simd_dispatch_ensure();
    return g_simd_dispatch.find_lit_fn(f, haystack, len);
}

const char *crg_simd_find_class_lit(const crg_class_lit_t *cl, const char *haystack, size_t len) {
    simd_dispatch_ensure();
    return g_simd_dispatch.find_class_lit_fn(cl, haystack, len);
}

bool crg_teddy_find(const crg_teddy_t *t, const char *haystack, size_t len, size_t *out_start,
                    size_t *out_end) {
    simd_dispatch_ensure();
    return g_simd_dispatch.teddy_find_fn(t, haystack, len, out_start, out_end);
}

#elif CRG_X86_COMPILE_AVX512

const char *crg_simd_memchr(const char *haystack, uint8_t needle, size_t len) {
    return simd_memchr_avx512(haystack, needle, len);
}

const char *crg_simd_memrchr(const char *haystack, uint8_t needle, size_t len) {
    return simd_memrchr_avx512(haystack, needle, len);
}

const char *crg_simd_memchr2(const char *haystack, uint8_t b1, uint8_t b2, size_t len) {
    return simd_memchr2_avx512(haystack, b1, b2, len);
}

const char *crg_simd_memchr_set(const char *haystack, const uint8_t *set, size_t set_len,
                                size_t len) {
    return simd_memchr_set_avx512(haystack, set, set_len, len);
}

size_t crg_simd_count_nl(const char *buf, size_t len) {
    return simd_count_nl_avx512(buf, len);
}

bool crg_simd_eq_ci(const char *a, const char *b, size_t len) {
    return simd_eq_ci_avx512(a, b, len);
}

const char *crg_simd_find_lit(const crg_lit_finder_t *f, const char *haystack, size_t len) {
    return simd_find_lit_avx512(f, haystack, len);
}

const char *crg_simd_find_class_lit(const crg_class_lit_t *cl, const char *haystack, size_t len) {
    return simd_find_class_lit_avx512(cl, haystack, len);
}

bool crg_teddy_find(const crg_teddy_t *t, const char *haystack, size_t len, size_t *out_start,
                    size_t *out_end) {
    return simd_teddy_find_avx512(t, haystack, len, out_start, out_end);
}

#else /* CRG_X86_COMPILE_AVX2 */

const char *crg_simd_memchr(const char *haystack, uint8_t needle, size_t len) {
    return simd_memchr_avx2(haystack, needle, len);
}

const char *crg_simd_memrchr(const char *haystack, uint8_t needle, size_t len) {
    return simd_memrchr_avx2(haystack, needle, len);
}

const char *crg_simd_memchr2(const char *haystack, uint8_t b1, uint8_t b2, size_t len) {
    return simd_memchr2_avx2(haystack, b1, b2, len);
}

const char *crg_simd_memchr_set(const char *haystack, const uint8_t *set, size_t set_len,
                                size_t len) {
    return simd_memchr_set_avx2(haystack, set, set_len, len);
}

size_t crg_simd_count_nl(const char *buf, size_t len) {
    return simd_count_nl_avx2(buf, len);
}

bool crg_simd_eq_ci(const char *a, const char *b, size_t len) {
    return simd_eq_ci_avx2(a, b, len);
}

const char *crg_simd_find_lit(const crg_lit_finder_t *f, const char *haystack, size_t len) {
    return simd_find_lit_avx2(f, haystack, len);
}

const char *crg_simd_find_class_lit(const crg_class_lit_t *cl, const char *haystack, size_t len) {
    return simd_find_class_lit_avx2(cl, haystack, len);
}

bool crg_teddy_find(const crg_teddy_t *t, const char *haystack, size_t len, size_t *out_start,
                    size_t *out_end) {
    return simd_teddy_find_avx2(t, haystack, len, out_start, out_end);
}

#endif

/* ============================================================================
 * ARM64 SVE2 (predicated, zero scalar tail) & ARM64 / ARM NEON (16B / 64B unrolled)
 *   - Compile-time SVE2 direct calls when built with -march=armv9-a / +sve2.
 *   - Portable Linux aarch64: compile both SVE2 (via target("+sve2")) and NEON,
 *     dispatching once at startup via getauxval(AT_HWCAP2) & HWCAP2_SVE2.
 *   - Apple Silicon / non-Linux / older toolchains: direct NEON calls.
 * ============================================================================ */
#elif defined(__aarch64__) || defined(__ARM_NEON)

#if defined(__aarch64__) && defined(__ARM_FEATURE_SVE2)
#define CRG_ARM64_COMPILE_SVE2 1
#define CRG_ARM64_SVE2_RUNTIME_DISPATCH 0
#define CRG_TARGET_SVE2
#elif defined(__aarch64__) && defined(__linux__) && !defined(__ARM_FEATURE_SVE2) &&                \
    defined(__AARCH64EL__) && defined(__has_include) && defined(__has_attribute) &&                \
    ((defined(__clang__) && (__clang_major__ >= 16)) ||                                            \
     (defined(__GNUC__) && !defined(__clang__) && (__GNUC__ >= 14)))
#if __has_attribute(target) && __has_include(<arm_sve.h>) && __has_include(<sys/auxv.h>)
#define CRG_ARM64_COMPILE_SVE2 0
#define CRG_ARM64_SVE2_RUNTIME_DISPATCH 1
#define CRG_TARGET_SVE2 __attribute__((target("+sve2")))
#else
#define CRG_ARM64_COMPILE_SVE2 0
#define CRG_ARM64_SVE2_RUNTIME_DISPATCH 0
#endif
#else
#define CRG_ARM64_COMPILE_SVE2 0
#define CRG_ARM64_SVE2_RUNTIME_DISPATCH 0
#endif

/* ----------------------------------------------------------------------------
 * ARM64 SVE2 kernels (predicated, zero scalar tail)
 * ---------------------------------------------------------------------------- */
#if CRG_ARM64_COMPILE_SVE2 || CRG_ARM64_SVE2_RUNTIME_DISPATCH
#include <arm_sve.h>

static inline CRG_TARGET_SVE2 svuint8_t sve2_ascii_tolower(svbool_t pg, svuint8_t v) {
    svbool_t ge_a = svcmpge_n_u8(pg, v, (uint8_t)'A');
    svbool_t is_upper = svcmple_n_u8(ge_a, v, (uint8_t)'Z');
    return svadd_n_u8_m(is_upper, v, 0x20u);
}

static CRG_TARGET_SVE2 const char *simd_memchr_sve2(const char *hay, uint8_t needle, size_t len) {
    if (len == 0) {
        return nullptr;
    }
    const uint8_t *p = (const uint8_t *)hay;
    const uint64_t vl = svcntb();
    for (uint64_t i = 0; i < (uint64_t)len; i += vl) {
        svbool_t pg = svwhilelt_b8_u64(i, (uint64_t)len);
        svuint8_t chunk = svld1_u8(pg, p + i);
        svbool_t cmp = svcmpeq_n_u8(pg, chunk, needle);
        if (svptest_any(pg, cmp)) {
            uint64_t lane = svcntp_b8(pg, svbrkb_b_z(pg, cmp));
            return (const char *)(p + i + lane);
        }
    }
    return nullptr;
}

static CRG_TARGET_SVE2 const char *simd_memrchr_sve2(const char *hay, uint8_t needle, size_t len) {
    if (len == 0) {
        return nullptr;
    }
    const uint8_t *p = (const uint8_t *)hay;
    const uint64_t vl = svcntb();
    uint64_t i = (uint64_t)len;
    while (i > 0) {
        uint64_t step = (i >= vl) ? vl : i;
        i -= step;
        svbool_t pg = svwhilelt_b8_u64((uint64_t)0, step);
        svuint8_t chunk = svld1_u8(pg, p + i);
        svbool_t cmp = svcmpeq_n_u8(pg, chunk, needle);
        if (svptest_any(pg, cmp)) {
            svbool_t rev = svrev_b8(cmp);
            svbool_t all = svptrue_b8();
            uint64_t leading = svcntp_b8(all, svbrkb_b_z(all, rev));
            uint64_t hi_lane = vl - 1u - leading;
            return (const char *)(p + i + hi_lane);
        }
    }
    return nullptr;
}

static CRG_TARGET_SVE2 const char *simd_memchr2_sve2(const char *hay, uint8_t b1, uint8_t b2,
                                                     size_t len) {
    if (len == 0) {
        return nullptr;
    }
    uint8_t set16[16];
    set16[0] = b1;
    for (size_t k = 1; k < 16; ++k) {
        set16[k] = b2;
    }
    svuint8_t pat = svld1rq_u8(svptrue_b8(), set16);
    const uint8_t *p = (const uint8_t *)hay;
    const uint64_t vl = svcntb();
    for (uint64_t i = 0; i < (uint64_t)len; i += vl) {
        svbool_t pg = svwhilelt_b8_u64(i, (uint64_t)len);
        svuint8_t chunk = svld1_u8(pg, p + i);
        svbool_t cmp = svmatch_u8(pg, chunk, pat);
        if (svptest_any(pg, cmp)) {
            uint64_t lane = svcntp_b8(pg, svbrkb_b_z(pg, cmp));
            return (const char *)(p + i + lane);
        }
    }
    return nullptr;
}

static CRG_TARGET_SVE2 const char *simd_memchr_set_sve2(const char *hay, const uint8_t *set,
                                                        size_t set_len, size_t len) {
    if (len == 0 || set_len == 0) {
        return nullptr;
    }
    if (set_len == 1) {
        return simd_memchr_sve2(hay, set[0], len);
    }
    if (set_len <= 16) {
        uint8_t set16[16];
        for (size_t k = 0; k < 16; ++k) {
            set16[k] = set[k < set_len ? k : 0];
        }
        svuint8_t pat = svld1rq_u8(svptrue_b8(), set16);
        const uint8_t *p = (const uint8_t *)hay;
        const uint64_t vl = svcntb();
        for (uint64_t i = 0; i < (uint64_t)len; i += vl) {
            svbool_t pg = svwhilelt_b8_u64(i, (uint64_t)len);
            svuint8_t chunk = svld1_u8(pg, p + i);
            svbool_t cmp = svmatch_u8(pg, chunk, pat);
            if (svptest_any(pg, cmp)) {
                uint64_t lane = svcntp_b8(pg, svbrkb_b_z(pg, cmp));
                return (const char *)(p + i + lane);
            }
        }
        return nullptr;
    }
    return memchr_set_scalar(hay, set, set_len, len);
}

static CRG_TARGET_SVE2 size_t simd_count_nl_sve2(const char *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    const uint64_t vl = svcntb();
    size_t total = 0;
    for (uint64_t i = 0; i < (uint64_t)len; i += vl) {
        svbool_t pg = svwhilelt_b8_u64(i, (uint64_t)len);
        svuint8_t chunk = svld1_u8(pg, p + i);
        total += (size_t)svcntp_b8(pg, svcmpeq_n_u8(pg, chunk, (uint8_t)'\n'));
    }
    return total;
}

static CRG_TARGET_SVE2 bool simd_eq_ci_sve2(const char *a, const char *b, size_t len) {
    const uint64_t vl = svcntb();
    for (uint64_t i = 0; i < (uint64_t)len; i += vl) {
        svbool_t pg = svwhilelt_b8_u64(i, (uint64_t)len);
        svuint8_t va = sve2_ascii_tolower(pg, svld1_u8(pg, (const uint8_t *)(a + i)));
        svuint8_t vb = sve2_ascii_tolower(pg, svld1_u8(pg, (const uint8_t *)(b + i)));
        svbool_t neq = svcmpne_u8(pg, va, vb);
        if (svptest_any(pg, neq)) {
            return false;
        }
    }
    return true;
}

static CRG_TARGET_SVE2 const char *simd_find_lit_sve2(const crg_lit_finder_t *f, const char *hay,
                                                      size_t len) {
    const size_t nlen = f->len;
    if (nlen == 0) {
        return hay;
    }
    if (nlen > len) {
        return nullptr;
    }
    if (nlen == 1) {
        if (f->case_insensitive && f->rare_b0 >= 'a' && f->rare_b0 <= 'z') {
            return simd_memchr2_sve2(hay, f->rare_b0, (uint8_t)(f->rare_b0 ^ 0x20u), len);
        }
        return simd_memchr_sve2(hay, f->rare_b0, len);
    }

    const size_t off0 = f->rare_off0;
    const size_t off1 = f->rare_off1;
    const uint8_t b0 = f->rare_b0;
    const uint8_t b1 = f->rare_b1;
    const uint64_t limit = (uint64_t)(len - nlen + 1);
    const uint64_t vl = svcntb();

    if (!f->case_insensitive) {
        for (uint64_t i = 0; i < limit; i += vl) {
            svbool_t pg = svwhilelt_b8_u64(i, limit);
            svuint8_t c0 = svld1_u8(pg, (const uint8_t *)(hay + i + off0));
            svbool_t eq = svcmpeq_n_u8(pg, c0, b0);
            if (CRG_UNLIKELY(svptest_any(pg, eq))) {
                svuint8_t c1 = svld1_u8(eq, (const uint8_t *)(hay + i + off1));
                eq = svcmpeq_n_u8(eq, c1, b1);
                while (svptest_any(pg, eq)) {
                    uint64_t lane = svcntp_b8(pg, svbrkb_b_z(pg, eq));
                    const char *cand = hay + i + (size_t)lane;
                    if (nlen == 2 || memcmp(cand, f->needle, nlen) == 0) {
                        return cand;
                    }
                    eq = svbic_b_z(pg, eq, svbrka_b_z(pg, eq));
                }
            }
        }
        return nullptr;
    }

    const uint8_t m0 = (b0 >= 'a' && b0 <= 'z') ? 0x20u : 0x00u;
    const uint8_t m1 = (b1 >= 'a' && b1 <= 'z') ? 0x20u : 0x00u;
    for (uint64_t i = 0; i < limit; i += vl) {
        svbool_t pg = svwhilelt_b8_u64(i, limit);
        svuint8_t c0 = svorr_n_u8_x(pg, svld1_u8(pg, (const uint8_t *)(hay + i + off0)), m0);
        svbool_t eq = svcmpeq_n_u8(pg, c0, b0);
        if (CRG_UNLIKELY(svptest_any(pg, eq))) {
            svuint8_t c1 = svorr_n_u8_x(eq, svld1_u8(eq, (const uint8_t *)(hay + i + off1)), m1);
            eq = svcmpeq_n_u8(eq, c1, b1);
            while (svptest_any(pg, eq)) {
                uint64_t lane = svcntp_b8(pg, svbrkb_b_z(pg, eq));
                const char *cand = hay + i + (size_t)lane;
                if (nlen == 2 || simd_eq_ci_sve2(cand, f->needle, nlen)) {
                    return cand;
                }
                eq = svbic_b_z(pg, eq, svbrka_b_z(pg, eq));
            }
        }
    }
    return nullptr;
}

static CRG_TARGET_SVE2 const char *simd_find_class_lit_sve2(const crg_class_lit_t *cl,
                                                            const char *hay, size_t len) {
    if (len < 2) {
        return nullptr;
    }
    const uint64_t limit = (uint64_t)(len - 1);
    const size_t lit_off = cl->lit_is_second ? 1u : 0u;
    const size_t cc_off = cl->lit_is_second ? 0u : 1u;
    const uint8_t lit = cl->lit;
    const uint8_t ci_mask = (cl->case_insensitive && lit >= 'a' && lit <= 'z') ? 0x20u : 0x00u;
    const uint8_t *p = (const uint8_t *)hay;
    const uint64_t vl = svcntb();
    svbool_t pg16 = svwhilelt_b8_u64(0u, 16u);
    svuint8_t lo_lut = svld1_u8(pg16, cl->lo_lut);
    svuint8_t hi_lut = svld1_u8(pg16, cl->hi_lut);
    static const uint8_t k_digits16[16] = {'0', '1', '2', '3', '4', '5', '6', '7',
                                           '8', '9', '0', '0', '0', '0', '0', '0'};
    static const uint8_t k_space16[16] = {' ',  '\t', '\n', '\v', '\f', '\r', ' ', ' ',
                                          ' ',  ' ',  ' ',  ' ',  ' ',  ' ',  ' ', ' '};
    svuint8_t pat_digits = svld1rq_u8(svptrue_b8(), k_digits16);
    svuint8_t pat_space = svld1rq_u8(svptrue_b8(), k_space16);

    for (uint64_t i = 0; i < limit; i += vl) {
        svbool_t pg = svwhilelt_b8_u64(i, limit);
        svuint8_t vl_vec = svld1_u8(pg, p + i + lit_off);
        if (ci_mask != 0) {
            vl_vec = svorr_n_u8_x(pg, vl_vec, ci_mask);
        }
        svbool_t eq_lit = svcmpeq_n_u8(pg, vl_vec, lit);
        if (CRG_UNLIKELY(svptest_any(pg, eq_lit))) {
            svuint8_t vc = svld1_u8(eq_lit, p + i + cc_off);
            svbool_t eq_cc = svpfalse_b();
            switch (cl->cc) {
            case CRG_CC_DIGIT:
                eq_cc = svmatch_u8(eq_lit, vc, pat_digits);
                break;
            case CRG_CC_SPACE:
                eq_cc = svmatch_u8(eq_lit, vc, pat_space);
                break;
            case CRG_CC_UPPER:
            case CRG_CC_LOWER:
            case CRG_CC_RANGE:
                eq_cc = svcmple_n_u8(eq_lit, svsub_n_u8_x(eq_lit, vc, cl->range_lo),
                                     (uint8_t)(cl->range_hi - cl->range_lo));
                break;
            case CRG_CC_ALPHA:
                eq_cc = svcmple_n_u8(eq_lit,
                                     svsub_n_u8_x(eq_lit, svorr_n_u8_x(eq_lit, vc, 0x20u),
                                                  (uint8_t)'a'),
                                     25u);
                break;
            case CRG_CC_WORD:
            case CRG_CC_LUT: {
                svuint8_t r = svand_u8_x(eq_lit, svtbl_u8(lo_lut, svand_n_u8_x(eq_lit, vc, 0x0Fu)),
                                         svtbl_u8(hi_lut, svlsr_n_u8_x(eq_lit, vc, 4u)));
                eq_cc = svcmpne_n_u8(eq_lit, r, 0u);
                break;
            }
            }
            if (cl->allow_non_ascii) {
                eq_cc = svorr_b_z(eq_lit, eq_cc, svcmpge_n_u8(eq_lit, vc, 0x80u));
            }
            if (svptest_any(pg, eq_cc)) {
                uint64_t lane = svcntp_b8(pg, svbrkb_b_z(pg, eq_cc));
                return hay + (size_t)(i + lane);
            }
        }
    }
    return nullptr;
}

static CRG_TARGET_SVE2 bool simd_teddy_find_sve2(const crg_teddy_t *t, const char *haystack,
                                                 size_t len, size_t *out_start, size_t *out_end) {
    if (t->count == 0 || len < t->min_len) {
        return false;
    }
    const uint64_t limit = (uint64_t)(len - t->min_len + 1);
    const uint8_t *p = (const uint8_t *)haystack;
    const uint64_t vl = svcntb();
    svbool_t pg16 = svwhilelt_b8_u64(0u, 16u);
    svuint8_t lo0_a = svld1_u8(pg16, t->lo_masks[0]);
    svuint8_t hi0_a = svld1_u8(pg16, t->hi_masks[0]);
    svuint8_t lo1_a = (t->fp_len >= 2u) ? svld1_u8(pg16, t->lo_masks[1]) : lo0_a;
    svuint8_t hi1_a = (t->fp_len >= 2u) ? svld1_u8(pg16, t->hi_masks[1]) : hi0_a;
    svuint8_t lo2_a = (t->fp_len == 3u) ? svld1_u8(pg16, t->lo_masks[2]) : lo0_a;
    svuint8_t hi2_a = (t->fp_len == 3u) ? svld1_u8(pg16, t->hi_masks[2]) : hi0_a;

    if (t->fat) {
        svuint8_t lo0_b = svld1_u8(pg16, t->lo_masks[0] + 16);
        svuint8_t hi0_b = svld1_u8(pg16, t->hi_masks[0] + 16);
        svuint8_t lo1_b = (t->fp_len >= 2u) ? svld1_u8(pg16, t->lo_masks[1] + 16) : lo0_b;
        svuint8_t hi1_b = (t->fp_len >= 2u) ? svld1_u8(pg16, t->hi_masks[1] + 16) : hi0_b;
        svuint8_t lo2_b = (t->fp_len == 3u) ? svld1_u8(pg16, t->lo_masks[2] + 16) : lo0_b;
        svuint8_t hi2_b = (t->fp_len == 3u) ? svld1_u8(pg16, t->hi_masks[2] + 16) : hi0_b;

        for (uint64_t i = 0; i < limit; i += vl) {
            svbool_t pg = svwhilelt_b8_u64(i, limit);
            svuint8_t v0 = svld1_u8(pg, p + i);
            svuint8_t v0_lo = svand_n_u8_x(pg, v0, 0x0Fu);
            svuint8_t v0_hi = svlsr_n_u8_x(pg, v0, 4u);
            svuint8_t cand_a = svand_u8_x(pg, svtbl_u8(lo0_a, v0_lo), svtbl_u8(hi0_a, v0_hi));
            svuint8_t cand_b = svand_u8_x(pg, svtbl_u8(lo0_b, v0_lo), svtbl_u8(hi0_b, v0_hi));
            if (t->fp_len >= 2u) {
                svuint8_t v1 = svld1_u8(pg, p + i + 1);
                svuint8_t v1_lo = svand_n_u8_x(pg, v1, 0x0Fu);
                svuint8_t v1_hi = svlsr_n_u8_x(pg, v1, 4u);
                cand_a = svand_u8_x(pg, cand_a,
                                    svand_u8_x(pg, svtbl_u8(lo1_a, v1_lo), svtbl_u8(hi1_a, v1_hi)));
                cand_b = svand_u8_x(pg, cand_b,
                                    svand_u8_x(pg, svtbl_u8(lo1_b, v1_lo), svtbl_u8(hi1_b, v1_hi)));
                if (t->fp_len == 3u) {
                    svuint8_t v2 = svld1_u8(pg, p + i + 2);
                    svuint8_t v2_lo = svand_n_u8_x(pg, v2, 0x0Fu);
                    svuint8_t v2_hi = svlsr_n_u8_x(pg, v2, 4u);
                    cand_a =
                        svand_u8_x(pg, cand_a,
                                   svand_u8_x(pg, svtbl_u8(lo2_a, v2_lo), svtbl_u8(hi2_a, v2_hi)));
                    cand_b =
                        svand_u8_x(pg, cand_b,
                                   svand_u8_x(pg, svtbl_u8(lo2_b, v2_lo), svtbl_u8(hi2_b, v2_hi)));
                }
            }
            svbool_t nz = svcmpne_n_u8(pg, svorr_u8_x(pg, cand_a, cand_b), 0u);
            while (CRG_UNLIKELY(svptest_any(pg, nz))) {
                uint64_t lane = svcntp_b8(pg, svbrkb_b_z(pg, nz));
                size_t pos = (size_t)(i + lane);
                uint16_t bm = teddy_mask_at_scalar(t, p, pos);
                if (teddy_verify_at_scalar_eq(t, haystack, len, pos, bm, out_start, out_end)) {
                    return true;
                }
                nz = svbic_b_z(pg, nz, svbrka_b_z(pg, nz));
            }
        }
        return false;
    }

    for (uint64_t i = 0; i < limit; i += vl) {
        svbool_t pg = svwhilelt_b8_u64(i, limit);
        svuint8_t v0 = svld1_u8(pg, p + i);
        svuint8_t cand = svand_u8_x(pg, svtbl_u8(lo0_a, svand_n_u8_x(pg, v0, 0x0Fu)),
                                    svtbl_u8(hi0_a, svlsr_n_u8_x(pg, v0, 4u)));
        if (t->fp_len >= 2u) {
            svuint8_t v1 = svld1_u8(pg, p + i + 1);
            svuint8_t r1 = svand_u8_x(pg, svtbl_u8(lo1_a, svand_n_u8_x(pg, v1, 0x0Fu)),
                                      svtbl_u8(hi1_a, svlsr_n_u8_x(pg, v1, 4u)));
            cand = svand_u8_x(pg, cand, r1);
            if (t->fp_len == 3u) {
                svuint8_t v2 = svld1_u8(pg, p + i + 2);
                svuint8_t r2 = svand_u8_x(pg, svtbl_u8(lo2_a, svand_n_u8_x(pg, v2, 0x0Fu)),
                                          svtbl_u8(hi2_a, svlsr_n_u8_x(pg, v2, 4u)));
                cand = svand_u8_x(pg, cand, r2);
            }
        }
        svbool_t nz = svcmpne_n_u8(pg, cand, 0u);
        while (CRG_UNLIKELY(svptest_any(pg, nz))) {
            uint64_t lane = svcntp_b8(pg, svbrkb_b_z(pg, nz));
            size_t pos = (size_t)(i + lane);
            uint16_t bm = teddy_mask_at_scalar(t, p, pos);
            if (teddy_verify_at_scalar_eq(t, haystack, len, pos, bm, out_start, out_end)) {
                return true;
            }
            nz = svbic_b_z(pg, nz, svbrka_b_z(pg, nz));
        }
    }
    return false;
}

#endif /* CRG_ARM64_COMPILE_SVE2 || CRG_ARM64_SVE2_RUNTIME_DISPATCH */

/* ----------------------------------------------------------------------------
 * ARM64 / ARM NEON kernels (Apple Silicon 4-wide NEON + general AArch64)
 * ---------------------------------------------------------------------------- */
#if !CRG_ARM64_COMPILE_SVE2
#include <arm_neon.h>

// Fast 4-bits-per-lane NEON movemask via vshrn_n_u16 (2 instructions on little-endian ARM64).
// Each byte lane k (0..15) of a 0x00/0xFF comparison mask becomes nibble k (0x0 or 0xF).
#if defined(__AARCH64EL__) ||                                                                   \
    (defined(__BYTE_ORDER__) && defined(__ORDER_LITTLE_ENDIAN__) &&                             \
     __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
#define CRG_NEON_FAST_SHRN_MASK 1
CRG_INLINE uint64_t neon_mask64(uint8x16_t cmp) {
    uint8x8_t narrowed = vshrn_n_u16(vreinterpretq_u16_u8(cmp), 4);
    return vget_lane_u64(vreinterpret_u64_u8(narrowed), 0);
}
CRG_INLINE size_t neon_mask64_first(uint64_t m) {
    return (size_t)(__builtin_ctzll((unsigned long long)m) >> 2);
}
CRG_INLINE size_t neon_mask64_last(uint64_t m) {
    return (size_t)((63 - __builtin_clzll((unsigned long long)m)) >> 2);
}
#else
#define CRG_NEON_FAST_SHRN_MASK 0
CRG_INLINE uint16_t neon_movemask_u8(uint8x16_t cmp) {
    static const uint8_t mask_bytes[16] = {1, 2, 4, 8, 16, 32, 64, 128,
                                           1, 2, 4, 8, 16, 32, 64, 128};
    uint8x16_t bits = vandq_u8(cmp, vld1q_u8(mask_bytes));
    uint8x8_t lo = vget_low_u8(bits);
    uint8x8_t hi = vget_high_u8(bits);
    return (uint16_t)((unsigned)vaddv_u8(lo) | ((unsigned)vaddv_u8(hi) << 8));
}
#endif

CRG_INLINE uint8x16_t neon_ascii_tolower(uint8x16_t v) {
    uint8x16_t ge_a = vcgeq_u8(v, vdupq_n_u8('A'));
    uint8x16_t le_z = vcleq_u8(v, vdupq_n_u8('Z'));
    uint8x16_t is_upper = vandq_u8(ge_a, le_z);
    return vorrq_u8(v, vandq_u8(is_upper, vdupq_n_u8(0x20)));
}

static const char *simd_memchr_neon(const char *hay, uint8_t needle, size_t len) {
    if (len == 0) {
        return nullptr;
    }
    const uint8_t *p = (const uint8_t *)hay;
    size_t i = 0;

    if (len >= 64) {
        uint8x16_t vn = vdupq_n_u8(needle);
        for (; i + 64 <= len; i += 64) {
            uint8x16_t c0 = vceqq_u8(vld1q_u8(p + i), vn);
            uint8x16_t c1 = vceqq_u8(vld1q_u8(p + i + 16), vn);
            uint8x16_t c2 = vceqq_u8(vld1q_u8(p + i + 32), vn);
            uint8x16_t c3 = vceqq_u8(vld1q_u8(p + i + 48), vn);
            uint8x16_t any = vorrq_u8(vorrq_u8(c0, c1), vorrq_u8(c2, c3));
            if (CRG_UNLIKELY(vmaxvq_u8(any) != 0)) {
#if CRG_NEON_FAST_SHRN_MASK
                uint64_t m = neon_mask64(c0);
                if (m != 0) {
                    return (const char *)(p + i + neon_mask64_first(m));
                }
                m = neon_mask64(c1);
                if (m != 0) {
                    return (const char *)(p + i + 16 + neon_mask64_first(m));
                }
                m = neon_mask64(c2);
                if (m != 0) {
                    return (const char *)(p + i + 32 + neon_mask64_first(m));
                }
                m = neon_mask64(c3);
                return (const char *)(p + i + 48 + neon_mask64_first(m));
#else
                uint16_t m = neon_movemask_u8(c0);
                if (m != 0) {
                    return (const char *)(p + i + (size_t)__builtin_ctz((unsigned)m));
                }
                m = neon_movemask_u8(c1);
                if (m != 0) {
                    return (const char *)(p + i + 16 + (size_t)__builtin_ctz((unsigned)m));
                }
                m = neon_movemask_u8(c2);
                if (m != 0) {
                    return (const char *)(p + i + 32 + (size_t)__builtin_ctz((unsigned)m));
                }
                m = neon_movemask_u8(c3);
                return (const char *)(p + i + 48 + (size_t)__builtin_ctz((unsigned)m));
#endif
            }
        }
    }
    if (i + 16 <= len) {
        uint8x16_t vn = vdupq_n_u8(needle);
        for (; i + 16 <= len; i += 16) {
            uint8x16_t cmp = vceqq_u8(vld1q_u8(p + i), vn);
#if CRG_NEON_FAST_SHRN_MASK
            uint64_t m = neon_mask64(cmp);
            if (m != 0) {
                return (const char *)(p + i + neon_mask64_first(m));
            }
#else
            if (vmaxvq_u8(cmp) != 0) {
                uint16_t m = neon_movemask_u8(cmp);
                return (const char *)(p + i + (size_t)__builtin_ctz((unsigned)m));
            }
#endif
        }
    }
    for (; i < len; ++i) {
        if (p[i] == needle) {
            return (const char *)(p + i);
        }
    }
    return nullptr;
}

static const char *simd_memrchr_neon(const char *hay, uint8_t needle, size_t len) {
    if (len == 0) {
        return nullptr;
    }
    const uint8_t *p = (const uint8_t *)hay;
    size_t i = len;
    if (i >= 16) {
        uint8x16_t tv = vdupq_n_u8(needle);
        while (i >= 16) {
            i -= 16;
            uint8x16_t cmp = vceqq_u8(vld1q_u8(p + i), tv);
#if CRG_NEON_FAST_SHRN_MASK
            uint64_t m = neon_mask64(cmp);
            if (m != 0) {
                return (const char *)(p + i + neon_mask64_last(m));
            }
#else
            if (vmaxvq_u8(cmp) != 0) {
                uint16_t m = neon_movemask_u8(cmp);
                int hi_bit = 31 - __builtin_clz((unsigned)m);
                return (const char *)(p + i + (size_t)hi_bit);
            }
#endif
        }
    }
    while (i > 0) {
        --i;
        if (p[i] == needle) {
            return (const char *)(p + i);
        }
    }
    return nullptr;
}

static const char *simd_memchr2_neon(const char *hay, uint8_t b1, uint8_t b2, size_t len) {
    if (len == 0) {
        return nullptr;
    }
    const uint8_t *p = (const uint8_t *)hay;
    size_t i = 0;

    if (len >= 64) {
        uint8x16_t v1 = vdupq_n_u8(b1);
        uint8x16_t v2 = vdupq_n_u8(b2);
        for (; i + 64 <= len; i += 64) {
            uint8x16_t d0 = vld1q_u8(p + i);
            uint8x16_t d1 = vld1q_u8(p + i + 16);
            uint8x16_t d2 = vld1q_u8(p + i + 32);
            uint8x16_t d3 = vld1q_u8(p + i + 48);
            uint8x16_t c0 = vorrq_u8(vceqq_u8(d0, v1), vceqq_u8(d0, v2));
            uint8x16_t c1 = vorrq_u8(vceqq_u8(d1, v1), vceqq_u8(d1, v2));
            uint8x16_t c2 = vorrq_u8(vceqq_u8(d2, v1), vceqq_u8(d2, v2));
            uint8x16_t c3 = vorrq_u8(vceqq_u8(d3, v1), vceqq_u8(d3, v2));
            uint8x16_t any = vorrq_u8(vorrq_u8(c0, c1), vorrq_u8(c2, c3));
            if (CRG_UNLIKELY(vmaxvq_u8(any) != 0)) {
#if CRG_NEON_FAST_SHRN_MASK
                uint64_t m = neon_mask64(c0);
                if (m != 0) {
                    return (const char *)(p + i + neon_mask64_first(m));
                }
                m = neon_mask64(c1);
                if (m != 0) {
                    return (const char *)(p + i + 16 + neon_mask64_first(m));
                }
                m = neon_mask64(c2);
                if (m != 0) {
                    return (const char *)(p + i + 32 + neon_mask64_first(m));
                }
                m = neon_mask64(c3);
                return (const char *)(p + i + 48 + neon_mask64_first(m));
#else
                uint16_t m = neon_movemask_u8(c0);
                if (m != 0) {
                    return (const char *)(p + i + (size_t)__builtin_ctz((unsigned)m));
                }
                m = neon_movemask_u8(c1);
                if (m != 0) {
                    return (const char *)(p + i + 16 + (size_t)__builtin_ctz((unsigned)m));
                }
                m = neon_movemask_u8(c2);
                if (m != 0) {
                    return (const char *)(p + i + 32 + (size_t)__builtin_ctz((unsigned)m));
                }
                m = neon_movemask_u8(c3);
                return (const char *)(p + i + 48 + (size_t)__builtin_ctz((unsigned)m));
#endif
            }
        }
    }
    if (i + 16 <= len) {
        uint8x16_t v1 = vdupq_n_u8(b1);
        uint8x16_t v2 = vdupq_n_u8(b2);
        for (; i + 16 <= len; i += 16) {
            uint8x16_t d = vld1q_u8(p + i);
            uint8x16_t cmp = vorrq_u8(vceqq_u8(d, v1), vceqq_u8(d, v2));
#if CRG_NEON_FAST_SHRN_MASK
            uint64_t m = neon_mask64(cmp);
            if (m != 0) {
                return (const char *)(p + i + neon_mask64_first(m));
            }
#else
            if (vmaxvq_u8(cmp) != 0) {
                uint16_t m = neon_movemask_u8(cmp);
                return (const char *)(p + i + (size_t)__builtin_ctz((unsigned)m));
            }
#endif
        }
    }
    for (; i < len; ++i) {
        if (p[i] == b1 || p[i] == b2) {
            return (const char *)(p + i);
        }
    }
    return nullptr;
}

static size_t simd_count_nl_neon(const char *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t total = 0;
    size_t i = 0;

    if (len >= 16) {
        uint8x16_t vnl = vdupq_n_u8('\n');
        // 4 independent 16-lane uint8_t accumulators, up to 255 iterations = 16,320 B/reduction.
        while (i + 64 <= len) {
            size_t blocks = (len - i) / 64;
            if (blocks > 255) {
                blocks = 255;
            }
            uint8x16_t acc0 = vdupq_n_u8(0);
            uint8x16_t acc1 = vdupq_n_u8(0);
            uint8x16_t acc2 = vdupq_n_u8(0);
            uint8x16_t acc3 = vdupq_n_u8(0);
            for (size_t b = 0; b < blocks; ++b, i += 64) {
                acc0 = vsubq_u8(acc0, vceqq_u8(vld1q_u8(p + i), vnl));
                acc1 = vsubq_u8(acc1, vceqq_u8(vld1q_u8(p + i + 16), vnl));
                acc2 = vsubq_u8(acc2, vceqq_u8(vld1q_u8(p + i + 32), vnl));
                acc3 = vsubq_u8(acc3, vceqq_u8(vld1q_u8(p + i + 48), vnl));
            }
            uint16x8_t sum16 = vaddq_u16(vaddq_u16(vpaddlq_u8(acc0), vpaddlq_u8(acc1)),
                                         vaddq_u16(vpaddlq_u8(acc2), vpaddlq_u8(acc3)));
            total += (size_t)vaddvq_u16(sum16);
        }
        if (i + 16 <= len) {
            uint8x16_t acc = vdupq_n_u8(0);
            for (; i + 16 <= len; i += 16) {
                acc = vsubq_u8(acc, vceqq_u8(vld1q_u8(p + i), vnl));
            }
            total += (size_t)vaddvq_u16(vpaddlq_u8(acc));
        }
    }
    for (; i < len; ++i) {
        total += (p[i] == '\n') ? 1u : 0u;
    }
    return total;
}

static bool simd_eq_ci_neon(const char *a, const char *b, size_t len) {
    size_t i = 0;
    for (; i + 16 <= len; i += 16) {
        uint8x16_t va = neon_ascii_tolower(vld1q_u8((const uint8_t *)(a + i)));
        uint8x16_t vb = neon_ascii_tolower(vld1q_u8((const uint8_t *)(b + i)));
        uint8x16_t eq = vceqq_u8(va, vb);
        if (vminvq_u8(eq) == 0) {
            return false;
        }
    }
    for (; i < len; ++i) {
        if (CRG_SIMD_TOLOWER_U8(a[i]) != CRG_SIMD_TOLOWER_U8(b[i])) {
            return false;
        }
    }
    return true;
}

static const char *simd_find_lit_neon(const crg_lit_finder_t *f, const char *hay, size_t len) {
    const size_t nlen = f->len;
    if (nlen == 0) {
        return hay;
    }
    if (nlen > len) {
        return nullptr;
    }
    if (nlen == 1) {
        if (f->case_insensitive && f->rare_b0 >= 'a' && f->rare_b0 <= 'z') {
            return simd_memchr2_neon(hay, f->rare_b0, (uint8_t)(f->rare_b0 ^ 0x20u), len);
        }
        return simd_memchr_neon(hay, f->rare_b0, len);
    }

    const size_t off0 = f->rare_off0;
    const size_t off1 = f->rare_off1;
    const uint8_t b0 = f->rare_b0;
    const uint8_t b1 = f->rare_b1;
    const size_t limit = len - nlen + 1;
    size_t i = 0;

    if (!f->case_insensitive) {
        uint8x16_t vb0 = vdupq_n_u8(b0);
        uint8x16_t vb1 = vdupq_n_u8(b1);

        // 32-byte unrolled loop for Apple Silicon multi-pipe NEON throughput
        for (; i + 32 <= limit; i += 32) {
            uint8x16_t eq0 =
                vandq_u8(vceqq_u8(vld1q_u8((const uint8_t *)(hay + i + off0)), vb0),
                         vceqq_u8(vld1q_u8((const uint8_t *)(hay + i + off1)), vb1));
            uint8x16_t eq1 =
                vandq_u8(vceqq_u8(vld1q_u8((const uint8_t *)(hay + i + 16 + off0)), vb0),
                         vceqq_u8(vld1q_u8((const uint8_t *)(hay + i + 16 + off1)), vb1));
            if (CRG_UNLIKELY(vmaxvq_u8(vorrq_u8(eq0, eq1)) != 0)) {
#if CRG_NEON_FAST_SHRN_MASK
                uint64_t m0 = neon_mask64(eq0) & 0x1111111111111111ULL;
                while (m0 != 0) {
                    size_t lane = neon_mask64_first(m0);
                    const char *cand = hay + i + lane;
                    if (nlen == 2 || memcmp(cand, f->needle, nlen) == 0) {
                        return cand;
                    }
                    m0 &= m0 - 1;
                }
                uint64_t m1 = neon_mask64(eq1) & 0x1111111111111111ULL;
                while (m1 != 0) {
                    size_t lane = neon_mask64_first(m1);
                    const char *cand = hay + i + 16 + lane;
                    if (nlen == 2 || memcmp(cand, f->needle, nlen) == 0) {
                        return cand;
                    }
                    m1 &= m1 - 1;
                }
#else
                uint16_t m0 = neon_movemask_u8(eq0);
                while (m0 != 0) {
                    int bit = __builtin_ctz((unsigned)m0);
                    const char *cand = hay + i + (size_t)bit;
                    if (nlen == 2 || memcmp(cand, f->needle, nlen) == 0) {
                        return cand;
                    }
                    m0 &= (uint16_t)(m0 - 1);
                }
                uint16_t m1 = neon_movemask_u8(eq1);
                while (m1 != 0) {
                    int bit = __builtin_ctz((unsigned)m1);
                    const char *cand = hay + i + 16 + (size_t)bit;
                    if (nlen == 2 || memcmp(cand, f->needle, nlen) == 0) {
                        return cand;
                    }
                    m1 &= (uint16_t)(m1 - 1);
                }
#endif
            }
        }
        if (i + 16 <= limit) {
            uint8x16_t eq0 =
                vandq_u8(vceqq_u8(vld1q_u8((const uint8_t *)(hay + i + off0)), vb0),
                         vceqq_u8(vld1q_u8((const uint8_t *)(hay + i + off1)), vb1));
            if (CRG_UNLIKELY(vmaxvq_u8(eq0) != 0)) {
#if CRG_NEON_FAST_SHRN_MASK
                uint64_t m0 = neon_mask64(eq0) & 0x1111111111111111ULL;
                while (m0 != 0) {
                    size_t lane = neon_mask64_first(m0);
                    const char *cand = hay + i + lane;
                    if (nlen == 2 || memcmp(cand, f->needle, nlen) == 0) {
                        return cand;
                    }
                    m0 &= m0 - 1;
                }
#else
                uint16_t m0 = neon_movemask_u8(eq0);
                while (m0 != 0) {
                    int bit = __builtin_ctz((unsigned)m0);
                    const char *cand = hay + i + (size_t)bit;
                    if (nlen == 2 || memcmp(cand, f->needle, nlen) == 0) {
                        return cand;
                    }
                    m0 &= (uint16_t)(m0 - 1);
                }
#endif
            }
            i += 16;
        }
        for (; i < limit; ++i) {
            if ((uint8_t)hay[i + off0] == b0 && (uint8_t)hay[i + off1] == b1) {
                if (nlen == 2 || memcmp(hay + i, f->needle, nlen) == 0) {
                    return hay + i;
                }
            }
        }
        return nullptr;
    }

    // Case-insensitive: exact (v | m) == b trick where m = is_ascii_lower(b) ? 0x20 : 0x00
    const uint8_t m0_byte = (b0 >= 'a' && b0 <= 'z') ? 0x20u : 0x00u;
    const uint8_t m1_byte = (b1 >= 'a' && b1 <= 'z') ? 0x20u : 0x00u;
    uint8x16_t vb0 = vdupq_n_u8(b0);
    uint8x16_t vb1 = vdupq_n_u8(b1);
    uint8x16_t vm0 = vdupq_n_u8(m0_byte);
    uint8x16_t vm1 = vdupq_n_u8(m1_byte);

    for (; i + 32 <= limit; i += 32) {
        uint8x16_t eq0 = vandq_u8(
            vceqq_u8(vorrq_u8(vld1q_u8((const uint8_t *)(hay + i + off0)), vm0), vb0),
            vceqq_u8(vorrq_u8(vld1q_u8((const uint8_t *)(hay + i + off1)), vm1), vb1));
        uint8x16_t eq1 = vandq_u8(
            vceqq_u8(vorrq_u8(vld1q_u8((const uint8_t *)(hay + i + 16 + off0)), vm0), vb0),
            vceqq_u8(vorrq_u8(vld1q_u8((const uint8_t *)(hay + i + 16 + off1)), vm1), vb1));
        if (CRG_UNLIKELY(vmaxvq_u8(vorrq_u8(eq0, eq1)) != 0)) {
#if CRG_NEON_FAST_SHRN_MASK
            uint64_t m0 = neon_mask64(eq0) & 0x1111111111111111ULL;
            while (m0 != 0) {
                size_t lane = neon_mask64_first(m0);
                const char *cand = hay + i + lane;
                if (nlen == 2 || simd_eq_ci_neon(cand, f->needle, nlen)) {
                    return cand;
                }
                m0 &= m0 - 1;
            }
            uint64_t m1 = neon_mask64(eq1) & 0x1111111111111111ULL;
            while (m1 != 0) {
                size_t lane = neon_mask64_first(m1);
                const char *cand = hay + i + 16 + lane;
                if (nlen == 2 || simd_eq_ci_neon(cand, f->needle, nlen)) {
                    return cand;
                }
                m1 &= m1 - 1;
            }
#else
            uint16_t m0 = neon_movemask_u8(eq0);
            while (m0 != 0) {
                int bit = __builtin_ctz((unsigned)m0);
                const char *cand = hay + i + (size_t)bit;
                if (nlen == 2 || simd_eq_ci_neon(cand, f->needle, nlen)) {
                    return cand;
                }
                m0 &= (uint16_t)(m0 - 1);
            }
            uint16_t m1 = neon_movemask_u8(eq1);
            while (m1 != 0) {
                int bit = __builtin_ctz((unsigned)m1);
                const char *cand = hay + i + 16 + (size_t)bit;
                if (nlen == 2 || simd_eq_ci_neon(cand, f->needle, nlen)) {
                    return cand;
                }
                m1 &= (uint16_t)(m1 - 1);
            }
#endif
        }
    }
    if (i + 16 <= limit) {
        uint8x16_t eq0 = vandq_u8(
            vceqq_u8(vorrq_u8(vld1q_u8((const uint8_t *)(hay + i + off0)), vm0), vb0),
            vceqq_u8(vorrq_u8(vld1q_u8((const uint8_t *)(hay + i + off1)), vm1), vb1));
        if (CRG_UNLIKELY(vmaxvq_u8(eq0) != 0)) {
#if CRG_NEON_FAST_SHRN_MASK
            uint64_t m0 = neon_mask64(eq0) & 0x1111111111111111ULL;
            while (m0 != 0) {
                size_t lane = neon_mask64_first(m0);
                const char *cand = hay + i + lane;
                if (nlen == 2 || simd_eq_ci_neon(cand, f->needle, nlen)) {
                    return cand;
                }
                m0 &= m0 - 1;
            }
#else
            uint16_t m0 = neon_movemask_u8(eq0);
            while (m0 != 0) {
                int bit = __builtin_ctz((unsigned)m0);
                const char *cand = hay + i + (size_t)bit;
                if (nlen == 2 || simd_eq_ci_neon(cand, f->needle, nlen)) {
                    return cand;
                }
                m0 &= (uint16_t)(m0 - 1);
            }
#endif
        }
        i += 16;
    }
    for (; i < limit; ++i) {
        if (((uint8_t)hay[i + off0] | m0_byte) == b0 &&
            ((uint8_t)hay[i + off1] | m1_byte) == b1) {
            if (nlen == 2 || simd_eq_ci_neon(hay + i, f->needle, nlen)) {
                return hay + i;
            }
        }
    }
    return nullptr;
}

CRG_INLINE const char *neon_first_match2(const uint8_t *base, uint8x16_t m0, uint8x16_t m1) {
#if CRG_NEON_FAST_SHRN_MASK
    uint64_t b0 = neon_mask64(m0);
    if (b0 != 0) {
        return (const char *)(base + neon_mask64_first(b0));
    }
    uint64_t b1 = neon_mask64(m1);
    return (const char *)(base + 16 + neon_mask64_first(b1));
#else
    uint16_t b0 = neon_movemask_u8(m0);
    if (b0 != 0) {
        return (const char *)(base + (size_t)__builtin_ctz((unsigned)b0));
    }
    uint16_t b1 = neon_movemask_u8(m1);
    return (const char *)(base + 16 + (size_t)__builtin_ctz((unsigned)b1));
#endif
}

static const char *simd_memchr_set_neon(const char *hay, const uint8_t *set, size_t set_len,
                                        size_t len) {
    if (len == 0 || set_len == 0) {
        return nullptr;
    }
    if (set_len == 1) {
        return simd_memchr_neon(hay, set[0], len);
    }
    if (set_len == 2) {
        return simd_memchr2_neon(hay, set[0], set[1], len);
    }
    const uint8_t *p = (const uint8_t *)hay;
    size_t i = 0;

    if (set_len <= 4 && len >= 16) {
        uint8x16_t v0 = vdupq_n_u8(set[0]);
        uint8x16_t v1 = vdupq_n_u8(set[1]);
        uint8x16_t v2 = vdupq_n_u8(set[2]);
        uint8x16_t v3 = vdupq_n_u8(set[set_len == 4 ? 3 : 0]);
        for (; i + 32 <= len; i += 32) {
            uint8x16_t d0 = vld1q_u8(p + i);
            uint8x16_t d1 = vld1q_u8(p + i + 16);
            uint8x16_t c0 = vorrq_u8(vorrq_u8(vceqq_u8(d0, v0), vceqq_u8(d0, v1)),
                                     vorrq_u8(vceqq_u8(d0, v2), vceqq_u8(d0, v3)));
            uint8x16_t c1 = vorrq_u8(vorrq_u8(vceqq_u8(d1, v0), vceqq_u8(d1, v1)),
                                     vorrq_u8(vceqq_u8(d1, v2), vceqq_u8(d1, v3)));
            if (CRG_UNLIKELY(vmaxvq_u8(vorrq_u8(c0, c1)) != 0)) {
                return neon_first_match2(p + i, c0, c1);
            }
        }
        return memchr_set_scalar(hay + i, set, set_len, len - i);
    }

    bool all_ascii = true;
    for (size_t k = 0; k < set_len; ++k) {
        if (set[k] >= 0x80u) {
            all_ascii = false;
            break;
        }
    }
    if (all_ascii) {
        alignas(16) uint8_t lo_tab[16] = {0};
        alignas(16) uint8_t hi_tab[16] = {0};
        for (unsigned h = 0; h < 8; ++h) {
            hi_tab[h] = (uint8_t)(1u << h);
        }
        for (size_t k = 0; k < set_len; ++k) {
            lo_tab[set[k] & 0x0Fu] |= (uint8_t)(1u << (set[k] >> 4));
        }
        if (len >= 32) {
            uint8x16_t vlo = vld1q_u8(lo_tab);
            uint8x16_t vhi = vld1q_u8(hi_tab);
            uint8x16_t nib = vdupq_n_u8(0x0Fu);
            for (; i + 32 <= len; i += 32) {
                uint8x16_t d0 = vld1q_u8(p + i);
                uint8x16_t d1 = vld1q_u8(p + i + 16);
                uint8x16_t c0 = vtstq_u8(vqtbl1q_u8(vlo, vandq_u8(d0, nib)),
                                         vqtbl1q_u8(vhi, vshrq_n_u8(d0, 4)));
                uint8x16_t c1 = vtstq_u8(vqtbl1q_u8(vlo, vandq_u8(d1, nib)),
                                         vqtbl1q_u8(vhi, vshrq_n_u8(d1, 4)));
                if (CRG_UNLIKELY(vmaxvq_u8(vorrq_u8(c0, c1)) != 0)) {
                    return neon_first_match2(p + i, c0, c1);
                }
            }
        }
        for (; i < len; ++i) {
            if ((lo_tab[p[i] & 0x0Fu] & hi_tab[p[i] >> 4]) != 0) {
                return (const char *)(p + i);
            }
        }
        return nullptr;
    }

    return memchr_set_scalar(hay, set, set_len, len);
}

static const char *simd_find_class_lit_neon(const crg_class_lit_t *cl, const char *hay,
                                            size_t len) {
    if (len < 2) {
        return nullptr;
    }
    const size_t limit = len - 1;
    const uint8_t *p = (const uint8_t *)hay;
    const size_t lit_off = cl->lit_is_second ? 1u : 0u;
    const size_t cc_off = cl->lit_is_second ? 0u : 1u;
    const uint8_t lit = cl->lit;
    const uint8_t ci_mask = (cl->case_insensitive && lit >= 'a' && lit <= 'z') ? 0x20u : 0x00u;
    size_t i = 0;

    if (limit >= 32) {
        uint8x16_t vlit = vdupq_n_u8(lit);
        uint8x16_t vci = vdupq_n_u8(ci_mask);
        uint8x16_t vhi_bit = vdupq_n_u8(0x80u);

        switch (cl->cc) {
        case CRG_CC_DIGIT:
        case CRG_CC_UPPER:
        case CRG_CC_LOWER:
        case CRG_CC_RANGE: {
            uint8x16_t vlo = vdupq_n_u8(cl->range_lo);
            uint8x16_t vspan = vdupq_n_u8((uint8_t)(cl->range_hi - cl->range_lo));
            if (ci_mask == 0 && !cl->allow_non_ascii) {
                for (; i + 32 <= limit; i += 32) {
                    uint8x16_t l0 = vceqq_u8(vld1q_u8(p + i + lit_off), vlit);
                    uint8x16_t l1 = vceqq_u8(vld1q_u8(p + i + 16 + lit_off), vlit);
                    uint8x16_t c0 = vcleq_u8(vsubq_u8(vld1q_u8(p + i + cc_off), vlo), vspan);
                    uint8x16_t c1 = vcleq_u8(vsubq_u8(vld1q_u8(p + i + 16 + cc_off), vlo), vspan);
                    uint8x16_t m0 = vandq_u8(l0, c0);
                    uint8x16_t m1 = vandq_u8(l1, c1);
                    if (CRG_UNLIKELY(vmaxvq_u8(vorrq_u8(m0, m1)) != 0)) {
                        return neon_first_match2(p + i, m0, m1);
                    }
                }
            } else {
                for (; i + 32 <= limit; i += 32) {
                    uint8x16_t l0 = vceqq_u8(vorrq_u8(vld1q_u8(p + i + lit_off), vci), vlit);
                    uint8x16_t l1 = vceqq_u8(vorrq_u8(vld1q_u8(p + i + 16 + lit_off), vci), vlit);
                    uint8x16_t vc0 = vld1q_u8(p + i + cc_off);
                    uint8x16_t vc1 = vld1q_u8(p + i + 16 + cc_off);
                    uint8x16_t c0 = vcleq_u8(vsubq_u8(vc0, vlo), vspan);
                    uint8x16_t c1 = vcleq_u8(vsubq_u8(vc1, vlo), vspan);
                    if (cl->allow_non_ascii) {
                        c0 = vorrq_u8(c0, vcgeq_u8(vc0, vhi_bit));
                        c1 = vorrq_u8(c1, vcgeq_u8(vc1, vhi_bit));
                    }
                    uint8x16_t m0 = vandq_u8(l0, c0);
                    uint8x16_t m1 = vandq_u8(l1, c1);
                    if (CRG_UNLIKELY(vmaxvq_u8(vorrq_u8(m0, m1)) != 0)) {
                        return neon_first_match2(p + i, m0, m1);
                    }
                }
            }
            break;
        }
        case CRG_CC_ALPHA: {
            uint8x16_t v20 = vdupq_n_u8(0x20u);
            uint8x16_t va = vdupq_n_u8('a');
            uint8x16_t v25 = vdupq_n_u8(25u);
            for (; i + 32 <= limit; i += 32) {
                uint8x16_t l0 = vceqq_u8(vorrq_u8(vld1q_u8(p + i + lit_off), vci), vlit);
                uint8x16_t l1 = vceqq_u8(vorrq_u8(vld1q_u8(p + i + 16 + lit_off), vci), vlit);
                uint8x16_t vc0 = vld1q_u8(p + i + cc_off);
                uint8x16_t vc1 = vld1q_u8(p + i + 16 + cc_off);
                uint8x16_t c0 = vcleq_u8(vsubq_u8(vorrq_u8(vc0, v20), va), v25);
                uint8x16_t c1 = vcleq_u8(vsubq_u8(vorrq_u8(vc1, v20), va), v25);
                if (cl->allow_non_ascii) {
                    c0 = vorrq_u8(c0, vcgeq_u8(vc0, vhi_bit));
                    c1 = vorrq_u8(c1, vcgeq_u8(vc1, vhi_bit));
                }
                uint8x16_t m0 = vandq_u8(l0, c0);
                uint8x16_t m1 = vandq_u8(l1, c1);
                if (CRG_UNLIKELY(vmaxvq_u8(vorrq_u8(m0, m1)) != 0)) {
                    return neon_first_match2(p + i, m0, m1);
                }
            }
            break;
        }
        case CRG_CC_SPACE: {
            uint8x16_t v09 = vdupq_n_u8(0x09u);
            uint8x16_t v04 = vdupq_n_u8(4u);
            uint8x16_t vsp = vdupq_n_u8(' ');
            for (; i + 32 <= limit; i += 32) {
                uint8x16_t l0 = vceqq_u8(vorrq_u8(vld1q_u8(p + i + lit_off), vci), vlit);
                uint8x16_t l1 = vceqq_u8(vorrq_u8(vld1q_u8(p + i + 16 + lit_off), vci), vlit);
                uint8x16_t vc0 = vld1q_u8(p + i + cc_off);
                uint8x16_t vc1 = vld1q_u8(p + i + 16 + cc_off);
                uint8x16_t c0 = vorrq_u8(vcleq_u8(vsubq_u8(vc0, v09), v04), vceqq_u8(vc0, vsp));
                uint8x16_t c1 = vorrq_u8(vcleq_u8(vsubq_u8(vc1, v09), v04), vceqq_u8(vc1, vsp));
                if (cl->allow_non_ascii) {
                    c0 = vorrq_u8(c0, vcgeq_u8(vc0, vhi_bit));
                    c1 = vorrq_u8(c1, vcgeq_u8(vc1, vhi_bit));
                }
                uint8x16_t m0 = vandq_u8(l0, c0);
                uint8x16_t m1 = vandq_u8(l1, c1);
                if (CRG_UNLIKELY(vmaxvq_u8(vorrq_u8(m0, m1)) != 0)) {
                    return neon_first_match2(p + i, m0, m1);
                }
            }
            break;
        }
        case CRG_CC_WORD:
        case CRG_CC_LUT: {
            uint8x16_t vlo = vld1q_u8(cl->lo_lut);
            uint8x16_t vhi = vld1q_u8(cl->hi_lut);
            uint8x16_t nib = vdupq_n_u8(0x0Fu);
            for (; i + 32 <= limit; i += 32) {
                uint8x16_t l0 = vceqq_u8(vorrq_u8(vld1q_u8(p + i + lit_off), vci), vlit);
                uint8x16_t l1 = vceqq_u8(vorrq_u8(vld1q_u8(p + i + 16 + lit_off), vci), vlit);
                uint8x16_t vc0 = vld1q_u8(p + i + cc_off);
                uint8x16_t vc1 = vld1q_u8(p + i + 16 + cc_off);
                uint8x16_t c0 = vtstq_u8(vqtbl1q_u8(vlo, vandq_u8(vc0, nib)),
                                         vqtbl1q_u8(vhi, vshrq_n_u8(vc0, 4)));
                uint8x16_t c1 = vtstq_u8(vqtbl1q_u8(vlo, vandq_u8(vc1, nib)),
                                         vqtbl1q_u8(vhi, vshrq_n_u8(vc1, 4)));
                if (cl->allow_non_ascii) {
                    c0 = vorrq_u8(c0, vcgeq_u8(vc0, vhi_bit));
                    c1 = vorrq_u8(c1, vcgeq_u8(vc1, vhi_bit));
                }
                uint8x16_t m0 = vandq_u8(l0, c0);
                uint8x16_t m1 = vandq_u8(l1, c1);
                if (CRG_UNLIKELY(vmaxvq_u8(vorrq_u8(m0, m1)) != 0)) {
                    return neon_first_match2(p + i, m0, m1);
                }
            }
            break;
        }
        }
    }

    return class_lit_scan_tail(cl, hay, i, limit);
}

static bool simd_teddy_find_neon(const crg_teddy_t *t, const char *haystack, size_t len,
                                 size_t *out_start, size_t *out_end) {
    if (t->count == 0 || len < t->min_len) {
        return false;
    }
    const size_t limit = len - t->min_len + 1;
    const uint8_t *p = (const uint8_t *)haystack;
    size_t i = 0;

    if (limit >= 16) {
        uint8x16_t lo0_a = vld1q_u8(t->lo_masks[0]);
        uint8x16_t hi0_a = vld1q_u8(t->hi_masks[0]);
        uint8x16_t nib = vdupq_n_u8(0x0Fu);
        uint8x16_t zero = vdupq_n_u8(0u);

        if (t->fat) {
            // 16-bucket Fat Teddy on NEON: 2 parallel vqtbl1q_u8 lookups per byte position
            uint8x16_t lo0_b = vld1q_u8(t->lo_masks[0] + 16);
            uint8x16_t hi0_b = vld1q_u8(t->hi_masks[0] + 16);
            uint8x16_t lo1_a = (t->fp_len >= 2u) ? vld1q_u8(t->lo_masks[1]) : lo0_a;
            uint8x16_t hi1_a = (t->fp_len >= 2u) ? vld1q_u8(t->hi_masks[1]) : hi0_a;
            uint8x16_t lo1_b = (t->fp_len >= 2u) ? vld1q_u8(t->lo_masks[1] + 16) : lo0_b;
            uint8x16_t hi1_b = (t->fp_len >= 2u) ? vld1q_u8(t->hi_masks[1] + 16) : hi0_b;
            uint8x16_t lo2_a = (t->fp_len == 3u) ? vld1q_u8(t->lo_masks[2]) : lo0_a;
            uint8x16_t hi2_a = (t->fp_len == 3u) ? vld1q_u8(t->hi_masks[2]) : hi0_a;
            uint8x16_t lo2_b = (t->fp_len == 3u) ? vld1q_u8(t->lo_masks[2] + 16) : lo0_b;
            uint8x16_t hi2_b = (t->fp_len == 3u) ? vld1q_u8(t->hi_masks[2] + 16) : hi0_b;

            for (; i + 16 <= limit; i += 16) {
                uint8x16_t v0 = vld1q_u8(p + i);
                uint8x16_t v0_lo = vandq_u8(v0, nib);
                uint8x16_t v0_hi = vshrq_n_u8(v0, 4);
                uint8x16_t cand_a = vandq_u8(vqtbl1q_u8(lo0_a, v0_lo), vqtbl1q_u8(hi0_a, v0_hi));
                uint8x16_t cand_b = vandq_u8(vqtbl1q_u8(lo0_b, v0_lo), vqtbl1q_u8(hi0_b, v0_hi));

                if (t->fp_len >= 2u) {
                    uint8x16_t v1 = vld1q_u8(p + i + 1);
                    uint8x16_t v1_lo = vandq_u8(v1, nib);
                    uint8x16_t v1_hi = vshrq_n_u8(v1, 4);
                    cand_a = vandq_u8(
                        cand_a, vandq_u8(vqtbl1q_u8(lo1_a, v1_lo), vqtbl1q_u8(hi1_a, v1_hi)));
                    cand_b = vandq_u8(
                        cand_b, vandq_u8(vqtbl1q_u8(lo1_b, v1_lo), vqtbl1q_u8(hi1_b, v1_hi)));
                    if (t->fp_len == 3u) {
                        uint8x16_t v2 = vld1q_u8(p + i + 2);
                        uint8x16_t v2_lo = vandq_u8(v2, nib);
                        uint8x16_t v2_hi = vshrq_n_u8(v2, 4);
                        cand_a = vandq_u8(
                            cand_a, vandq_u8(vqtbl1q_u8(lo2_a, v2_lo), vqtbl1q_u8(hi2_a, v2_hi)));
                        cand_b = vandq_u8(
                            cand_b, vandq_u8(vqtbl1q_u8(lo2_b, v2_lo), vqtbl1q_u8(hi2_b, v2_hi)));
                    }
                }

                uint8x16_t any = vorrq_u8(cand_a, cand_b);
                if (CRG_UNLIKELY(vmaxvq_u8(any) != 0)) {
                    alignas(16) uint8_t lm_a[16];
                    alignas(16) uint8_t lm_b[16];
                    vst1q_u8(lm_a, cand_a);
                    vst1q_u8(lm_b, cand_b);
                    uint8x16_t nz_vec = vmvnq_u8(vceqq_u8(any, zero));
#if CRG_NEON_FAST_SHRN_MASK
                    uint64_t nz = neon_mask64(nz_vec) & 0x1111111111111111ULL;
                    while (nz != 0) {
                        size_t lane = neon_mask64_first(nz);
                        nz &= nz - 1;
                        uint16_t bm =
                            (uint16_t)((unsigned)lm_a[lane] | ((unsigned)lm_b[lane] << 8));
                        if (teddy_verify_at_scalar_eq(t, haystack, len, i + lane, bm, out_start,
                                                      out_end)) {
                            return true;
                        }
                    }
#else
                    uint16_t nz = neon_movemask_u8(nz_vec);
                    while (nz != 0) {
                        size_t lane = (size_t)__builtin_ctz((unsigned)nz);
                        nz &= (uint16_t)(nz - 1);
                        uint16_t bm =
                            (uint16_t)((unsigned)lm_a[lane] | ((unsigned)lm_b[lane] << 8));
                        if (teddy_verify_at_scalar_eq(t, haystack, len, i + lane, bm, out_start,
                                                      out_end)) {
                            return true;
                        }
                    }
#endif
                }
            }
            return teddy_scan_tail(t, haystack, len, i, limit, out_start, out_end);
        }

        // 8-bucket Slim Teddy on NEON (single-table path, 1-, 2-, or 3-byte fingerprint)
        if (t->fp_len == 3u) {
            uint8x16_t lo1 = vld1q_u8(t->lo_masks[1]);
            uint8x16_t hi1 = vld1q_u8(t->hi_masks[1]);
            uint8x16_t lo2 = vld1q_u8(t->lo_masks[2]);
            uint8x16_t hi2 = vld1q_u8(t->hi_masks[2]);

            for (; i + 16 <= limit; i += 16) {
                uint8x16_t v0 = vld1q_u8(p + i);
                uint8x16_t v1 = vld1q_u8(p + i + 1);
                uint8x16_t v2 = vld1q_u8(p + i + 2);
                uint8x16_t r0 = vandq_u8(vqtbl1q_u8(lo0_a, vandq_u8(v0, nib)),
                                         vqtbl1q_u8(hi0_a, vshrq_n_u8(v0, 4)));
                uint8x16_t r1 = vandq_u8(vqtbl1q_u8(lo1, vandq_u8(v1, nib)),
                                         vqtbl1q_u8(hi1, vshrq_n_u8(v1, 4)));
                uint8x16_t r2 = vandq_u8(vqtbl1q_u8(lo2, vandq_u8(v2, nib)),
                                         vqtbl1q_u8(hi2, vshrq_n_u8(v2, 4)));
                uint8x16_t cand = vandq_u8(vandq_u8(r0, r1), r2);
                if (CRG_UNLIKELY(vmaxvq_u8(cand) != 0)) {
                    alignas(16) uint8_t lane_masks[16];
                    vst1q_u8(lane_masks, cand);
                    uint8x16_t nz_vec = vmvnq_u8(vceqq_u8(cand, zero));
#if CRG_NEON_FAST_SHRN_MASK
                    uint64_t nz = neon_mask64(nz_vec) & 0x1111111111111111ULL;
                    while (nz != 0) {
                        size_t lane = neon_mask64_first(nz);
                        nz &= nz - 1;
                        if (teddy_verify_at_scalar_eq(t, haystack, len, i + lane,
                                                      (uint16_t)lane_masks[lane], out_start,
                                                      out_end)) {
                            return true;
                        }
                    }
#else
                    uint16_t nz = neon_movemask_u8(nz_vec);
                    while (nz != 0) {
                        size_t lane = (size_t)__builtin_ctz((unsigned)nz);
                        nz &= (uint16_t)(nz - 1);
                        if (teddy_verify_at_scalar_eq(t, haystack, len, i + lane,
                                                      (uint16_t)lane_masks[lane], out_start,
                                                      out_end)) {
                            return true;
                        }
                    }
#endif
                }
            }
        } else if (t->fp_len == 2u) {
            uint8x16_t lo1 = vld1q_u8(t->lo_masks[1]);
            uint8x16_t hi1 = vld1q_u8(t->hi_masks[1]);

            for (; i + 16 <= limit; i += 16) {
                uint8x16_t v0 = vld1q_u8(p + i);
                uint8x16_t v1 = vld1q_u8(p + i + 1);
                uint8x16_t r0 = vandq_u8(vqtbl1q_u8(lo0_a, vandq_u8(v0, nib)),
                                         vqtbl1q_u8(hi0_a, vshrq_n_u8(v0, 4)));
                uint8x16_t r1 = vandq_u8(vqtbl1q_u8(lo1, vandq_u8(v1, nib)),
                                         vqtbl1q_u8(hi1, vshrq_n_u8(v1, 4)));
                uint8x16_t cand = vandq_u8(r0, r1);
                if (CRG_UNLIKELY(vmaxvq_u8(cand) != 0)) {
                    alignas(16) uint8_t lane_masks[16];
                    vst1q_u8(lane_masks, cand);
                    uint8x16_t nz_vec = vmvnq_u8(vceqq_u8(cand, zero));
#if CRG_NEON_FAST_SHRN_MASK
                    uint64_t nz = neon_mask64(nz_vec) & 0x1111111111111111ULL;
                    while (nz != 0) {
                        size_t lane = neon_mask64_first(nz);
                        nz &= nz - 1;
                        if (teddy_verify_at_scalar_eq(t, haystack, len, i + lane,
                                                      (uint16_t)lane_masks[lane], out_start,
                                                      out_end)) {
                            return true;
                        }
                    }
#else
                    uint16_t nz = neon_movemask_u8(nz_vec);
                    while (nz != 0) {
                        size_t lane = (size_t)__builtin_ctz((unsigned)nz);
                        nz &= (uint16_t)(nz - 1);
                        if (teddy_verify_at_scalar_eq(t, haystack, len, i + lane,
                                                      (uint16_t)lane_masks[lane], out_start,
                                                      out_end)) {
                            return true;
                        }
                    }
#endif
                }
            }
        } else {
            for (; i + 16 <= limit; i += 16) {
                uint8x16_t v0 = vld1q_u8(p + i);
                uint8x16_t cand = vandq_u8(vqtbl1q_u8(lo0_a, vandq_u8(v0, nib)),
                                           vqtbl1q_u8(hi0_a, vshrq_n_u8(v0, 4)));
                if (CRG_UNLIKELY(vmaxvq_u8(cand) != 0)) {
                    alignas(16) uint8_t lane_masks[16];
                    vst1q_u8(lane_masks, cand);
                    uint8x16_t nz_vec = vmvnq_u8(vceqq_u8(cand, zero));
#if CRG_NEON_FAST_SHRN_MASK
                    uint64_t nz = neon_mask64(nz_vec) & 0x1111111111111111ULL;
                    while (nz != 0) {
                        size_t lane = neon_mask64_first(nz);
                        nz &= nz - 1;
                        if (teddy_verify_at_scalar_eq(t, haystack, len, i + lane,
                                                      (uint16_t)lane_masks[lane], out_start,
                                                      out_end)) {
                            return true;
                        }
                    }
#else
                    uint16_t nz = neon_movemask_u8(nz_vec);
                    while (nz != 0) {
                        size_t lane = (size_t)__builtin_ctz((unsigned)nz);
                        nz &= (uint16_t)(nz - 1);
                        if (teddy_verify_at_scalar_eq(t, haystack, len, i + lane,
                                                      (uint16_t)lane_masks[lane], out_start,
                                                      out_end)) {
                            return true;
                        }
                    }
#endif
                }
            }
        }
    }

    return teddy_scan_tail(t, haystack, len, i, limit, out_start, out_end);
}

#endif /* !CRG_ARM64_COMPILE_SVE2 */

/* ----------------------------------------------------------------------------
 * ARM64 public entry points (one-time startup dispatch or compile-time direct)
 * ---------------------------------------------------------------------------- */
#if CRG_ARM64_SVE2_RUNTIME_DISPATCH
#include <sys/auxv.h>

#ifndef AT_HWCAP2
#define AT_HWCAP2 26UL
#endif

// Linux aarch64 ABI: arch/arm64/include/uapi/asm/hwcap.h (HWCAP2_SVE2 = 1UL << 1)
constexpr unsigned long CRG_HWCAP2_SVE2 = (1UL << 1);

typedef struct {
    const char *(*memchr_fn)(const char *, uint8_t, size_t);
    const char *(*memrchr_fn)(const char *, uint8_t, size_t);
    const char *(*memchr2_fn)(const char *, uint8_t, uint8_t, size_t);
    const char *(*memchr_set_fn)(const char *, const uint8_t *, size_t, size_t);
    size_t (*count_nl_fn)(const char *, size_t);
    bool (*eq_ci_fn)(const char *, const char *, size_t);
    const char *(*find_lit_fn)(const crg_lit_finder_t *, const char *, size_t);
    const char *(*find_class_lit_fn)(const crg_class_lit_t *, const char *, size_t);
    bool (*teddy_find_fn)(const crg_teddy_t *, const char *, size_t, size_t *, size_t *);
} crg_arm64_simd_dispatch_t;

static crg_arm64_simd_dispatch_t g_arm64_simd_dispatch = {
    .memchr_fn = simd_memchr_neon,
    .memrchr_fn = simd_memrchr_neon,
    .memchr2_fn = simd_memchr2_neon,
    .memchr_set_fn = simd_memchr_set_neon,
    .count_nl_fn = simd_count_nl_neon,
    .eq_ci_fn = simd_eq_ci_neon,
    .find_lit_fn = simd_find_lit_neon,
    .find_class_lit_fn = simd_find_class_lit_neon,
    .teddy_find_fn = simd_teddy_find_neon,
};

static __attribute__((constructor)) void simd_arm64_dispatch_ctor(void) {
    if ((getauxval(AT_HWCAP2) & CRG_HWCAP2_SVE2) != 0UL) {
        g_arm64_simd_dispatch.memchr_fn = simd_memchr_sve2;
        g_arm64_simd_dispatch.memrchr_fn = simd_memrchr_sve2;
        g_arm64_simd_dispatch.memchr2_fn = simd_memchr2_sve2;
        g_arm64_simd_dispatch.memchr_set_fn = simd_memchr_set_sve2;
        g_arm64_simd_dispatch.count_nl_fn = simd_count_nl_sve2;
        g_arm64_simd_dispatch.eq_ci_fn = simd_eq_ci_sve2;
        g_arm64_simd_dispatch.find_lit_fn = simd_find_lit_sve2;
        g_arm64_simd_dispatch.find_class_lit_fn = simd_find_class_lit_sve2;
        g_arm64_simd_dispatch.teddy_find_fn = simd_teddy_find_sve2;
    }
}

const char *crg_simd_memchr(const char *haystack, uint8_t needle, size_t len) {
    return g_arm64_simd_dispatch.memchr_fn(haystack, needle, len);
}

const char *crg_simd_memrchr(const char *haystack, uint8_t needle, size_t len) {
    return g_arm64_simd_dispatch.memrchr_fn(haystack, needle, len);
}

const char *crg_simd_memchr2(const char *haystack, uint8_t b1, uint8_t b2, size_t len) {
    return g_arm64_simd_dispatch.memchr2_fn(haystack, b1, b2, len);
}

const char *crg_simd_memchr_set(const char *haystack, const uint8_t *set, size_t set_len,
                                size_t len) {
    return g_arm64_simd_dispatch.memchr_set_fn(haystack, set, set_len, len);
}

size_t crg_simd_count_nl(const char *buf, size_t len) {
    return g_arm64_simd_dispatch.count_nl_fn(buf, len);
}

bool crg_simd_eq_ci(const char *a, const char *b, size_t len) {
    return g_arm64_simd_dispatch.eq_ci_fn(a, b, len);
}

const char *crg_simd_find_lit(const crg_lit_finder_t *f, const char *haystack, size_t len) {
    return g_arm64_simd_dispatch.find_lit_fn(f, haystack, len);
}

const char *crg_simd_find_class_lit(const crg_class_lit_t *cl, const char *haystack, size_t len) {
    return g_arm64_simd_dispatch.find_class_lit_fn(cl, haystack, len);
}

bool crg_teddy_find(const crg_teddy_t *t, const char *haystack, size_t len, size_t *out_start,
                    size_t *out_end) {
    return g_arm64_simd_dispatch.teddy_find_fn(t, haystack, len, out_start, out_end);
}

#elif CRG_ARM64_COMPILE_SVE2

const char *crg_simd_memchr(const char *haystack, uint8_t needle, size_t len) {
    return simd_memchr_sve2(haystack, needle, len);
}

const char *crg_simd_memrchr(const char *haystack, uint8_t needle, size_t len) {
    return simd_memrchr_sve2(haystack, needle, len);
}

const char *crg_simd_memchr2(const char *haystack, uint8_t b1, uint8_t b2, size_t len) {
    return simd_memchr2_sve2(haystack, b1, b2, len);
}

const char *crg_simd_memchr_set(const char *haystack, const uint8_t *set, size_t set_len,
                                size_t len) {
    return simd_memchr_set_sve2(haystack, set, set_len, len);
}

size_t crg_simd_count_nl(const char *buf, size_t len) {
    return simd_count_nl_sve2(buf, len);
}

bool crg_simd_eq_ci(const char *a, const char *b, size_t len) {
    return simd_eq_ci_sve2(a, b, len);
}

const char *crg_simd_find_lit(const crg_lit_finder_t *f, const char *haystack, size_t len) {
    return simd_find_lit_sve2(f, haystack, len);
}

const char *crg_simd_find_class_lit(const crg_class_lit_t *cl, const char *haystack, size_t len) {
    return simd_find_class_lit_sve2(cl, haystack, len);
}

bool crg_teddy_find(const crg_teddy_t *t, const char *haystack, size_t len, size_t *out_start,
                    size_t *out_end) {
    return simd_teddy_find_sve2(t, haystack, len, out_start, out_end);
}

#else

const char *crg_simd_memchr(const char *haystack, uint8_t needle, size_t len) {
    return simd_memchr_neon(haystack, needle, len);
}

const char *crg_simd_memrchr(const char *haystack, uint8_t needle, size_t len) {
    return simd_memrchr_neon(haystack, needle, len);
}

const char *crg_simd_memchr2(const char *haystack, uint8_t b1, uint8_t b2, size_t len) {
    return simd_memchr2_neon(haystack, b1, b2, len);
}

const char *crg_simd_memchr_set(const char *haystack, const uint8_t *set, size_t set_len,
                                size_t len) {
    return simd_memchr_set_neon(haystack, set, set_len, len);
}

size_t crg_simd_count_nl(const char *buf, size_t len) {
    return simd_count_nl_neon(buf, len);
}

bool crg_simd_eq_ci(const char *a, const char *b, size_t len) {
    return simd_eq_ci_neon(a, b, len);
}

const char *crg_simd_find_lit(const crg_lit_finder_t *f, const char *haystack, size_t len) {
    return simd_find_lit_neon(f, haystack, len);
}

const char *crg_simd_find_class_lit(const crg_class_lit_t *cl, const char *haystack, size_t len) {
    return simd_find_class_lit_neon(cl, haystack, len);
}

bool crg_teddy_find(const crg_teddy_t *t, const char *haystack, size_t len, size_t *out_start,
                    size_t *out_end) {
    return simd_teddy_find_neon(t, haystack, len, out_start, out_end);
}

#endif

/* ============================================================================
 * RISC-V RVV 1.0 (<riscv_vector.h>) predicated byte search
 * ============================================================================ */
#elif defined(__riscv_vector) && defined(__riscv_v_intrinsic) && (__riscv_v_intrinsic >= 11000)
#include <riscv_vector.h>

static inline vuint8m1_t rvv_ascii_tolower(vuint8m1_t v, size_t vl) {
    vbool8_t ge_a = __riscv_vmsgeu_vx_u8m1_b8(v, (uint8_t)'A', vl);
    vbool8_t le_z = __riscv_vmsleu_vx_u8m1_b8(v, (uint8_t)'Z', vl);
    vbool8_t is_upper = __riscv_vmand_mm_b8(ge_a, le_z, vl);
    return __riscv_vadd_vx_u8m1_mu(is_upper, v, v, 0x20u, vl);
}

const char *crg_simd_memchr(const char *haystack, uint8_t needle, size_t len) {
    if (len == 0) {
        return nullptr;
    }
    const uint8_t *p = (const uint8_t *)haystack;
    for (size_t i = 0; i < len;) {
        size_t vl = __riscv_vsetvl_e8m1(len - i);
        vuint8m1_t chunk = __riscv_vle8_v_u8m1(p + i, vl);
        vbool8_t eq = __riscv_vmseq_vx_u8m1_b8(chunk, needle, vl);
        long bit = __riscv_vfirst_m_b8(eq, vl);
        if (bit >= 0) {
            return (const char *)(p + i + (size_t)bit);
        }
        i += vl;
    }
    return nullptr;
}

const char *crg_simd_memrchr(const char *haystack, uint8_t needle, size_t len) {
    if (len == 0) {
        return nullptr;
    }
    const uint8_t *p = (const uint8_t *)haystack;
    size_t i = len;
    while (i > 0) {
        --i;
        if (p[i] == needle) {
            return (const char *)(p + i);
        }
    }
    return nullptr;
}

const char *crg_simd_memchr2(const char *haystack, uint8_t b1, uint8_t b2, size_t len) {
    if (len == 0) {
        return nullptr;
    }
    const uint8_t *p = (const uint8_t *)haystack;
    for (size_t i = 0; i < len;) {
        size_t vl = __riscv_vsetvl_e8m1(len - i);
        vuint8m1_t chunk = __riscv_vle8_v_u8m1(p + i, vl);
        vbool8_t eq = __riscv_vmor_mm_b8(__riscv_vmseq_vx_u8m1_b8(chunk, b1, vl),
                                         __riscv_vmseq_vx_u8m1_b8(chunk, b2, vl), vl);
        long bit = __riscv_vfirst_m_b8(eq, vl);
        if (bit >= 0) {
            return (const char *)(p + i + (size_t)bit);
        }
        i += vl;
    }
    return nullptr;
}

const char *crg_simd_memchr_set(const char *haystack, const uint8_t *set, size_t set_len,
                                size_t len) {
    if (set_len == 1) {
        return crg_simd_memchr(haystack, set[0], len);
    }
    if (set_len == 2) {
        return crg_simd_memchr2(haystack, set[0], set[1], len);
    }
    return memchr_set_scalar(haystack, set, set_len, len);
}

size_t crg_simd_count_nl(const char *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t total = 0;
    for (size_t i = 0; i < len;) {
        size_t vl = __riscv_vsetvl_e8m1(len - i);
        vuint8m1_t chunk = __riscv_vle8_v_u8m1(p + i, vl);
        vbool8_t eq = __riscv_vmseq_vx_u8m1_b8(chunk, (uint8_t)'\n', vl);
        total += (size_t)__riscv_vcpop_m_b8(eq, vl);
        i += vl;
    }
    return total;
}

bool crg_simd_eq_ci(const char *a, const char *b, size_t len) {
    for (size_t i = 0; i < len;) {
        size_t vl = __riscv_vsetvl_e8m1(len - i);
        vuint8m1_t va = rvv_ascii_tolower(__riscv_vle8_v_u8m1((const uint8_t *)(a + i), vl), vl);
        vuint8m1_t vb = rvv_ascii_tolower(__riscv_vle8_v_u8m1((const uint8_t *)(b + i), vl), vl);
        vbool8_t neq = __riscv_vmsne_vv_u8m1_b8(va, vb, vl);
        if (__riscv_vfirst_m_b8(neq, vl) >= 0) {
            return false;
        }
        i += vl;
    }
    return true;
}

const char *crg_simd_find_lit(const crg_lit_finder_t *f, const char *haystack, size_t len) {
    const size_t nlen = f->len;
    if (nlen == 0) {
        return haystack;
    }
    if (nlen > len) {
        return nullptr;
    }
    if (nlen == 1) {
        if (f->case_insensitive && f->rare_b0 >= 'a' && f->rare_b0 <= 'z') {
            return crg_simd_memchr2(haystack, f->rare_b0, (uint8_t)(f->rare_b0 ^ 0x20u), len);
        }
        return crg_simd_memchr(haystack, f->rare_b0, len);
    }

    const size_t off0 = f->rare_off0;
    const size_t off1 = f->rare_off1;
    const uint8_t b0 = f->rare_b0;
    const uint8_t b1 = f->rare_b1;
    const size_t limit = len - nlen + 1;
    const uint8_t m0 = (f->case_insensitive && b0 >= 'a' && b0 <= 'z') ? 0x20u : 0x00u;
    const uint8_t m1 = (f->case_insensitive && b1 >= 'a' && b1 <= 'z') ? 0x20u : 0x00u;

    for (size_t i = 0; i < limit;) {
        size_t vl = __riscv_vsetvl_e8m1(limit - i);
        vuint8m1_t c0 = __riscv_vle8_v_u8m1((const uint8_t *)(haystack + i + off0), vl);
        if (m0 != 0) {
            c0 = __riscv_vor_vx_u8m1(c0, m0, vl);
        }
        vbool8_t eq = __riscv_vmseq_vx_u8m1_b8(c0, b0, vl);
        long bit = __riscv_vfirst_m_b8(eq, vl);
        if (CRG_UNLIKELY(bit >= 0)) {
            vuint8m1_t c1 = __riscv_vle8_v_u8m1((const uint8_t *)(haystack + i + off1), vl);
            if (m1 != 0) {
                c1 = __riscv_vor_vx_u8m1(c1, m1, vl);
            }
            eq = __riscv_vmand_mm_b8(eq, __riscv_vmseq_vx_u8m1_b8(c1, b1, vl), vl);
            while ((bit = __riscv_vfirst_m_b8(eq, vl)) >= 0) {
                const char *cand = haystack + i + (size_t)bit;
                if (nlen == 2 || (f->case_insensitive ? crg_simd_eq_ci(cand, f->needle, nlen)
                                                      : (memcmp(cand, f->needle, nlen) == 0))) {
                    return cand;
                }
                vbool8_t upto = __riscv_vmsif_m_b8(eq, vl);
                eq = __riscv_vmandn_mm_b8(eq, upto, vl);
            }
        }
        i += vl;
    }
    return nullptr;
}

const char *crg_simd_find_class_lit(const crg_class_lit_t *cl, const char *haystack, size_t len) {
    if (len < 2) {
        return nullptr;
    }
    return class_lit_scan_tail(cl, haystack, 0, len - 1);
}

bool crg_teddy_find(const crg_teddy_t *t, const char *haystack, size_t len, size_t *out_start,
                    size_t *out_end) {
    if (t->count == 0 || len < t->min_len) {
        return false;
    }
    return teddy_scan_tail(t, haystack, len, 0, len - t->min_len + 1, out_start, out_end);
}

/* ============================================================================
 * Portable Scalar C23 Fallback
 * ============================================================================ */
#else

const char *crg_simd_memchr(const char *haystack, uint8_t needle, size_t len) {
    if (len == 0) {
        return nullptr;
    }
    return (const char *)memchr(haystack, (int)needle, len);
}

const char *crg_simd_memrchr(const char *haystack, uint8_t needle, size_t len) {
    if (len == 0) {
        return nullptr;
    }
    const uint8_t *p = (const uint8_t *)haystack;
    size_t i = len;
    while (i > 0) {
        --i;
        if (p[i] == needle) {
            return (const char *)(p + i);
        }
    }
    return nullptr;
}

const char *crg_simd_memchr2(const char *haystack, uint8_t b1, uint8_t b2, size_t len) {
    const uint8_t *p = (const uint8_t *)haystack;
    for (size_t i = 0; i < len; ++i) {
        if (p[i] == b1 || p[i] == b2) {
            return (const char *)(p + i);
        }
    }
    return nullptr;
}

const char *crg_simd_memchr_set(const char *haystack, const uint8_t *set, size_t set_len,
                                size_t len) {
    return memchr_set_scalar(haystack, set, set_len, len);
}

size_t crg_simd_count_nl(const char *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t total = 0;
    for (size_t i = 0; i < len; ++i) {
        total += (p[i] == '\n') ? 1u : 0u;
    }
    return total;
}

bool crg_simd_eq_ci(const char *a, const char *b, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        if (CRG_SIMD_TOLOWER_U8(a[i]) != CRG_SIMD_TOLOWER_U8(b[i])) {
            return false;
        }
    }
    return true;
}

const char *crg_simd_find_lit(const crg_lit_finder_t *f, const char *haystack, size_t len) {
    const size_t nlen = f->len;
    if (nlen == 0) {
        return haystack;
    }
    if (nlen > len) {
        return nullptr;
    }
    if (nlen == 1) {
        if (f->case_insensitive && f->rare_b0 >= 'a' && f->rare_b0 <= 'z') {
            return crg_simd_memchr2(haystack, f->rare_b0, (uint8_t)(f->rare_b0 ^ 0x20u), len);
        }
        return crg_simd_memchr(haystack, f->rare_b0, len);
    }

    const size_t off0 = f->rare_off0;
    const size_t off1 = f->rare_off1;
    const uint8_t b0 = f->rare_b0;
    const uint8_t b1 = f->rare_b1;
    const size_t limit = len - nlen + 1;

    if (!f->case_insensitive) {
        for (size_t i = 0; i < limit; ++i) {
            if ((uint8_t)haystack[i + off0] == b0 && (uint8_t)haystack[i + off1] == b1) {
                if (nlen == 2 || memcmp(haystack + i, f->needle, nlen) == 0) {
                    return haystack + i;
                }
            }
        }
        return nullptr;
    }

    const uint8_t m0 = (b0 >= 'a' && b0 <= 'z') ? 0x20u : 0x00u;
    const uint8_t m1 = (b1 >= 'a' && b1 <= 'z') ? 0x20u : 0x00u;
    for (size_t i = 0; i < limit; ++i) {
        if (((uint8_t)haystack[i + off0] | m0) == b0 &&
            ((uint8_t)haystack[i + off1] | m1) == b1) {
            if (nlen == 2 || crg_simd_eq_ci(haystack + i, f->needle, nlen)) {
                return haystack + i;
            }
        }
    }
    return nullptr;
}

const char *crg_simd_find_class_lit(const crg_class_lit_t *cl, const char *haystack, size_t len) {
    if (len < 2) {
        return nullptr;
    }
    return class_lit_scan_tail(cl, haystack, 0, len - 1);
}

bool crg_teddy_find(const crg_teddy_t *t, const char *haystack, size_t len, size_t *out_start,
                    size_t *out_end) {
    if (t->count == 0 || len < t->min_len) {
        return false;
    }
    return teddy_scan_tail(t, haystack, len, 0, len - t->min_len + 1, out_start, out_end);
}

#endif

/* ============================================================================
 * Convenience wrappers (arch-independent, dispatch via crg_simd_find_lit)
 * ============================================================================ */
const char *crg_simd_find_exact(const char *haystack, size_t hlen, const char *needle,
                                size_t nlen) {
    crg_lit_finder_t f;
    crg_lit_finder_init(&f, needle, nlen, false);
    return crg_simd_find_lit(&f, haystack, hlen);
}

const char *crg_simd_find_ci(const char *haystack, size_t hlen, const char *needle_lower,
                             size_t nlen) {
    crg_lit_finder_t f;
    crg_lit_finder_init(&f, needle_lower, nlen, true);
    return crg_simd_find_lit(&f, haystack, hlen);
}
