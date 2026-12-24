#pragma once

#include "common.h"

// Multi-arch SIMD primitives (x86-64 AVX-512BW / AVX2 / SSE2 runtime dispatch,
// ARM64 NEON + SVE2 runtime dispatch, RISC-V RVV 1.0, scalar fallback).

// Single-byte forward/reverse scans
const char *crg_simd_memchr(const char *haystack, uint8_t needle, size_t len);
const char *crg_simd_memrchr(const char *haystack, uint8_t needle, size_t len);

// Two-byte / small-set forward scans (SVE2 svmatch_u8 on ARMv9, SIMD cmp/LUT elsewhere)
const char *crg_simd_memchr2(const char *haystack, uint8_t b1, uint8_t b2, size_t len);
const char *crg_simd_memchr_set(const char *haystack, const uint8_t *set, size_t set_len,
                                size_t len);

// Ultra-fast SIMD newline counter (returns exact count of '\n' bytes in [buf, buf+len))
size_t crg_simd_count_nl(const char *buf, size_t len);

// ASCII case-insensitive equality
bool crg_simd_eq_ci(const char *a, const char *b, size_t len);

// Precomputed rare-byte pair metadata for single-literal SIMD search
typedef struct {
    const char *needle;      // owned/borrowed literal bytes (lowercased if ci == true)
    size_t len;              // >= 1
    size_t rare_off0;        // offset of rarest byte in needle
    size_t rare_off1;        // offset of 2nd-rarest byte in needle (may equal rare_off0 if len==1)
    uint8_t rare_b0;         // needle[rare_off0] (lowercased if ci)
    uint8_t rare_b1;         // needle[rare_off1] (lowercased if ci)
    bool case_insensitive;
} crg_lit_finder_t;

// Initialize a rare-byte finder (caller owns needle storage; if ci, needle must be ASCII-lowercased)
void crg_lit_finder_init(crg_lit_finder_t *f, const char *needle, size_t len, bool ci);

// Find first occurrence of literal in [haystack, haystack+len); returns pointer or nullptr
const char *crg_simd_find_lit(const crg_lit_finder_t *f, const char *haystack, size_t len);

// Convenience wrappers (for short/one-off filename checks)
const char *crg_simd_find_exact(const char *haystack, size_t hlen, const char *needle, size_t nlen);
const char *crg_simd_find_ci(const char *haystack, size_t hlen, const char *needle_lower,
                             size_t nlen);

// 2-byte SIMD character-class + literal transition prefilter (e.g. `[0-9]-` or `:\d`).
typedef enum : uint8_t {
    CRG_CC_DIGIT = 0, // '0'..'9'
    CRG_CC_SPACE = 1, // ' ' | '\t' | '\n' | '\v' | '\f' | '\r'
    CRG_CC_WORD = 2,  // [A-Za-z0-9_]
    CRG_CC_ALPHA = 3, // [A-Za-z]
    CRG_CC_UPPER = 4, // 'A'..'Z'
    CRG_CC_LOWER = 5, // 'a'..'z'
    CRG_CC_RANGE = 6, // [range_lo..range_hi] inclusive
    CRG_CC_LUT = 7,   // exact arbitrary ASCII set via 16-byte nibble LUT
} crg_char_class_t;

typedef struct {
    crg_char_class_t cc;
    uint8_t lit;                     // literal byte (lowercased if case_insensitive)
    uint8_t range_lo;                // lower bound for CRG_CC_RANGE
    uint8_t range_hi;                // upper bound for CRG_CC_RANGE
    bool lit_is_second;              // true: [class][lit]; false: [lit][class]
    bool case_insensitive;           // ASCII case-insensitive literal match
    bool allow_non_ascii;            // if true, any byte >= 0x80 also matches class (UTF-8 sound)
    alignas(16) uint8_t lo_lut[16];  // exact ASCII low-nibble bitmask table
    alignas(16) uint8_t hi_lut[16];  // hi_lut[0..7] = 1 << h, hi_lut[8..15] = 0
} crg_class_lit_t;

void crg_class_lit_init(crg_class_lit_t *cl, crg_char_class_t cc, uint8_t lit, bool lit_is_second,
                        bool ci, bool allow_non_ascii);
void crg_class_lit_init_range(crg_class_lit_t *cl, uint8_t lo, uint8_t hi, uint8_t lit,
                              bool lit_is_second, bool ci, bool allow_non_ascii);
// ascii_bitmap has 128 bits (16 bytes): bit (c & 7) of ascii_bitmap[c >> 3] for ASCII c in 0..127.
void crg_class_lit_init_ascii_set(crg_class_lit_t *cl, const uint8_t ascii_bitmap[16], uint8_t lit,
                                  bool lit_is_second, bool ci, bool allow_non_ascii);

// Find earliest 2-byte transition matching `cl` in [haystack, haystack+len).
// Returns pointer to the start of the 2-byte pair, or nullptr if none.
const char *crg_simd_find_class_lit(const crg_class_lit_t *cl, const char *haystack, size_t len);

// Packed SIMD Slim (8-bucket) & Fat (16-bucket) Teddy multi-literal prefilter
// (up to 64 literals, 1-, 2-, or 3-byte fingerprints).
// Uses nibble-table lookups (vqtbl1q_u8 on NEON, vpshufb on AVX2/AVX-512BW, svtbl on SVE2).
constexpr size_t CRG_TEDDY_MAX_PATTERNS = 64;
constexpr size_t CRG_TEDDY_BUCKETS = 16;
constexpr size_t CRG_TEDDY_BUCKET_CAP = 8;

typedef struct {
    alignas(32) uint8_t lo_masks[3][32]; // [pos][0..15] = buckets 0..7, [pos][16..31] = buckets 8..15
    alignas(32) uint8_t hi_masks[3][32];
    uint8_t fp_len;                      // 1, 2, or 3 bytes in fingerprint
    bool fat;                            // false: 8 buckets (count <= 8); true: 16 buckets (count > 8)
    bool case_insensitive;
    size_t min_len;                      // shortest literal length
    size_t count;                        // number of patterns (1..CRG_TEDDY_MAX_PATTERNS)
    const char *pats[CRG_TEDDY_MAX_PATTERNS]; // borrowed (lowercased if ci)
    size_t pat_lens[CRG_TEDDY_MAX_PATTERNS];
    uint8_t bucket_ids[CRG_TEDDY_BUCKETS][CRG_TEDDY_BUCKET_CAP];
    uint8_t bucket_counts[CRG_TEDDY_BUCKETS];
} crg_teddy_t;

// Build Teddy masks from an array of literals (lowercased if ci). Returns false if unsuitable.
bool crg_teddy_init(crg_teddy_t *t, const char *const *pats, const size_t *lens, size_t count,
                    bool ci);

// Find earliest match of any literal in [haystack, haystack+len).
// On match, writes matched span [*out_start, *out_end) and returns true.
bool crg_teddy_find(const crg_teddy_t *t, const char *haystack, size_t len, size_t *out_start,
                    size_t *out_end);
