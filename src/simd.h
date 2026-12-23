#pragma once

#include "common.h"

// Multi-arch SIMD primitives (x86-64 AVX-512BW / AVX2 / SSE2 runtime dispatch,
// ARM64 NEON + SVE2 runtime dispatch, RISC-V RVV 1.0, scalar fallback).

// Single-byte forward/reverse scans
const char *crg_simd_memchr(const char *haystack, uint8_t needle, size_t len);
const char *crg_simd_memrchr(const char *haystack, uint8_t needle, size_t len);

// Two-byte / three-byte forward scans (e.g. searching for '\n' or '\0', or case-pair bytes)
const char *crg_simd_memchr2(const char *haystack, uint8_t b1, uint8_t b2, size_t len);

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

// Packed SIMD Teddy multi-literal prefilter (up to 64 literals, 1-byte or 2-byte fingerprint).
// Uses nibble-table lookups (vqtbl1q_u8 on NEON, vpshufb on AVX2/SSSE3, AVX-512BW).
constexpr size_t CRG_TEDDY_MAX_PATTERNS = 64;
constexpr size_t CRG_TEDDY_BUCKETS = 8;

typedef struct {
    uint8_t lo_masks[2][16];  // nibble masks for byte position 0 and (optional) 1
    uint8_t hi_masks[2][16];
    uint8_t fp_len;           // 1 or 2 bytes in fingerprint
    bool case_insensitive;
    size_t min_len;           // shortest literal length
    size_t count;             // number of patterns (1..CRG_TEDDY_MAX_PATTERNS)
    const char *pats[CRG_TEDDY_MAX_PATTERNS]; // borrowed (lowercased if ci)
    size_t pat_lens[CRG_TEDDY_MAX_PATTERNS];
    uint8_t bucket_ids[CRG_TEDDY_BUCKETS][CRG_TEDDY_MAX_PATTERNS];
    uint8_t bucket_counts[CRG_TEDDY_BUCKETS];
} crg_teddy_t;

// Build Teddy masks from an array of literals (lowercased if ci). Returns false if unsuitable.
bool crg_teddy_init(crg_teddy_t *t, const char *const *pats, const size_t *lens, size_t count,
                    bool ci);

// Find earliest match of any literal in [haystack, haystack+len).
// On match, writes matched span [*out_start, *out_end) and returns true.
bool crg_teddy_find(const crg_teddy_t *t, const char *haystack, size_t len, size_t *out_start,
                    size_t *out_end);
