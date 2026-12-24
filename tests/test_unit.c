#include "cli.h"
#include "common.h"
#include "ignore.h"
#include "output.h"
#include "pattern.h"
#include "search.h"
#include "simd.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t g_checks = 0;
static uint64_t g_fails = 0;

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        g_checks++;                                                                                \
        if (!(cond)) {                                                                             \
            g_fails++;                                                                             \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                        \
        }                                                                                          \
    } while (0)

static void test_simd_memchr_and_nl(void) {
    char buf[512];
    for (size_t i = 0; i < sizeof(buf); ++i) {
        buf[i] = (char)('a' + (i % 26));
    }

    static const size_t lens[] = {0,  1,  7,  15, 16, 17, 31, 32,  33,
                                  63, 64, 65, 127, 128, 129, 257, 511};
    for (size_t li = 0; li < sizeof(lens) / sizeof(lens[0]); ++li) {
        size_t n = lens[li];
        CHECK(crg_simd_memchr(buf, '\n', n) == nullptr);
        CHECK(crg_simd_memrchr(buf, '\n', n) == nullptr);
        CHECK(crg_simd_memchr2(buf, '\n', '\0', n) == nullptr);
        CHECK(crg_simd_count_nl(buf, n) == 0);

        if (n > 0) {
            size_t pos[] = {0, n / 2, n - 1};
            for (size_t pi = 0; pi < 3; ++pi) {
                size_t p = pos[pi];
                char saved = buf[p];
                buf[p] = '\n';
                CHECK(crg_simd_memchr(buf, '\n', n) == buf + p);
                CHECK(crg_simd_memrchr(buf, '\n', n) == buf + p);
                CHECK(crg_simd_memchr2(buf, '\0', '\n', n) == buf + p);
                CHECK(crg_simd_count_nl(buf, n) == 1);
                buf[p] = saved;
            }
        }
    }

    // Large multi-batch newline count (> 255 * 16 = 4080 bytes to stress NEON batch flush)
    size_t big_n = 20000;
    char *big = (char *)malloc(big_n);
    CHECK(big != nullptr);
    size_t expected_nl = 0;
    for (size_t i = 0; i < big_n; ++i) {
        if ((i % 7) == 0) {
            big[i] = '\n';
            expected_nl++;
        } else {
            big[i] = 'x';
        }
    }
    CHECK(crg_simd_count_nl(big, big_n) == expected_nl);
    free(big);
}

static void test_simd_lit_finder(void) {
    char hay[400];
    memset(hay, 'a', sizeof(hay));
    memcpy(hay + 17, "Needle_XYZ_123", 14);
    memcpy(hay + 260, "needle_xyz_123", 14);

    crg_lit_finder_t f_exact;
    crg_lit_finder_init(&f_exact, "Needle_XYZ_123", 14, false);
    CHECK(crg_simd_find_lit(&f_exact, hay, sizeof(hay)) == hay + 17);
    CHECK(crg_simd_find_lit(&f_exact, hay + 18, sizeof(hay) - 18) == nullptr);

    crg_lit_finder_t f_ci;
    crg_lit_finder_init(&f_ci, "needle_xyz_123", 14, true);
    CHECK(crg_simd_find_lit(&f_ci, hay, sizeof(hay)) == hay + 17);
    CHECK(crg_simd_find_lit(&f_ci, hay + 18, sizeof(hay) - 18) == hay + 260);

    // 1-byte needles (exact & CI)
    crg_lit_finder_t f1;
    crg_lit_finder_init(&f1, "z", 1, true);
    CHECK(crg_simd_find_lit(&f1, hay, sizeof(hay)) == hay + 26); // 'Z' in Needle_XYZ_123

    // Boundary positions 0..130
    static const size_t offsets[] = {0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129};
    for (size_t oi = 0; oi < sizeof(offsets) / sizeof(offsets[0]); ++oi) {
        memset(hay, '.', sizeof(hay));
        memcpy(hay + offsets[oi], "QuIxOtIc", 8);
        crg_lit_finder_t fq;
        crg_lit_finder_init(&fq, "quixotic", 8, true);
        CHECK(crg_simd_find_lit(&fq, hay, sizeof(hay)) == hay + offsets[oi]);
    }
}

static void test_simd_teddy(void) {
    const char *pats[] = {"alpha", "beta", "gamma", "delta", "epsilon", "zeta", "omega", "theta"};
    size_t lens[8];
    for (size_t i = 0; i < 8; ++i) {
        lens[i] = strlen(pats[i]);
    }

    crg_teddy_t td;
    CHECK(crg_teddy_init(&td, pats, lens, 8, false));

    char hay[320];
    memset(hay, '_', sizeof(hay));
    memcpy(hay + 70, "delta", 5);
    memcpy(hay + 150, "omega", 5);

    size_t s = 0, e = 0;
    CHECK(crg_teddy_find(&td, hay, sizeof(hay), &s, &e));
    CHECK(s == 70 && e == 75);

    CHECK(crg_teddy_find(&td, hay + 75, sizeof(hay) - 75, &s, &e));
    CHECK(s == 75 && e == 80); // 75 + 75 = 150

    CHECK(!crg_teddy_find(&td, hay + 155, sizeof(hay) - 155, &s, &e));

    // Case-insensitive Teddy
    crg_teddy_t td_ci;
    CHECK(crg_teddy_init(&td_ci, pats, lens, 8, true));
    memset(hay, '_', sizeof(hay));
    memcpy(hay + 64, "GaMmA", 5);
    CHECK(crg_teddy_find(&td_ci, hay, sizeof(hay), &s, &e));
    CHECK(s == 64 && e == 69);

    // Earliest match guarantee when two patterns appear in same 16-byte chunk
    memset(hay, '_', sizeof(hay));
    memcpy(hay + 3, "zeta", 4);
    memcpy(hay + 9, "alpha", 5);
    CHECK(crg_teddy_find(&td, hay, sizeof(hay), &s, &e));
    CHECK(s == 3 && e == 7);

    // 3-byte fingerprint active for 8-bucket Teddy (min_len >= 3 && count >= 4)
    CHECK(td.fp_len == 3 && !td.fat);

    // 16-bucket Fat Teddy (20 patterns, exact & CI, 3-byte fingerprint)
    const char *fat_pats[] = {
        "cat",     "dog",      "bird",     "fish",    "lion",    "tiger",   "bear",   "wolf",
        "category","doghouse", "falcon",   "shark",   "whale",   "cobra",   "viper",  "eagle",
        "panther", "cheetah",  "elephant", "giraffe",
    };
    size_t fat_lens[20];
    for (size_t i = 0; i < 20; ++i) {
        fat_lens[i] = strlen(fat_pats[i]);
    }
    crg_teddy_t fat_td;
    CHECK(crg_teddy_init(&fat_td, fat_pats, fat_lens, 20, false));
    CHECK(fat_td.fat && fat_td.fp_len == 3);

    // Longest-tiebreak across low bucket (0: "cat") and high bucket (8: "category")
    static const size_t fat_offs[] = {0, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128};
    for (size_t oi = 0; oi < sizeof(fat_offs) / sizeof(fat_offs[0]); ++oi) {
        memset(hay, '.', sizeof(hay));
        memcpy(hay + fat_offs[oi], "category", 8);
        CHECK(crg_teddy_find(&fat_td, hay, sizeof(hay), &s, &e));
        CHECK(s == fat_offs[oi] && e == fat_offs[oi] + 8);
    }

    // Earliest-match across high bucket (19: "giraffe") before low bucket (0: "cat") in same 16B
    memset(hay, '.', sizeof(hay));
    memcpy(hay + 65, "giraffe", 7);
    memcpy(hay + 74, "cat", 3);
    CHECK(crg_teddy_find(&fat_td, hay, sizeof(hay), &s, &e));
    CHECK(s == 65 && e == 72);

    // Case-insensitive Fat Teddy matching high-bucket pattern
    crg_teddy_t fat_ci;
    CHECK(crg_teddy_init(&fat_ci, fat_pats, fat_lens, 20, true));
    CHECK(fat_ci.fat && fat_ci.fp_len == 3);
    memset(hay, '.', sizeof(hay));
    memcpy(hay + 97, "ElEpHaNt", 8);
    CHECK(crg_teddy_find(&fat_ci, hay, sizeof(hay), &s, &e));
    CHECK(s == 97 && e == 105);

    // Fat Teddy with 1-byte and 2-byte fingerprints (min_len == 1, min_len == 2)
    const char *short_pats[12] = {"a", "b1", "c2", "d3", "e4", "f5",
                                  "g6", "h7", "i8", "j9", "k0", "z9"};
    size_t short_lens[12];
    for (size_t i = 0; i < 12; ++i) {
        short_lens[i] = strlen(short_pats[i]);
    }
    crg_teddy_t fat_fp1;
    CHECK(crg_teddy_init(&fat_fp1, short_pats, short_lens, 12, false));
    CHECK(fat_fp1.fat && fat_fp1.fp_len == 1);
    memset(hay, '_', sizeof(hay));
    memcpy(hay + 100, "z9", 2);
    CHECK(crg_teddy_find(&fat_fp1, hay, sizeof(hay), &s, &e));
    CHECK(s == 100 && e == 102);

    short_pats[0] = "a0";
    short_lens[0] = 2;
    crg_teddy_t fat_fp2;
    CHECK(crg_teddy_init(&fat_fp2, short_pats, short_lens, 12, false));
    CHECK(fat_fp2.fat && fat_fp2.fp_len == 2);
    CHECK(crg_teddy_find(&fat_fp2, hay, sizeof(hay), &s, &e));
    CHECK(s == 100 && e == 102);
}

static void test_simd_class_lit_and_set(void) {
    // 1. CRG_CC_DIGIT + '-' (rejects ->, --, foo-bar, -1, -flag; matches 2026-)
    crg_class_lit_t cl_date;
    crg_class_lit_init(&cl_date, CRG_CC_DIGIT, '-', true, false, false);

    const char *neg = "ptr->field --flag foo-bar -1 -0 -99 a-b\n"
                      "another -> arrow -- double-dash -flag end";
    CHECK(crg_simd_find_class_lit(&cl_date, neg, strlen(neg)) == nullptr);

    char hay[320];
    static const size_t offsets[] = {0, 1, 14, 15, 16, 17, 30, 31, 32, 33, 62, 63, 64, 65, 127, 128};
    for (size_t oi = 0; oi < sizeof(offsets) / sizeof(offsets[0]); ++oi) {
        memset(hay, '-', sizeof(hay));
        for (size_t k = 0; k < sizeof(hay); k += 3) {
            hay[k] = 'a';
        }
        hay[offsets[oi]] = '7';
        hay[offsets[oi] + 1] = '-';
        const char *hit = crg_simd_find_class_lit(&cl_date, hay, sizeof(hay));
        CHECK(hit == hay + offsets[oi]);
    }

    // 2. 'f' (CI) + CRG_CC_SPACE (lit_is_second = false)
    crg_class_lit_t cl_sp;
    crg_class_lit_init(&cl_sp, CRG_CC_SPACE, 'f', false, true, false);
    const char *s1 = "foo bar FOO baz F\tqux";
    CHECK(crg_simd_find_class_lit(&cl_sp, s1, strlen(s1)) == s1 + 16);

    // 3. CRG_CC_WORD, CRG_CC_ALPHA, CRG_CC_UPPER, CRG_CC_LOWER, CRG_CC_RANGE, CRG_CC_LUT
    crg_class_lit_t cl_word;
    crg_class_lit_init(&cl_word, CRG_CC_WORD, ':', true, false, false);
    const char *s2 = "  :: !! -- _ok:val";
    CHECK(crg_simd_find_class_lit(&cl_word, s2, strlen(s2)) == s2 + 13); // "k:"

    crg_class_lit_t cl_hex;
    crg_class_lit_init_range(&cl_hex, 'a', 'f', ':', true, false, false);
    const char *s3 = "g: h: 0: z: c:ok";
    CHECK(crg_simd_find_class_lit(&cl_hex, s3, strlen(s3)) == s3 + 12); // "c:"

    uint8_t bmp[16] = {0};
    bmp['_' >> 3] |= (uint8_t)(1u << ('_' & 7));
    bmp['x' >> 3] |= (uint8_t)(1u << ('x' & 7));
    crg_class_lit_t cl_lut;
    crg_class_lit_init_ascii_set(&cl_lut, bmp, '(', true, false, false);
    const char *s4 = "foo( bar( baz_( qux(";
    CHECK(crg_simd_find_class_lit(&cl_lut, s4, strlen(s4)) == s4 + 13); // "_("

    // 4. allow_non_ascii UTF-8 soundness
    crg_class_lit_t cl_na;
    crg_class_lit_init(&cl_na, CRG_CC_DIGIT, '-', true, false, true);
    const char *s_utf = "abc\xD9\xA0-def"; // Arabic-Indic digit 0 + '-'
    CHECK(crg_simd_find_class_lit(&cl_date, s_utf, strlen(s_utf)) == nullptr);
    CHECK(crg_simd_find_class_lit(&cl_na, s_utf, strlen(s_utf)) == s_utf + 4);

    // 5. crg_simd_memchr_set
    const uint8_t set6[] = {'!', '@', '#', '$', '%', '^'};
    memset(hay, 'z', sizeof(hay));
    hay[137] = '$';
    CHECK(crg_simd_memchr_set(hay, set6, sizeof(set6), sizeof(hay)) == hay + 137);
    CHECK(crg_simd_memchr_set(hay, set6, sizeof(set6), 137) == nullptr);
}

static void test_pattern_tiers(void) {
    char err[256];

    // 1. Literal tier
    {
        const char *ps[] = {"hello_world"};
        crg_pattern_opts_t opts = {.patterns = ps, .pattern_count = 1, .case_mode = CRG_CASE_SENSITIVE};
        crg_pattern_t *p = crg_pattern_compile(&opts, err, sizeof(err));
        CHECK(p != nullptr);
        CHECK(crg_pattern_kind(p) == CRG_PAT_LITERAL);
        crg_pat_scratch_t *sc = crg_pat_scratch_new(p);
        const char *txt = "line1\nfoo hello_world bar\nline3\n";
        crg_match_span_t sp = {0};
        CHECK(crg_pattern_find_next(p, sc, txt, strlen(txt), 0, &sp));
        CHECK(sp.start == 10 && sp.end == 21);
        CHECK(!crg_pattern_find_next(p, sc, txt, strlen(txt), sp.end, &sp));
        crg_pat_scratch_free(sc);
        crg_pattern_destroy(p);
    }

    // 2. Word-boundary literal
    {
        const char *ps[] = {"foo"};
        crg_pattern_opts_t opts = {
            .patterns = ps, .pattern_count = 1, .case_mode = CRG_CASE_SENSITIVE, .word_regexp = true};
        crg_pattern_t *p = crg_pattern_compile(&opts, err, sizeof(err));
        CHECK(p != nullptr);
        crg_pat_scratch_t *sc = crg_pat_scratch_new(p);
        const char *txt = "foobar barfoo foo_bar (foo)!\n";
        crg_match_span_t sp = {0};
        CHECK(crg_pattern_find_next(p, sc, txt, strlen(txt), 0, &sp));
        CHECK(sp.start == 23 && sp.end == 26);
        crg_pat_scratch_free(sc);
        crg_pattern_destroy(p);
    }

    // 3. Teddy alternation tier
    {
        const char *ps[] = {"alpha|beta|gamma"};
        crg_pattern_opts_t opts = {.patterns = ps, .pattern_count = 1, .case_mode = CRG_CASE_SENSITIVE};
        crg_pattern_t *p = crg_pattern_compile(&opts, err, sizeof(err));
        CHECK(p != nullptr);
        CHECK(crg_pattern_kind(p) == CRG_PAT_TEDDY);
        crg_pat_scratch_t *sc = crg_pat_scratch_new(p);
        const char *txt = "none\nhere is beta and gamma\n";
        crg_match_span_t sp = {0};
        CHECK(crg_pattern_find_next(p, sc, txt, strlen(txt), 0, &sp));
        CHECK(sp.start == 13 && sp.end == 17);
        CHECK(crg_pattern_find_next(p, sc, txt, strlen(txt), sp.end, &sp));
        CHECK(sp.start == 22 && sp.end == 27);
        crg_pat_scratch_free(sc);
        crg_pattern_destroy(p);
    }

    // 4. Regex with literal prefilter & capture replacement
    {
        const char *ps[] = {"fn\\s+([a-z_]+)"};
        crg_pattern_opts_t opts = {.patterns = ps, .pattern_count = 1, .case_mode = CRG_CASE_SENSITIVE};
        crg_pattern_t *p = crg_pattern_compile(&opts, err, sizeof(err));
        CHECK(p != nullptr);
        crg_pat_scratch_t *sc = crg_pat_scratch_new(p);
        const char *txt = "let x = 1;\npub fn  parse_cli() {}\n";
        crg_match_span_t sp = {0};
        CHECK(crg_pattern_find_next(p, sc, txt, strlen(txt), 0, &sp));
        CHECK(sp.start == 15 && sp.end == 28);

        char *dst = nullptr;
        size_t dlen = 0, dcap = 0;
        const char *line = "pub fn  parse_cli() {}";
        CHECK(crg_pattern_replace_line(p, sc, line, strlen(line), "func:$1", 7, &dst, &dlen, &dcap));
        CHECK(dlen == strlen("pub func:parse_cli() {}"));
        CHECK(memcmp(dst, "pub func:parse_cli() {}", dlen) == 0);
        free(dst);

        crg_pat_scratch_free(sc);
        crg_pattern_destroy(p);
    }

    // 5. Single-byte rare literal prefilter vs common-byte rejection
    {
        const char *ps[] = {"\\b[0-9]{4}-[0-9]{2}-[0-9]{2}\\b"};
        crg_pattern_opts_t opts = {.patterns = ps, .pattern_count = 1, .case_mode = CRG_CASE_SENSITIVE};
        crg_pattern_t *p = crg_pattern_compile(&opts, err, sizeof(err));
        CHECK(p != nullptr);
        CHECK(crg_pattern_kind(p) == CRG_PAT_REGEX_PREFILTER);
        crg_pat_scratch_t *sc = crg_pat_scratch_new(p);
        const char *txt = "no date here\ncreated 2026-12-23 ok\n";
        crg_match_span_t sp = {0};
        CHECK(crg_pattern_find_next(p, sc, txt, strlen(txt), 0, &sp));
        CHECK(sp.start == 21 && sp.end == 31);
        crg_pat_scratch_free(sc);
        crg_pattern_destroy(p);
    }
    {
        // Space-only mandatory 1-byte literal should NOT become a line-by-line prefilter
        const char *ps[] = {"\\w+ \\w+"};
        crg_pattern_opts_t opts = {.patterns = ps, .pattern_count = 1, .case_mode = CRG_CASE_SENSITIVE};
        crg_pattern_t *p = crg_pattern_compile(&opts, err, sizeof(err));
        CHECK(p != nullptr);
        CHECK(crg_pattern_kind(p) == CRG_PAT_REGEX);
        crg_pattern_destroy(p);
    }

    // 6. Unicode \w default vs --no-unicode
    {
        const char *ps[] = {"\\b\\w+\\b"};
        const char *utf8_txt = "caf\xC3\xA9"; // "café"
        crg_pattern_opts_t opts_u = {.patterns = ps, .pattern_count = 1, .case_mode = CRG_CASE_SENSITIVE};
        crg_pattern_t *pu = crg_pattern_compile(&opts_u, err, sizeof(err));
        CHECK(pu != nullptr);
        crg_pat_scratch_t *scu = crg_pat_scratch_new(pu);
        crg_match_span_t sp = {0};
        CHECK(crg_pattern_find_next(pu, scu, utf8_txt, strlen(utf8_txt), 0, &sp));
        CHECK(sp.start == 0 && sp.end == strlen(utf8_txt));
        crg_pat_scratch_free(scu);
        crg_pattern_destroy(pu);

        crg_pattern_opts_t opts_nu = {
            .patterns = ps, .pattern_count = 1, .case_mode = CRG_CASE_SENSITIVE, .no_unicode = true};
        crg_pattern_t *pnu = crg_pattern_compile(&opts_nu, err, sizeof(err));
        CHECK(pnu != nullptr);
        crg_pat_scratch_t *scnu = crg_pat_scratch_new(pnu);
        CHECK(crg_pattern_find_next(pnu, scnu, utf8_txt, strlen(utf8_txt), 0, &sp));
        CHECK(sp.start == 0 && sp.end == 3); // ASCII "caf" only
        crg_pat_scratch_free(scnu);
        crg_pattern_destroy(pnu);
    }
}

static void test_glob(void) {
    CHECK(crg_glob_match("*.rs", 4, "main.rs", 7, false));
    CHECK(!crg_glob_match("*.rs", 4, "main.RS", 7, false));
    CHECK(crg_glob_match("*.rs", 4, "main.RS", 7, true));
    CHECK(crg_glob_match("src/**/*.c", 10, "src/a/b/foo.c", 13, false));
    CHECK(crg_glob_match("src/**/*.c", 10, "src/foo.c", 9, false));
    CHECK(crg_glob_match("*.{c,h,rs}", 10, "test.h", 6, false));
    CHECK(!crg_glob_match("*.{c,h,rs}", 10, "test.py", 7, false));
}

static void test_glushkov_and_min_len(void) {
    char err[256];

    // 1. Date pattern: Glushkov + 2-byte class_lit prefilter + exact min_len == 10
    {
        const char *ps[] = {"\\b[0-9]{4}-[0-9]{2}-[0-9]{2}\\b"};
        crg_pattern_opts_t opts = {
            .patterns = ps, .pattern_count = 1, .case_mode = CRG_CASE_SENSITIVE};
        crg_pattern_t *p = crg_pattern_compile(&opts, err, sizeof(err));
        CHECK(p != nullptr);
        CHECK(crg_pattern_kind(p) == CRG_PAT_REGEX_PREFILTER);
        CHECK(crg_pattern_uses_glushkov(p));
        CHECK(crg_pattern_uses_class_lit(p));
        CHECK(crg_pattern_min_len(p) == 10);

        crg_pat_scratch_t *sc = crg_pat_scratch_new(p);
        const char *txt = "ptr->x --flag -1 12026-12-23 2026-12-230 2026-12-23a\n"
                          "valid: 2026-12-23 and 1999-01-05!\n";
        crg_match_span_t sp = {0};
        CHECK(crg_pattern_find_next(p, sc, txt, strlen(txt), 0, &sp));
        CHECK(sp.end - sp.start == 10);
        CHECK(memcmp(txt + sp.start, "2026-12-23", 10) == 0);
        CHECK(crg_pattern_find_next(p, sc, txt, strlen(txt), sp.end, &sp));
        CHECK(sp.end - sp.start == 10);
        CHECK(memcmp(txt + sp.start, "1999-01-05", 10) == 0);
        CHECK(!crg_pattern_find_next(p, sc, txt, strlen(txt), sp.end, &sp));
        crg_pat_scratch_free(sc);
        crg_pattern_destroy(p);
    }

    // 2. fn\s+[a-z_]{10,}: Glushkov + 2-byte literal prefilter "fn" + min_len == 13
    {
        const char *ps[] = {"fn\\s+[a-z_]{10,}"};
        crg_pattern_opts_t opts = {
            .patterns = ps, .pattern_count = 1, .case_mode = CRG_CASE_SENSITIVE};
        crg_pattern_t *p = crg_pattern_compile(&opts, err, sizeof(err));
        CHECK(p != nullptr);
        CHECK(crg_pattern_kind(p) == CRG_PAT_REGEX_PREFILTER);
        CHECK(crg_pattern_uses_glushkov(p));
        CHECK(crg_pattern_min_len(p) == 13);

        crg_pat_scratch_t *sc = crg_pat_scratch_new(p);
        const char *txt = "fn short() {}\npub fn  parse_cli_args() {}\n";
        crg_match_span_t sp = {0};
        CHECK(crg_pattern_find_next(p, sc, txt, strlen(txt), 0, &sp));
        CHECK(sp.end - sp.start == 18);
        CHECK(memcmp(txt + sp.start, "fn  parse_cli_args", 18) == 0);
        crg_pat_scratch_free(sc);
        crg_pattern_destroy(p);
    }

    // 3. Anchored Glushkov ^#[a-z]+$ and bounded [0-9]{1,3}\.[0-9]{1,3}
    {
        const char *ps[] = {"^#[a-z]+$"};
        crg_pattern_opts_t opts = {
            .patterns = ps, .pattern_count = 1, .case_mode = CRG_CASE_SENSITIVE};
        crg_pattern_t *p = crg_pattern_compile(&opts, err, sizeof(err));
        CHECK(p != nullptr);
        CHECK(crg_pattern_uses_glushkov(p));
        CHECK(crg_pattern_min_len(p) == 2);

        crg_pat_scratch_t *sc = crg_pat_scratch_new(p);
        const char *txt = " #no\n#yes1\n#include\n#ok\n";
        crg_match_span_t sp = {0};
        CHECK(crg_pattern_find_next(p, sc, txt, strlen(txt), 0, &sp));
        CHECK(sp.end - sp.start == 8 && memcmp(txt + sp.start, "#include", 8) == 0);
        CHECK(crg_pattern_find_next(p, sc, txt, strlen(txt), sp.end, &sp));
        CHECK(sp.end - sp.start == 3 && memcmp(txt + sp.start, "#ok", 3) == 0);
        crg_pat_scratch_free(sc);
        crg_pattern_destroy(p);
    }

    // 4. Disjoint alternation Glushkov with earliest-start correctness (abx|b on "abx")
    {
        const char *ps[] = {"ab+x|b"};
        crg_pattern_opts_t opts = {
            .patterns = ps, .pattern_count = 1, .case_mode = CRG_CASE_SENSITIVE};
        crg_pattern_t *p = crg_pattern_compile(&opts, err, sizeof(err));
        CHECK(p != nullptr);
        CHECK(crg_pattern_uses_glushkov(p));
        CHECK(crg_pattern_min_len(p) == 1);

        crg_pat_scratch_t *sc = crg_pat_scratch_new(p);
        crg_match_span_t sp = {0};
        CHECK(crg_pattern_find_in_line(p, sc, "abbbx", 5, 0, &sp));
        CHECK(sp.start == 0 && sp.end == 5);
        CHECK(crg_pattern_find_in_line(p, sc, "abbby", 5, 0, &sp));
        CHECK(sp.start == 1 && sp.end == 2);
        crg_pat_scratch_free(sc);
        crg_pattern_destroy(p);
    }

    // 5. Semantic-equivalence guards: overlapping alternation / greedy-vs-longest / lazy -> PCRE2
    {
        const char *ps1[] = {"foo|foobar"};
        crg_pattern_opts_t o1 = {.patterns = ps1, .pattern_count = 1, .case_mode = CRG_CASE_SENSITIVE};
        crg_pattern_t *p1 = crg_pattern_compile(&o1, err, sizeof(err));
        CHECK(p1 != nullptr);
        CHECK(!crg_pattern_uses_glushkov(p1));
        crg_pat_scratch_t *sc1 = crg_pat_scratch_new(p1);
        crg_match_span_t sp = {0};
        // Note: pure literal alternation goes to Teddy (which picks longest); test non-pure regex:
        crg_pat_scratch_free(sc1);
        crg_pattern_destroy(p1);

        const char *ps2[] = {"a+(ab)?"};
        crg_pattern_opts_t o2 = {.patterns = ps2, .pattern_count = 1, .case_mode = CRG_CASE_SENSITIVE};
        crg_pattern_t *p2 = crg_pattern_compile(&o2, err, sizeof(err));
        CHECK(p2 != nullptr);
        CHECK(!crg_pattern_uses_glushkov(p2));
        crg_pat_scratch_t *sc2 = crg_pat_scratch_new(p2);
        CHECK(crg_pattern_find_in_line(p2, sc2, "aab", 3, 0, &sp));
        CHECK(sp.start == 0 && sp.end == 2); // PCRE2 greedy: "aa", NOT "aab"
        crg_pat_scratch_free(sc2);
        crg_pattern_destroy(p2);

        const char *ps3[] = {"a.*?b"};
        crg_pattern_opts_t o3 = {.patterns = ps3, .pattern_count = 1, .case_mode = CRG_CASE_SENSITIVE};
        crg_pattern_t *p3 = crg_pattern_compile(&o3, err, sizeof(err));
        CHECK(p3 != nullptr);
        CHECK(!crg_pattern_uses_glushkov(p3));
        crg_pat_scratch_t *sc3 = crg_pat_scratch_new(p3);
        CHECK(crg_pattern_find_in_line(p3, sc3, "axbxb", 5, 0, &sp));
        CHECK(sp.start == 0 && sp.end == 3); // Lazy: "axb"
        crg_pat_scratch_free(sc3);
        crg_pattern_destroy(p3);
    }

    // 6. crg_pattern_min_len across ALL / LITERAL / TEDDY
    {
        const char *pe[] = {""};
        crg_pattern_opts_t oe = {.patterns = pe, .pattern_count = 1, .case_mode = CRG_CASE_SENSITIVE};
        crg_pattern_t *p_all = crg_pattern_compile(&oe, err, sizeof(err));
        CHECK(p_all != nullptr && crg_pattern_min_len(p_all) == 0);
        crg_pattern_destroy(p_all);

        const char *pl[] = {"abcdef"};
        crg_pattern_opts_t ol = {.patterns = pl, .pattern_count = 1, .case_mode = CRG_CASE_SENSITIVE};
        crg_pattern_t *p_lit = crg_pattern_compile(&ol, err, sizeof(err));
        CHECK(p_lit != nullptr && crg_pattern_min_len(p_lit) == 6);
        crg_pattern_destroy(p_lit);

        const char *pt[] = {"alpha|beta|gamma"};
        crg_pattern_opts_t ot = {.patterns = pt, .pattern_count = 1, .case_mode = CRG_CASE_SENSITIVE};
        crg_pattern_t *p_ted = crg_pattern_compile(&ot, err, sizeof(err));
        CHECK(p_ted != nullptr && crg_pattern_min_len(p_ted) == 4);
        crg_pattern_destroy(p_ted);
    }
}

int main(void) {
    test_simd_memchr_and_nl();
    test_simd_lit_finder();
    test_simd_teddy();
    test_simd_class_lit_and_set();
    test_pattern_tiers();
    test_glushkov_and_min_len();
    test_glob();

    if (g_fails > 0) {
        fprintf(stderr, "crg_tests: %llu/%llu FAILED\n", (unsigned long long)g_fails,
                (unsigned long long)g_checks);
        return 1;
    }
    printf("crg_tests: ALL PASS (%llu checks)\n", (unsigned long long)g_checks);
    return 0;
}
