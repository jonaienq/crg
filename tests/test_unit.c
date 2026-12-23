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

int main(void) {
    test_simd_memchr_and_nl();
    test_simd_lit_finder();
    test_simd_teddy();
    test_pattern_tiers();
    test_glob();

    if (g_fails > 0) {
        fprintf(stderr, "crg_tests: %llu/%llu FAILED\n", (unsigned long long)g_fails,
                (unsigned long long)g_checks);
        return 1;
    }
    printf("crg_tests: ALL PASS (%llu checks)\n", (unsigned long long)g_checks);
    return 0;
}
