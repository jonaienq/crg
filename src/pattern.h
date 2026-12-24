#pragma once

#include "common.h"
#include "simd.h"

typedef enum : uint8_t {
    CRG_CASE_SMART = 0,
    CRG_CASE_SENSITIVE = 1,
    CRG_CASE_INSENSITIVE = 2,
} crg_case_mode_t;

typedef enum : uint8_t {
    CRG_PAT_ALL = 0,            // matches every line (empty pattern)
    CRG_PAT_LITERAL = 1,        // single literal via crg_lit_finder_t
    CRG_PAT_TEDDY = 2,          // 2..64 literals via SIMD Teddy
    CRG_PAT_AHO = 3,            // >64 literals via compact Aho-Corasick
    CRG_PAT_REGEX_PREFILTER = 4,// regex + extracted literal/Teddy prefilter -> PCRE2 JIT on line
    CRG_PAT_REGEX = 5,          // general regex via PCRE2 JIT (or POSIX fallback)
} crg_pat_kind_t;

typedef struct {
    size_t start; // byte offset relative to searched buffer
    size_t end;   // byte offset relative to searched buffer (exclusive)
} crg_match_span_t;

// Per-worker scratch space for PCRE2 JIT (zero allocations during search)
typedef struct crg_pat_scratch crg_pat_scratch_t;

typedef struct crg_pattern crg_pattern_t;

typedef struct {
    const char *const *patterns;
    size_t pattern_count;
    crg_case_mode_t case_mode;
    bool fixed_strings;      // -F
    bool word_regexp;        // -w
    bool line_regexp;        // -x
    bool multiline;          // -U
    bool multiline_dotall;   // --multiline-dotall
    bool force_pcre2;        // -P
    bool no_unicode;         // --no-unicode / --no-pcre2-unicode
    bool crlf;               // --crlf
    bool null_data;          // --null-data
} crg_pattern_opts_t;

// Compile one or more patterns into an optimized multi-tier matcher.
// On error, writes message to err_buf and returns nullptr.
crg_pattern_t *crg_pattern_compile(const crg_pattern_opts_t *opts, char *err_buf, size_t err_cap);
void crg_pattern_destroy(crg_pattern_t *p);

crg_pat_kind_t crg_pattern_kind(const crg_pattern_t *p);
size_t crg_pattern_min_len(const crg_pattern_t *p);
bool crg_pattern_uses_glushkov(const crg_pattern_t *p);
bool crg_pattern_uses_class_lit(const crg_pattern_t *p);
bool crg_pattern_is_multiline(const crg_pattern_t *p);
bool crg_pattern_has_word_or_line(const crg_pattern_t *p);
bool crg_pattern_may_match_nul(const crg_pattern_t *p);
bool crg_pattern_never_matches(const crg_pattern_t *p);

// Allocate/free per-worker scratch (PCRE2 match_data + JIT stack)
crg_pat_scratch_t *crg_pat_scratch_new(const crg_pattern_t *p);
void crg_pat_scratch_free(crg_pat_scratch_t *s);

// Find next match starting at or after offset `from` in buffer [buf, buf+len).
// For single-line patterns, never matches across '\n'.
// For multiline patterns, may span '\n'.
// Returns true and sets *out_span on match; false if no more matches in buffer.
bool crg_pattern_find_next(const crg_pattern_t *p, crg_pat_scratch_t *scratch, const char *buf,
                           size_t len, size_t from, crg_match_span_t *out_span);

// Extended buffer search with CRLF newline semantics and PCRE2_NOTEMPTY_ATSTART control.
bool crg_pattern_find_next_ex(const crg_pattern_t *p, crg_pat_scratch_t *scratch, const char *buf,
                              size_t len, size_t from, bool crlf, bool notempty_atstart,
                              crg_match_span_t *out_span);

// Find next match strictly within a single line [line, line+line_len) starting at `from`.
// Used for -o (only-matching), highlighting all matches on a line, and --replace.
bool crg_pattern_find_in_line(const crg_pattern_t *p, crg_pat_scratch_t *scratch, const char *line,
                              size_t line_len, size_t from, crg_match_span_t *out_span);

// Extended single-line search with CRLF and NOTEMPTY_ATSTART support.
bool crg_pattern_find_in_line_ex(const crg_pattern_t *p, crg_pat_scratch_t *scratch,
                                 const char *line, size_t line_len, size_t from, bool crlf,
                                 bool notempty_atstart, crg_match_span_t *out_span);

// Apply --replace template to a matched line (supports $0, $&, $1..$N, $name, ${name}, $$).
// Appends replaced line into dst (without trailing '\n'). Returns false on OOM.
bool crg_pattern_replace_line(const crg_pattern_t *p, crg_pat_scratch_t *scratch, const char *line,
                              size_t line_len, const char *replacement, size_t repl_len,
                              char **dst_buf, size_t *dst_len, size_t *dst_cap);

// Apply --replace template to a matched line and optionally record replaced match spans.
bool crg_pattern_replace_line_spans(const crg_pattern_t *p, crg_pat_scratch_t *scratch,
                                    const char *line, size_t line_len, const char *replacement,
                                    size_t repl_len, bool crlf, char **dst_buf, size_t *dst_len,
                                    size_t *dst_cap, crg_match_span_t *out_spans, size_t max_spans,
                                    size_t *out_span_count);

// Apply --replace template to a single match span at `match_span` within full `line` (for -o -r).
// Preserves lookarounds, anchors, and capture groups ($1..$N, $name, ${name}) against full buffer.
bool crg_pattern_replace_match(const crg_pattern_t *p, crg_pat_scratch_t *scratch, const char *line,
                               size_t line_len, crg_match_span_t match_span,
                               const char *replacement, size_t repl_len, char **dst_buf,
                               size_t *dst_len, size_t *dst_cap);

bool crg_pattern_replace_match_ex(const crg_pattern_t *p, crg_pat_scratch_t *scratch,
                                  const char *line, size_t line_len, crg_match_span_t match_span,
                                  const char *replacement, size_t repl_len, bool crlf,
                                  char **dst_buf, size_t *dst_len, size_t *dst_cap);
