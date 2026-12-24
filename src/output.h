#pragma once

#include "cli.h"
#include "common.h"
#include <pthread.h>

typedef struct {
    char *data;
    size_t len;
    size_t cap;
} crg_buf_t;

static inline void crg_buf_init(crg_buf_t *b) {
    b->data = nullptr;
    b->len = 0;
    b->cap = 0;
}

static inline void crg_buf_reset(crg_buf_t *b) {
    b->len = 0;
}

static inline void crg_buf_destroy(crg_buf_t *b) {
    free(b->data);
    b->data = nullptr;
    b->len = 0;
    b->cap = 0;
}

bool crg_buf_reserve(crg_buf_t *b, size_t extra);
bool crg_buf_append(crg_buf_t *b, const char *s, size_t n);
bool crg_buf_append_ch(crg_buf_t *b, char c);
bool crg_buf_append_u64(crg_buf_t *b, uint64_t v);
bool crg_buf_append_json_escaped(crg_buf_t *b, const char *s, size_t n);
bool crg_buf_append_base64(crg_buf_t *b, const char *s, size_t n);
void crg_buf_append_path(crg_buf_t *b, const crg_config_t *cfg, const char *path, size_t path_len);

typedef struct {
    const crg_config_t *cfg;
    pthread_mutex_t mu;
    bool printed_any_heading;
    _Atomic uint64_t matched_lines;
    _Atomic uint64_t matched_files;
    _Atomic uint64_t total_matches;
    _Atomic uint64_t searched_files;
    _Atomic uint64_t searched_bytes;
    _Atomic uint64_t bytes_printed;
    _Atomic uint8_t found_any;
    _Atomic uint8_t had_error;
} crg_output_t;

void crg_output_init(crg_output_t *out, const crg_config_t *cfg);
void crg_output_destroy(crg_output_t *out);

// Atomically flush a completed per-file output block to stdout (handles blank line between headings).
void crg_output_flush_file(crg_output_t *out, const char *data, size_t len, bool is_heading_block);

// Flush a non-empty crg_buf_t to stdout and reset its length to 0.
void crg_output_flush_buf(crg_output_t *out, crg_buf_t *b, bool is_heading_block);

// Formatting helpers into a per-worker crg_buf_t
void crg_fmt_file_heading(crg_buf_t *b, const crg_config_t *cfg, const char *path, size_t path_len);
void crg_fmt_match_line(crg_buf_t *b, const crg_config_t *cfg, const char *path, size_t path_len,
                        uint64_t line_no, uint64_t byte_off, const char *line, size_t line_len,
                        const crg_match_span_t *spans, size_t span_count);
void crg_fmt_match_line_col(crg_buf_t *b, const crg_config_t *cfg, const char *path,
                            size_t path_len, uint64_t line_no, uint64_t col_1based,
                            uint64_t byte_off, const char *line, size_t line_len,
                            const crg_match_span_t *spans, size_t span_count,
                            size_t total_span_count);
void crg_fmt_context_line(crg_buf_t *b, const crg_config_t *cfg, const char *path, size_t path_len,
                          uint64_t line_no, uint64_t byte_off, const char *line, size_t line_len);
void crg_fmt_count_line(crg_buf_t *b, const crg_config_t *cfg, const char *path, size_t path_len,
                        uint64_t count);
void crg_fmt_path_line(crg_buf_t *b, const crg_config_t *cfg, const char *path, size_t path_len);
void crg_fmt_json_begin(crg_buf_t *b, const crg_config_t *cfg, const char *path, size_t path_len);
void crg_fmt_json_context(crg_buf_t *b, const crg_config_t *cfg, const char *path, size_t path_len,
                          uint64_t line_no, uint64_t byte_off, const char *raw_line,
                          size_t raw_len);
void crg_fmt_json_match(crg_buf_t *b, const crg_config_t *cfg, const char *path, size_t path_len,
                        uint64_t line_no, uint64_t byte_off, const char *line, size_t line_len,
                        const crg_match_span_t *spans, size_t span_count);
void crg_fmt_json_match_ex(crg_buf_t *b, const crg_config_t *cfg, const char *path, size_t path_len,
                           uint64_t line_no, uint64_t byte_off, const char *raw_line,
                           size_t raw_len, const crg_match_span_t *spans,
                           const char *const *repl_strs, const size_t *repl_lens,
                           size_t span_count);
void crg_fmt_json_end(crg_buf_t *b, const crg_config_t *cfg, const char *path, size_t path_len,
                      uint64_t matched_lines, uint64_t total_matches, uint64_t bytes_searched);
void crg_fmt_json_end_ex(crg_buf_t *b, const crg_config_t *cfg, const char *path, size_t path_len,
                         bool has_binary_offset, uint64_t binary_offset, uint64_t matched_lines,
                         uint64_t total_matches, uint64_t bytes_searched, uint64_t bytes_printed);
void crg_output_print_stats(const crg_output_t *out, double elapsed_sec);
