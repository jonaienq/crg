#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "output.h"

#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/uio.h>
#include <unistd.h>

// Exact ANSI escape codes matching ripgrep defaults
static constexpr char ANSI_PATH[] = "\x1b[35m";
static constexpr size_t ANSI_PATH_LEN = sizeof(ANSI_PATH) - 1;

static constexpr char ANSI_LINE[] = "\x1b[32m";
static constexpr size_t ANSI_LINE_LEN = sizeof(ANSI_LINE) - 1;

static constexpr char ANSI_MATCH[] = "\x1b[1;31m";
static constexpr size_t ANSI_MATCH_LEN = sizeof(ANSI_MATCH) - 1;

static constexpr char ANSI_RESET[] = "\x1b[0m";
static constexpr size_t ANSI_RESET_LEN = sizeof(ANSI_RESET) - 1;

bool crg_buf_reserve(crg_buf_t *b, size_t extra) {
    size_t need = 0;
    if (CRG_UNLIKELY(ckd_add(&need, b->len, extra) || ckd_add(&need, need, (size_t)1))) {
        return false;
    }
    if (CRG_LIKELY(need <= b->cap)) {
        return true;
    }
    size_t ncap = (b->cap == 0) ? 4096 : b->cap;
    while (ncap < need) {
        if (ckd_mul(&ncap, ncap, (size_t)2)) {
            ncap = need;
            break;
        }
    }
    char *ndata = (char *)realloc(b->data, ncap);
    if (CRG_UNLIKELY(ndata == nullptr)) {
        return false;
    }
    b->data = ndata;
    b->cap = ncap;
    return true;
}

bool crg_buf_append(crg_buf_t *b, const char *s, size_t n) {
    if (n == 0) {
        return true;
    }
    if (CRG_UNLIKELY(!crg_buf_reserve(b, n))) {
        return false;
    }
    memcpy(b->data + b->len, s, n);
    b->len += n;
    return true;
}

bool crg_buf_append_ch(crg_buf_t *b, char c) {
    if (CRG_UNLIKELY(!crg_buf_reserve(b, 1))) {
        return false;
    }
    b->data[b->len++] = c;
    return true;
}

bool crg_buf_append_u64(crg_buf_t *b, uint64_t v) {
    static constexpr char DIGITS2[201] =
        "0001020304050607080910111213141516171819"
        "2021222324252627282930313233343536373839"
        "4041424344454647484950515253545556575859"
        "6061626364656667686970717273747576777879"
        "8081828384858687888990919293949596979899";

    char tmp[24];
    char *p = tmp + sizeof(tmp);

    while (v >= 100) {
        uint64_t q = v / 100;
        uint32_t r = (uint32_t)((v - q * 100) * 2);
        v = q;
        *--p = DIGITS2[r + 1];
        *--p = DIGITS2[r];
    }
    if (v >= 10) {
        uint32_t r = (uint32_t)(v * 2);
        *--p = DIGITS2[r + 1];
        *--p = DIGITS2[r];
    } else {
        *--p = (char)('0' + v);
    }

    size_t len = (size_t)((tmp + sizeof(tmp)) - p);
    return crg_buf_append(b, p, len);
}

bool crg_buf_append_json_escaped(crg_buf_t *b, const char *s, size_t n) {
    static constexpr char HEX[16] = {'0', '1', '2', '3', '4', '5', '6', '7',
                                     '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'};

    size_t start = 0;
    for (size_t i = 0; i < n; ++i) {
        unsigned char c = (unsigned char)s[i];
        if (CRG_LIKELY(c >= 0x20 && c != '"' && c != '\\')) {
            continue;
        }
        if (i > start) {
            if (!crg_buf_append(b, s + start, i - start)) {
                return false;
            }
        }
        switch (c) {
        case '"':
            if (!crg_buf_append(b, "\\\"", 2)) {
                return false;
            }
            break;
        case '\\':
            if (!crg_buf_append(b, "\\\\", 2)) {
                return false;
            }
            break;
        case '\b':
            if (!crg_buf_append(b, "\\b", 2)) {
                return false;
            }
            break;
        case '\f':
            if (!crg_buf_append(b, "\\f", 2)) {
                return false;
            }
            break;
        case '\n':
            if (!crg_buf_append(b, "\\n", 2)) {
                return false;
            }
            break;
        case '\r':
            if (!crg_buf_append(b, "\\r", 2)) {
                return false;
            }
            break;
        case '\t':
            if (!crg_buf_append(b, "\\t", 2)) {
                return false;
            }
            break;
        default: {
            char esc[6] = {'\\', 'u', '0', '0', HEX[c >> 4], HEX[c & 0x0Fu]};
            if (!crg_buf_append(b, esc, sizeof(esc))) {
                return false;
            }
            break;
        }
        }
        start = i + 1;
    }
    if (n > start) {
        return crg_buf_append(b, s + start, n - start);
    }
    return true;
}

bool crg_buf_append_base64(crg_buf_t *b, const char *s, size_t n) {
    static constexpr char B64[65] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if (n == 0) {
        return true;
    }
    size_t out_len = ((n + 2) / 3) * 4;
    if (CRG_UNLIKELY(!crg_buf_reserve(b, out_len))) {
        return false;
    }
    const unsigned char *in = (const unsigned char *)s;
    char *dst = b->data + b->len;
    size_t i = 0;
    size_t o = 0;
    while (i + 3 <= n) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) | (uint32_t)in[i + 2];
        dst[o++] = B64[(v >> 18) & 0x3Fu];
        dst[o++] = B64[(v >> 12) & 0x3Fu];
        dst[o++] = B64[(v >> 6) & 0x3Fu];
        dst[o++] = B64[v & 0x3Fu];
        i += 3;
    }
    size_t rem = n - i;
    if (rem == 1) {
        uint32_t v = (uint32_t)in[i] << 16;
        dst[o++] = B64[(v >> 18) & 0x3Fu];
        dst[o++] = B64[(v >> 12) & 0x3Fu];
        dst[o++] = '=';
        dst[o++] = '=';
    } else if (rem == 2) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8);
        dst[o++] = B64[(v >> 18) & 0x3Fu];
        dst[o++] = B64[(v >> 12) & 0x3Fu];
        dst[o++] = B64[(v >> 6) & 0x3Fu];
        dst[o++] = '=';
    }
    b->len += o;
    return true;
}

static bool is_valid_utf8(const char *s, size_t n) {
    const unsigned char *p = (const unsigned char *)s;
    size_t i = 0;
    while (i < n) {
        // Fast ASCII stride
        while (i + 8 <= n) {
            uint64_t w = 0;
            memcpy(&w, p + i, sizeof(w));
            if ((w & 0x8080808080808080ULL) != 0) {
                break;
            }
            i += 8;
        }
        if (i >= n) {
            break;
        }
        unsigned char c = p[i];
        if (c < 0x80u) {
            i++;
        } else if (c >= 0xC2u && c <= 0xDFu) {
            if (i + 1 >= n || (p[i + 1] & 0xC0u) != 0x80u) {
                return false;
            }
            i += 2;
        } else if (c == 0xE0u) {
            if (i + 2 >= n || p[i + 1] < 0xA0u || p[i + 1] > 0xBFu ||
                (p[i + 2] & 0xC0u) != 0x80u) {
                return false;
            }
            i += 3;
        } else if ((c >= 0xE1u && c <= 0xECu) || (c >= 0xEEu && c <= 0xEFu)) {
            if (i + 2 >= n || (p[i + 1] & 0xC0u) != 0x80u || (p[i + 2] & 0xC0u) != 0x80u) {
                return false;
            }
            i += 3;
        } else if (c == 0xEDu) {
            if (i + 2 >= n || p[i + 1] < 0x80u || p[i + 1] > 0x9Fu ||
                (p[i + 2] & 0xC0u) != 0x80u) {
                return false;
            }
            i += 3;
        } else if (c == 0xF0u) {
            if (i + 3 >= n || p[i + 1] < 0x90u || p[i + 1] > 0xBFu ||
                (p[i + 2] & 0xC0u) != 0x80u || (p[i + 3] & 0xC0u) != 0x80u) {
                return false;
            }
            i += 4;
        } else if (c >= 0xF1u && c <= 0xF3u) {
            if (i + 3 >= n || (p[i + 1] & 0xC0u) != 0x80u || (p[i + 2] & 0xC0u) != 0x80u ||
                (p[i + 3] & 0xC0u) != 0x80u) {
                return false;
            }
            i += 4;
        } else if (c == 0xF4u) {
            if (i + 3 >= n || p[i + 1] < 0x80u || p[i + 1] > 0x8Fu ||
                (p[i + 2] & 0xC0u) != 0x80u || (p[i + 3] & 0xC0u) != 0x80u) {
                return false;
            }
            i += 4;
        } else {
            return false;
        }
    }
    return true;
}

static bool write_all_stdout(crg_output_t *out, const char *data, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(STDOUT_FILENO, data + off, len - off);
        if (CRG_LIKELY(n > 0)) {
            off += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0 && errno == EPIPE) {
            return false;
        }
        if (out != nullptr) {
            atomic_store_explicit(&out->had_error, 1, memory_order_relaxed);
        }
        return false;
    }
    return true;
}

void crg_output_init(crg_output_t *out, const crg_config_t *cfg) {
    memset(out, 0, sizeof(*out));
    out->cfg = cfg;
    pthread_mutex_init(&out->mu, nullptr);
    out->printed_any_heading = false;
    atomic_init(&out->matched_lines, 0);
    atomic_init(&out->matched_files, 0);
    atomic_init(&out->total_matches, 0);
    atomic_init(&out->searched_files, 0);
    atomic_init(&out->searched_bytes, 0);
    atomic_init(&out->bytes_printed, 0);
    atomic_init(&out->found_any, 0);
    atomic_init(&out->had_error, 0);
}

void crg_output_destroy(crg_output_t *out) {
    if (out == nullptr) {
        return;
    }
    pthread_mutex_destroy(&out->mu);
}

void crg_output_flush_file(crg_output_t *out, const char *data, size_t len, bool is_heading_block) {
    if (len == 0 || data == nullptr || out == nullptr) {
        return;
    }

    pthread_mutex_lock(&out->mu);

    bool need_blank = is_heading_block && out->printed_any_heading;
    if (is_heading_block) {
        out->printed_any_heading = true;
    }

    if (need_blank) {
        static constexpr char NL = '\n';
        struct iovec iov[2] = {
            {.iov_base = (void *)&NL, .iov_len = 1},
            {.iov_base = (void *)data, .iov_len = len},
        };
        for (;;) {
            ssize_t n = writev(STDOUT_FILENO, iov, 2);
            if (CRG_LIKELY(n == (ssize_t)(1 + len))) {
                break;
            }
            if (n > 0) {
                size_t written = (size_t)n;
                if (written >= 1) {
                    size_t data_off = written - 1;
                    if (data_off < len) {
                        (void)write_all_stdout(out, data + data_off, len - data_off);
                    }
                }
                break;
            }
            if (n < 0 && errno == EINTR) {
                continue;
            }
            if (n < 0 && errno == EPIPE) {
                break;
            }
            atomic_store_explicit(&out->had_error, 1, memory_order_relaxed);
            break;
        }
    } else {
        (void)write_all_stdout(out, data, len);
    }

    pthread_mutex_unlock(&out->mu);
}

void crg_output_flush_buf(crg_output_t *out, crg_buf_t *b, bool is_heading_block) {
    if (b == nullptr || b->len == 0) {
        return;
    }
    crg_output_flush_file(out, b->data, b->len, is_heading_block);
    crg_buf_reset(b);
}

void crg_buf_append_path(crg_buf_t *b, const crg_config_t *cfg, const char *path, size_t path_len) {
    if (path_len == 0 || path == nullptr) {
        return;
    }
    char sep = (cfg != nullptr) ? cfg->path_separator : '\0';
    if (CRG_LIKELY(sep == '\0' || sep == '/')) {
        (void)crg_buf_append(b, path, path_len);
        return;
    }
    if (CRG_UNLIKELY(!crg_buf_reserve(b, path_len))) {
        return;
    }
    char *dst = b->data + b->len;
    for (size_t i = 0; i < path_len; ++i) {
        dst[i] = (path[i] == '/') ? sep : path[i];
    }
    b->len += path_len;
}

#define CRG_APPEND_LIT(b, lit) ((void)crg_buf_append((b), (lit), sizeof(lit) - 1))

static void append_json_data(crg_buf_t *b, const char *s, size_t n) {
    if (is_valid_utf8(s, n)) {
        CRG_APPEND_LIT(b, "{\"text\":\"");
        (void)crg_buf_append_json_escaped(b, s, n);
        CRG_APPEND_LIT(b, "\"}");
    } else {
        CRG_APPEND_LIT(b, "{\"bytes\":\"");
        (void)crg_buf_append_base64(b, s, n);
        CRG_APPEND_LIT(b, "\"}");
    }
}

static void append_json_path_field(crg_buf_t *b, const crg_config_t *cfg, const char *path,
                                   size_t path_len) {
    if (path == nullptr || path_len == 0) {
        CRG_APPEND_LIT(b, "null");
        return;
    }
    char sep = (cfg != nullptr) ? cfg->path_separator : '\0';
    if (CRG_LIKELY(sep == '\0' || sep == '/')) {
        append_json_data(b, path, path_len);
        return;
    }
    char stack_tmp[4096];
    char *tmp = stack_tmp;
    if (path_len > sizeof(stack_tmp)) {
        tmp = (char *)malloc(path_len);
        if (tmp == nullptr) {
            append_json_data(b, path, path_len);
            return;
        }
    }
    for (size_t i = 0; i < path_len; ++i) {
        tmp[i] = (path[i] == '/') ? sep : path[i];
    }
    append_json_data(b, tmp, path_len);
    if (tmp != stack_tmp) {
        free(tmp);
    }
}

static inline size_t leading_ascii_ws(const char *s, size_t len) {
    size_t i = 0;
    while (i < len) {
        unsigned char c = (unsigned char)s[i];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\v' || c == '\f') {
            i++;
        } else {
            break;
        }
    }
    return i;
}

static inline void append_field_match_sep(crg_buf_t *b, const crg_config_t *cfg) {
    if (CRG_LIKELY(cfg->field_match_separator == nullptr)) {
        (void)crg_buf_append_ch(b, ':');
    } else {
        size_t slen = strlen(cfg->field_match_separator);
        if (slen > 0) {
            (void)crg_buf_append(b, cfg->field_match_separator, slen);
        }
    }
}

static inline void append_field_context_sep(crg_buf_t *b, const crg_config_t *cfg) {
    if (CRG_LIKELY(cfg->field_context_separator == nullptr)) {
        (void)crg_buf_append_ch(b, '-');
    } else {
        size_t slen = strlen(cfg->field_context_separator);
        if (slen > 0) {
            (void)crg_buf_append(b, cfg->field_context_separator, slen);
        }
    }
}

static inline void append_line_term(crg_buf_t *b, const crg_config_t *cfg) {
    if (CRG_UNLIKELY(cfg->null_data)) {
        (void)crg_buf_append_ch(b, '\0');
    } else if (CRG_UNLIKELY(cfg->crlf)) {
        (void)crg_buf_append(b, "\r\n", 2);
    } else {
        (void)crg_buf_append_ch(b, '\n');
    }
}

static inline void append_colored_path(crg_buf_t *b, const crg_config_t *cfg, const char *path,
                                       size_t path_len) {
    if (cfg->use_color) {
        (void)crg_buf_append(b, ANSI_PATH, ANSI_PATH_LEN);
        crg_buf_append_path(b, cfg, path, path_len);
        (void)crg_buf_append(b, ANSI_RESET, ANSI_RESET_LEN);
    } else {
        crg_buf_append_path(b, cfg, path, path_len);
    }
}

static inline void append_colored_lineno(crg_buf_t *b, const crg_config_t *cfg, uint64_t line_no) {
    if (cfg->use_color) {
        (void)crg_buf_append(b, ANSI_LINE, ANSI_LINE_LEN);
        (void)crg_buf_append_u64(b, line_no);
        (void)crg_buf_append(b, ANSI_RESET, ANSI_RESET_LEN);
    } else {
        (void)crg_buf_append_u64(b, line_no);
    }
}

static void append_highlighted_slice(crg_buf_t *b, const char *line, size_t start_off,
                                     size_t end_off, const crg_match_span_t *spans,
                                     size_t span_count) {
    size_t pos = start_off;
    for (size_t i = 0; i < span_count; ++i) {
        size_t s = spans[i].start;
        size_t e = spans[i].end;
        if (s >= end_off) {
            break;
        }
        if (e > end_off) {
            e = end_off;
        }
        if (s < pos) {
            s = pos;
        }
        if (e < pos) {
            e = pos;
        }
        if (s > pos) {
            (void)crg_buf_append(b, line + pos, s - pos);
        }
        if (e > s) {
            (void)crg_buf_append(b, ANSI_MATCH, ANSI_MATCH_LEN);
            (void)crg_buf_append(b, line + s, e - s);
            (void)crg_buf_append(b, ANSI_RESET, ANSI_RESET_LEN);
            pos = e;
        } else if (e > pos) {
            pos = e;
        }
    }
    if (pos < end_off) {
        (void)crg_buf_append(b, line + pos, end_off - pos);
    }
}

static size_t utf8_floor_boundary(const char *s, size_t max_len) {
    size_t n = max_len;
    while (n > 0 && (((unsigned char)s[n] & 0xC0u) == 0x80u)) {
        n--;
    }
    return n;
}

static void fmt_match_line_one(crg_buf_t *b, const crg_config_t *cfg, const char *path,
                               size_t path_len, uint64_t line_no, uint64_t byte_off,
                               const char *line, size_t line_len, const crg_match_span_t *spans,
                               size_t span_count, size_t total_span_count, uint64_t col_1based) {
    if (cfg->show_filename && !cfg->heading && path != nullptr && path_len > 0) {
        append_colored_path(b, cfg, path, path_len);
        if (cfg->print0) {
            (void)crg_buf_append_ch(b, '\0');
        } else {
            append_field_match_sep(b, cfg);
        }
    }

    if (cfg->show_line_number) {
        append_colored_lineno(b, cfg, line_no);
        append_field_match_sep(b, cfg);
    }

    if (cfg->show_column) {
        (void)crg_buf_append_u64(b, col_1based);
        append_field_match_sep(b, cfg);
    }

    if (cfg->show_byte_offset) {
        (void)crg_buf_append_u64(b, byte_off);
        append_field_match_sep(b, cfg);
    }

    size_t trim_off = cfg->trim ? leading_ascii_ws(line, line_len) : 0;
    size_t eff_len = line_len - trim_off;

    if (CRG_UNLIKELY(cfg->max_columns > 0 && eff_len > cfg->max_columns)) {
        bool know_matches =
            !cfg->invert_match &&
            (cfg->use_color || cfg->replacement != nullptr || cfg->only_matching || cfg->vimgrep);
        if (!cfg->max_columns_preview) {
            if (know_matches) {
                size_t cnt = (total_span_count > 0) ? total_span_count : span_count;
                CRG_APPEND_LIT(b, "[Omitted long line with ");
                (void)crg_buf_append_u64(b, (uint64_t)cnt);
                if (cnt == 1) {
                    CRG_APPEND_LIT(b, " match]");
                } else {
                    CRG_APPEND_LIT(b, " matches]");
                }
            } else {
                CRG_APPEND_LIT(b, "[Omitted long matching line]");
            }
            append_line_term(b, cfg);
            return;
        }

        size_t trunc_len = utf8_floor_boundary(line + trim_off, (size_t)cfg->max_columns);
        size_t trunc_end = trim_off + trunc_len;

        if (cfg->use_color && spans != nullptr && span_count > 0) {
            append_highlighted_slice(b, line, trim_off, trunc_end, spans, span_count);
        } else if (trunc_len > 0) {
            (void)crg_buf_append(b, line + trim_off, trunc_len);
        }

        if (know_matches) {
            size_t more = 0;
            for (size_t i = 0; i < span_count; ++i) {
                if (spans[i].start >= trunc_end) {
                    more++;
                }
            }
            if (total_span_count > span_count) {
                more += (total_span_count - span_count);
            }
            CRG_APPEND_LIT(b, " [... ");
            (void)crg_buf_append_u64(b, (uint64_t)more);
            if (more == 1) {
                CRG_APPEND_LIT(b, " more match]");
            } else {
                CRG_APPEND_LIT(b, " more matches]");
            }
        } else {
            CRG_APPEND_LIT(b, " [... omitted end of long line]");
        }
        append_line_term(b, cfg);
        return;
    }

    if (cfg->use_color && spans != nullptr && span_count > 0) {
        append_highlighted_slice(b, line, trim_off, line_len, spans, span_count);
    } else if (eff_len > 0) {
        (void)crg_buf_append(b, line + trim_off, eff_len);
    }

    append_line_term(b, cfg);
}

void crg_fmt_file_heading(crg_buf_t *b, const crg_config_t *cfg, const char *path,
                          size_t path_len) {
    append_colored_path(b, cfg, path, path_len);
    (void)crg_buf_append_ch(b, cfg->print0 ? '\0' : '\n');
}

void crg_fmt_match_line_col(crg_buf_t *b, const crg_config_t *cfg, const char *path,
                            size_t path_len, uint64_t line_no, uint64_t col_1based,
                            uint64_t byte_off, const char *line, size_t line_len,
                            const crg_match_span_t *spans, size_t span_count,
                            size_t total_span_count) {
    if (!cfg->null_data) {
        if (line_len > 0 && line[line_len - 1] == '\n') {
            line_len--;
        }
        if (cfg->crlf && line_len > 0 && line[line_len - 1] == '\r') {
            line_len--;
        }
    }
    fmt_match_line_one(b, cfg, path, path_len, line_no, byte_off, line, line_len, spans, span_count,
                       total_span_count, col_1based);
}

void crg_fmt_match_line(crg_buf_t *b, const crg_config_t *cfg, const char *path, size_t path_len,
                        uint64_t line_no, uint64_t byte_off, const char *line, size_t line_len,
                        const crg_match_span_t *spans, size_t span_count) {
    if (!cfg->null_data) {
        if (line_len > 0 && line[line_len - 1] == '\n') {
            line_len--;
        }
        if (cfg->crlf && line_len > 0 && line[line_len - 1] == '\r') {
            line_len--;
        }
    }

    if (cfg->vimgrep && spans != nullptr && span_count > 1) {
        for (size_t i = 0; i < span_count; ++i) {
            uint64_t col = (uint64_t)spans[i].start + 1;
            fmt_match_line_one(b, cfg, path, path_len, line_no, byte_off, line, line_len,
                               &spans[i], 1, 1, col);
        }
        return;
    }

    uint64_t col = (spans != nullptr && span_count > 0) ? ((uint64_t)spans[0].start + 1) : 1;
    fmt_match_line_one(b, cfg, path, path_len, line_no, byte_off, line, line_len, spans, span_count,
                       span_count, col);
}

void crg_fmt_context_line(crg_buf_t *b, const crg_config_t *cfg, const char *path, size_t path_len,
                          uint64_t line_no, uint64_t byte_off, const char *line, size_t line_len) {
    if (!cfg->null_data) {
        if (line_len > 0 && line[line_len - 1] == '\n') {
            line_len--;
        }
        if (cfg->crlf && line_len > 0 && line[line_len - 1] == '\r') {
            line_len--;
        }
    }

    if (cfg->show_filename && !cfg->heading && path != nullptr && path_len > 0) {
        append_colored_path(b, cfg, path, path_len);
        if (cfg->print0) {
            (void)crg_buf_append_ch(b, '\0');
        } else {
            append_field_context_sep(b, cfg);
        }
    }

    if (cfg->show_line_number) {
        append_colored_lineno(b, cfg, line_no);
        append_field_context_sep(b, cfg);
    }

    if (cfg->show_byte_offset) {
        (void)crg_buf_append_u64(b, byte_off);
        append_field_context_sep(b, cfg);
    }

    size_t trim_off = cfg->trim ? leading_ascii_ws(line, line_len) : 0;
    size_t eff_len = line_len - trim_off;

    if (CRG_UNLIKELY(cfg->max_columns > 0 && eff_len > cfg->max_columns)) {
        if (!cfg->max_columns_preview) {
            CRG_APPEND_LIT(b, "[Omitted long context line]");
        } else {
            size_t trunc_len = utf8_floor_boundary(line + trim_off, (size_t)cfg->max_columns);
            if (trunc_len > 0) {
                (void)crg_buf_append(b, line + trim_off, trunc_len);
            }
            CRG_APPEND_LIT(b, " [... omitted end of long line]");
        }
        append_line_term(b, cfg);
        return;
    }

    if (eff_len > 0) {
        (void)crg_buf_append(b, line + trim_off, eff_len);
    }
    append_line_term(b, cfg);
}

void crg_fmt_count_line(crg_buf_t *b, const crg_config_t *cfg, const char *path, size_t path_len,
                        uint64_t count) {
    if (cfg->show_filename && path != nullptr && path_len > 0) {
        append_colored_path(b, cfg, path, path_len);
        if (cfg->print0) {
            (void)crg_buf_append_ch(b, '\0');
        } else {
            append_field_match_sep(b, cfg);
        }
    }
    (void)crg_buf_append_u64(b, count);
    (void)crg_buf_append_ch(b, '\n');
}

void crg_fmt_path_line(crg_buf_t *b, const crg_config_t *cfg, const char *path, size_t path_len) {
    append_colored_path(b, cfg, path, path_len);
    (void)crg_buf_append_ch(b, cfg->print0 ? '\0' : '\n');
}

void crg_fmt_json_begin(crg_buf_t *b, const crg_config_t *cfg, const char *path, size_t path_len) {
    CRG_APPEND_LIT(b, "{\"type\":\"begin\",\"data\":{\"path\":");
    append_json_path_field(b, cfg, path, path_len);
    CRG_APPEND_LIT(b, "}}\n");
}

void crg_fmt_json_context(crg_buf_t *b, const crg_config_t *cfg, const char *path, size_t path_len,
                          uint64_t line_no, uint64_t byte_off, const char *raw_line,
                          size_t raw_len) {
    bool emit_lno = (cfg == nullptr) || !cfg->line_number_set || cfg->show_line_number;
    CRG_APPEND_LIT(b, "{\"type\":\"context\",\"data\":{\"path\":");
    append_json_path_field(b, cfg, path, path_len);
    CRG_APPEND_LIT(b, ",\"lines\":");
    append_json_data(b, raw_line, raw_len);
    CRG_APPEND_LIT(b, ",\"line_number\":");
    if (emit_lno) {
        (void)crg_buf_append_u64(b, line_no);
    } else {
        CRG_APPEND_LIT(b, "null");
    }
    CRG_APPEND_LIT(b, ",\"absolute_offset\":");
    (void)crg_buf_append_u64(b, byte_off);
    CRG_APPEND_LIT(b, ",\"submatches\":[]}}\n");
}

void crg_fmt_json_match_ex(crg_buf_t *b, const crg_config_t *cfg, const char *path, size_t path_len,
                           uint64_t line_no, uint64_t byte_off, const char *raw_line,
                           size_t raw_len, const crg_match_span_t *spans,
                           const char *const *repl_strs, const size_t *repl_lens,
                           size_t span_count) {
    bool emit_lno = (cfg == nullptr) || !cfg->line_number_set || cfg->show_line_number;
    CRG_APPEND_LIT(b, "{\"type\":\"match\",\"data\":{\"path\":");
    append_json_path_field(b, cfg, path, path_len);
    CRG_APPEND_LIT(b, ",\"lines\":");
    append_json_data(b, raw_line, raw_len);
    CRG_APPEND_LIT(b, ",\"line_number\":");
    if (emit_lno) {
        (void)crg_buf_append_u64(b, line_no);
    } else {
        CRG_APPEND_LIT(b, "null");
    }
    CRG_APPEND_LIT(b, ",\"absolute_offset\":");
    (void)crg_buf_append_u64(b, byte_off);
    CRG_APPEND_LIT(b, ",\"submatches\":[");

    for (size_t i = 0; i < span_count; ++i) {
        if (i > 0) {
            (void)crg_buf_append_ch(b, ',');
        }
        size_t s = spans[i].start;
        size_t e = spans[i].end;
        if (s > raw_len) {
            s = raw_len;
        }
        if (e > raw_len) {
            e = raw_len;
        }
        if (e < s) {
            e = s;
        }
        CRG_APPEND_LIT(b, "{\"match\":");
        append_json_data(b, raw_line + s, e - s);
        if (repl_strs != nullptr && repl_lens != nullptr) {
            CRG_APPEND_LIT(b, ",\"replacement\":");
            append_json_data(b, repl_strs[i] != nullptr ? repl_strs[i] : "", repl_lens[i]);
        }
        CRG_APPEND_LIT(b, ",\"start\":");
        (void)crg_buf_append_u64(b, (uint64_t)s);
        CRG_APPEND_LIT(b, ",\"end\":");
        (void)crg_buf_append_u64(b, (uint64_t)e);
        (void)crg_buf_append_ch(b, '}');
    }

    CRG_APPEND_LIT(b, "]}}\n");
}

void crg_fmt_json_match(crg_buf_t *b, const crg_config_t *cfg, const char *path, size_t path_len,
                        uint64_t line_no, uint64_t byte_off, const char *line, size_t line_len,
                        const crg_match_span_t *spans, size_t span_count) {
    crg_fmt_json_match_ex(b, cfg, path, path_len, line_no, byte_off, line, line_len, spans, nullptr,
                          nullptr, span_count);
}

void crg_fmt_json_end_ex(crg_buf_t *b, const crg_config_t *cfg, const char *path, size_t path_len,
                         bool has_binary_offset, uint64_t binary_offset, uint64_t matched_lines,
                         uint64_t total_matches, uint64_t bytes_searched, uint64_t bytes_printed) {
    uint64_t searches_with_match = (matched_lines > 0 || total_matches > 0) ? 1 : 0;
    CRG_APPEND_LIT(b, "{\"type\":\"end\",\"data\":{\"path\":");
    append_json_path_field(b, cfg, path, path_len);
    CRG_APPEND_LIT(b, ",\"binary_offset\":");
    if (has_binary_offset) {
        (void)crg_buf_append_u64(b, binary_offset);
    } else {
        CRG_APPEND_LIT(b, "null");
    }
    CRG_APPEND_LIT(
        b, ",\"stats\":{\"elapsed\":{\"secs\":0,\"nanos\":0,\"human\":\"0.000000s\"},"
           "\"searches\":1,\"searches_with_match\":");
    (void)crg_buf_append_u64(b, searches_with_match);
    CRG_APPEND_LIT(b, ",\"bytes_searched\":");
    (void)crg_buf_append_u64(b, bytes_searched);
    CRG_APPEND_LIT(b, ",\"bytes_printed\":");
    (void)crg_buf_append_u64(b, bytes_printed);
    CRG_APPEND_LIT(b, ",\"matched_lines\":");
    (void)crg_buf_append_u64(b, matched_lines);
    CRG_APPEND_LIT(b, ",\"matches\":");
    (void)crg_buf_append_u64(b, total_matches);
    CRG_APPEND_LIT(b, "}}}\n");
}

void crg_fmt_json_end(crg_buf_t *b, const crg_config_t *cfg, const char *path, size_t path_len,
                      uint64_t matched_lines, uint64_t total_matches, uint64_t bytes_searched) {
    crg_fmt_json_end_ex(b, cfg, path, path_len, false, 0, matched_lines, total_matches,
                        bytes_searched, (uint64_t)b->len);
}

void crg_output_print_stats(const crg_output_t *out, double elapsed_sec) {
    if (out == nullptr) {
        return;
    }
    if (elapsed_sec < 0.0 || !isfinite(elapsed_sec)) {
        elapsed_sec = 0.0;
    }

    uint64_t matched_lines = atomic_load_explicit(&out->matched_lines, memory_order_relaxed);
    uint64_t matched_files = atomic_load_explicit(&out->matched_files, memory_order_relaxed);
    uint64_t total_matches = atomic_load_explicit(&out->total_matches, memory_order_relaxed);
    uint64_t searched_files = atomic_load_explicit(&out->searched_files, memory_order_relaxed);
    uint64_t searched_bytes = atomic_load_explicit(&out->searched_bytes, memory_order_relaxed);
    uint64_t bytes_printed = atomic_load_explicit(&out->bytes_printed, memory_order_relaxed);

    char buf[768];
    int n = 0;

    if (out->cfg != nullptr && out->cfg->json_output) {
        uint64_t secs = (uint64_t)elapsed_sec;
        uint64_t nanos = (uint64_t)((elapsed_sec - (double)secs) * 1e9);
        if (nanos >= 1000000000ULL) {
            nanos = 999999999ULL;
        }
        n = snprintf(
            buf, sizeof(buf),
            "{\"type\":\"summary\",\"data\":{\"elapsed_total\":{\"secs\":%llu,\"nanos\":%llu,"
            "\"human\":\"%.6fs\"},\"stats\":{\"elapsed\":{\"secs\":%llu,\"nanos\":%llu,"
            "\"human\":\"%.6fs\"},\"searches\":%llu,\"searches_with_match\":%llu,"
            "\"bytes_searched\":%llu,\"bytes_printed\":%llu,\"matched_lines\":%llu,"
            "\"matches\":%llu}}}\n",
            (unsigned long long)secs, (unsigned long long)nanos, elapsed_sec,
            (unsigned long long)secs, (unsigned long long)nanos, elapsed_sec,
            (unsigned long long)searched_files, (unsigned long long)matched_files,
            (unsigned long long)searched_bytes, (unsigned long long)bytes_printed,
            (unsigned long long)matched_lines, (unsigned long long)total_matches);
    } else {
        const char *lead =
            (out->printed_any_heading || matched_files > 0 || total_matches > 0) ? "\n" : "";
        n = snprintf(buf, sizeof(buf),
                     "%s%llu matches\n"
                     "%llu matched lines\n"
                     "%llu files contained matches\n"
                     "%llu files searched\n"
                     "%llu bytes searched\n"
                     "%.6f seconds\n",
                     lead, (unsigned long long)total_matches, (unsigned long long)matched_lines,
                     (unsigned long long)matched_files, (unsigned long long)searched_files,
                     (unsigned long long)searched_bytes, elapsed_sec);
    }

    if (n > 0) {
        size_t to_write = ((size_t)n < sizeof(buf)) ? (size_t)n : (sizeof(buf) - 1);
        (void)write_all_stdout(nullptr, buf, to_write);
    }
}
