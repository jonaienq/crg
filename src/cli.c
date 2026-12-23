#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "cli.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static bool g_ignore_file_ci = false;

extern bool crg_cli_ignore_file_ci(void);
bool crg_cli_ignore_file_ci(void) {
    return g_ignore_file_ci;
}

static char *crg_strdup_checked(const char *s, size_t len) {
    char *copy = (char *)malloc(len + 1);
    if (CRG_UNLIKELY(copy == nullptr)) {
        return nullptr;
    }
    if (len > 0) {
        memcpy(copy, s, len);
    }
    copy[len] = '\0';
    return copy;
}

static bool push_str_grow(char ***arr, size_t *count, size_t *cap, const char *s, size_t len) {
    if (*count >= *cap) {
        size_t ncap = (*cap == 0) ? 8 : (*cap * 2);
        char **narr = (char **)realloc(*arr, ncap * sizeof(char *));
        if (CRG_UNLIKELY(narr == nullptr)) {
            return false;
        }
        *arr = narr;
        *cap = ncap;
    }
    char *dup = crg_strdup_checked(s, len);
    if (CRG_UNLIKELY(dup == nullptr)) {
        return false;
    }
    (*arr)[(*count)++] = dup;
    return true;
}

static bool push_str_simple(char ***arr, size_t *count, const char *s) {
    size_t n = *count + 1;
    char **narr = (char **)realloc(*arr, n * sizeof(char *));
    if (CRG_UNLIKELY(narr == nullptr)) {
        return false;
    }
    char *dup = crg_strdup_checked(s, strlen(s));
    if (CRG_UNLIKELY(dup == nullptr)) {
        *arr = narr;
        return false;
    }
    narr[*count] = dup;
    *arr = narr;
    *count = n;
    return true;
}

static bool push_glob(crg_config_t *cfg, const char *pat, bool ci) {
    size_t n = cfg->glob_count + 1;
    crg_glob_arg_t *narr = (crg_glob_arg_t *)realloc(cfg->globs, n * sizeof(crg_glob_arg_t));
    if (CRG_UNLIKELY(narr == nullptr)) {
        return false;
    }
    char *dup = crg_strdup_checked(pat, strlen(pat));
    if (CRG_UNLIKELY(dup == nullptr)) {
        cfg->globs = narr;
        return false;
    }
    narr[cfg->glob_count].pattern = dup;
    narr[cfg->glob_count].case_insensitive = ci;
    cfg->globs = narr;
    cfg->glob_count = n;
    return true;
}

static bool push_type_op(crg_config_t *cfg, const char *spec, bool is_clear) {
    size_t n = cfg->type_op_count + 1;
    crg_type_op_t *narr = (crg_type_op_t *)realloc(cfg->type_ops, n * sizeof(crg_type_op_t));
    if (CRG_UNLIKELY(narr == nullptr)) {
        return false;
    }
    char *dup = crg_strdup_checked(spec, strlen(spec));
    if (CRG_UNLIKELY(dup == nullptr)) {
        cfg->type_ops = narr;
        return false;
    }
    narr[cfg->type_op_count].spec = dup;
    narr[cfg->type_op_count].is_clear = is_clear;
    cfg->type_ops = narr;
    cfg->type_op_count = n;
    return true;
}

static bool is_stdin_readable(void) {
    if (isatty(STDIN_FILENO) != 0) {
        return false;
    }
    struct stat st;
    if (fstat(STDIN_FILENO, &st) != 0) {
        return false;
    }
    return S_ISFIFO(st.st_mode) || S_ISREG(st.st_mode) || S_ISSOCK(st.st_mode);
}

static bool parse_u64_strict(const char *s, uint64_t *out) {
    if (s == nullptr || s[0] == '\0') {
        return false;
    }
    uint64_t val = 0;
    for (const char *p = s; *p != '\0'; ++p) {
        if (*p < '0' || *p > '9') {
            return false;
        }
        uint64_t d = (uint64_t)(*p - '0');
        if (ckd_mul(&val, val, (uint64_t)10) || ckd_add(&val, val, d)) {
            return false;
        }
    }
    *out = val;
    return true;
}

static bool parse_u32_strict(const char *s, uint32_t *out) {
    uint64_t v = 0;
    if (!parse_u64_strict(s, &v) || v > UINT32_MAX) {
        return false;
    }
    *out = (uint32_t)v;
    return true;
}

static int hex_digit_val(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }
    return -1;
}

static char *crg_unescape_str(const char *s) {
    size_t slen = strlen(s);
    char *out = (char *)malloc(slen + 1);
    if (CRG_UNLIKELY(out == nullptr)) {
        return nullptr;
    }
    size_t w = 0;
    for (size_t i = 0; i < slen; ++i) {
        if (s[i] == '\\' && i + 1 < slen) {
            char next = s[i + 1];
            if (next == 'n') {
                out[w++] = '\n';
                i++;
                continue;
            }
            if (next == 'r') {
                out[w++] = '\r';
                i++;
                continue;
            }
            if (next == 't') {
                out[w++] = '\t';
                i++;
                continue;
            }
            if (next == '\\') {
                out[w++] = '\\';
                i++;
                continue;
            }
            if (next == 'x' && i + 3 < slen) {
                int hi = hex_digit_val(s[i + 2]);
                int lo = hex_digit_val(s[i + 3]);
                if (hi >= 0 && lo >= 0) {
                    out[w++] = (char)((hi << 4) | lo);
                    i += 3;
                    continue;
                }
            }
        }
        out[w++] = s[i];
    }
    out[w] = '\0';
    return out;
}

static bool validate_cli_glob(const char *pat) {
    if (pat == nullptr) {
        return true;
    }
    size_t len = strlen(pat);
    size_t i = (len > 0 && pat[0] == '!') ? 1u : 0u;
    int brace_depth = 0;
    while (i < len) {
        char c = pat[i];
        if (c == '\\') {
            i += (i + 1 < len) ? 2u : 1u;
            continue;
        }
        if (c == '[') {
            size_t j = i + 1;
            if (j < len && (pat[j] == '!' || pat[j] == '^')) {
                j++;
            }
            bool first = true;
            bool closed = false;
            while (j < len) {
                if (pat[j] == ']' && !first) {
                    closed = true;
                    i = j + 1;
                    break;
                }
                first = false;
                if (pat[j] == '\\' && j + 1 < len) {
                    j += 2;
                } else {
                    j++;
                }
            }
            if (!closed) {
                fprintf(stderr,
                        "rg: error parsing glob '%s': unclosed character class; missing ']'\n",
                        pat);
                return false;
            }
            continue;
        }
        if (c == '{') {
            brace_depth++;
        } else if (c == '}') {
            if (brace_depth > 0) {
                brace_depth--;
            } else {
                fprintf(stderr,
                        "rg: error parsing glob '%s': unopened alternate group; missing '{'\n",
                        pat);
                return false;
            }
        }
        i++;
    }
    if (brace_depth > 0) {
        fprintf(stderr, "rg: error parsing glob '%s': unclosed alternate group; missing '}'\n",
                pat);
        return false;
    }
    return true;
}

static bool str_eq_ci_n(const char *s, size_t len, const char *lit) {
    size_t llen = strlen(lit);
    if (len != llen) {
        return false;
    }
    for (size_t i = 0; i < len; ++i) {
        if (crg_ascii_tolower((unsigned char)s[i]) != crg_ascii_tolower((unsigned char)lit[i])) {
            return false;
        }
    }
    return true;
}

static bool parse_u8_part(const char *s, size_t len) {
    if (len == 0 || len > 3) {
        return false;
    }
    uint32_t v = 0;
    for (size_t i = 0; i < len; ++i) {
        if (s[i] < '0' || s[i] > '9') {
            return false;
        }
        v = v * 10u + (uint32_t)(s[i] - '0');
    }
    return v <= 255u;
}

static bool is_valid_color_val(const char *val) {
    size_t vlen = strlen(val);
    if (vlen == 0) {
        return false;
    }
    if (str_eq_ci_n(val, vlen, "black") || str_eq_ci_n(val, vlen, "blue") ||
        str_eq_ci_n(val, vlen, "green") || str_eq_ci_n(val, vlen, "red") ||
        str_eq_ci_n(val, vlen, "cyan") || str_eq_ci_n(val, vlen, "magenta") ||
        str_eq_ci_n(val, vlen, "yellow") || str_eq_ci_n(val, vlen, "white") ||
        str_eq_ci_n(val, vlen, "none")) {
        return true;
    }
    if (parse_u8_part(val, vlen)) {
        return true;
    }
    if (vlen == 8 && val[0] == '0' && (val[1] == 'x' || val[1] == 'X')) {
        for (size_t i = 2; i < 8; ++i) {
            if (hex_digit_val(val[i]) < 0) {
                return false;
            }
        }
        return true;
    }
    const char *c1 = strchr(val, ',');
    if (c1 != nullptr) {
        const char *c2 = strchr(c1 + 1, ',');
        if (c2 != nullptr && strchr(c2 + 1, ',') == nullptr) {
            return parse_u8_part(val, (size_t)(c1 - val)) &&
                   parse_u8_part(c1 + 1, (size_t)(c2 - (c1 + 1))) &&
                   parse_u8_part(c2 + 1, strlen(c2 + 1));
        }
    }
    return false;
}

static bool validate_colors_spec(const char *spec) {
    if (spec == nullptr || spec[0] == '\0') {
        fprintf(stderr,
                "rg: error parsing flag --colors: unrecognized color spec format ''\n");
        return false;
    }
    const char *c1 = strchr(spec, ':');
    if (c1 == nullptr) {
        fprintf(stderr,
                "rg: error parsing flag --colors: invalid color spec '%s'\n", spec);
        return false;
    }
    size_t tlen = (size_t)(c1 - spec);
    if (!(str_eq_ci_n(spec, tlen, "path") || str_eq_ci_n(spec, tlen, "line") ||
          str_eq_ci_n(spec, tlen, "column") || str_eq_ci_n(spec, tlen, "match") ||
          str_eq_ci_n(spec, tlen, "highlight"))) {
        fprintf(stderr,
                "rg: error parsing flag --colors: unrecognized output type '%.*s'. Choose from: "
                "path, line, column, match, highlight.\n",
                (int)tlen, spec);
        return false;
    }
    const char *rest = c1 + 1;
    const char *c2 = strchr(rest, ':');
    if (c2 == nullptr) {
        if (str_eq_ci_n(rest, strlen(rest), "none")) {
            return true;
        }
        fprintf(stderr,
                "rg: error parsing flag --colors: unrecognized spec type '%s'. Choose from: fg, "
                "bg, style, none.\n",
                rest);
        return false;
    }
    size_t alen = (size_t)(c2 - rest);
    const char *val = c2 + 1;
    if (str_eq_ci_n(rest, alen, "style")) {
        size_t vlen = strlen(val);
        if (str_eq_ci_n(val, vlen, "nobold") || str_eq_ci_n(val, vlen, "bold") ||
            str_eq_ci_n(val, vlen, "nointense") || str_eq_ci_n(val, vlen, "intense") ||
            str_eq_ci_n(val, vlen, "nounderline") || str_eq_ci_n(val, vlen, "underline") ||
            str_eq_ci_n(val, vlen, "noitalic") || str_eq_ci_n(val, vlen, "italic")) {
            return true;
        }
        fprintf(stderr,
                "rg: error parsing flag --colors: unrecognized style attribute '%s'. Choose from: "
                "nobold, bold, nointense, intense, nounderline, underline, noitalic, italic.\n",
                val);
        return false;
    }
    if (str_eq_ci_n(rest, alen, "fg") || str_eq_ci_n(rest, alen, "bg")) {
        if (is_valid_color_val(val)) {
            return true;
        }
        fprintf(stderr,
                "rg: error parsing flag --colors: unrecognized color name '%s'. Choose from: "
                "black, blue, green, red, cyan, magenta, yellow, white\n",
                val);
        return false;
    }
    fprintf(stderr,
            "rg: error parsing flag --colors: unrecognized spec type '%.*s'. Choose from: fg, bg, "
            "style, none.\n",
            (int)alen, rest);
    return false;
}

static bool parse_sort_mode(const char *val, crg_sort_mode_t *mode_out) {
    if (strcmp(val, "none") == 0) {
        *mode_out = CRG_SORT_NONE;
        return true;
    }
    if (strcmp(val, "path") == 0) {
        *mode_out = CRG_SORT_PATH;
        return true;
    }
    if (strcmp(val, "modified") == 0) {
        *mode_out = CRG_SORT_MODIFIED;
        return true;
    }
    if (strcmp(val, "accessed") == 0) {
        *mode_out = CRG_SORT_ACCESSED;
        return true;
    }
    if (strcmp(val, "created") == 0) {
        *mode_out = CRG_SORT_CREATED;
        return true;
    }
    return false;
}

static bool parse_filesize(const char *s, uint64_t *out) {
    if (s == nullptr || s[0] == '\0') {
        return false;
    }
    const char *p = s;
    if (*p < '0' || *p > '9') {
        return false;
    }
    uint64_t num = 0;
    while (*p >= '0' && *p <= '9') {
        uint64_t d = (uint64_t)(*p - '0');
        if (ckd_mul(&num, num, (uint64_t)10) || ckd_add(&num, num, d)) {
            return false;
        }
        p++;
    }

    uint64_t mult = 1;
    if (*p == '\0') {
        mult = 1;
    } else if (p[0] == 'K' && p[1] == '\0') {
        mult = 1024ULL;
    } else if (p[0] == 'M' && p[1] == '\0') {
        mult = 1024ULL * 1024ULL;
    } else if (p[0] == 'G' && p[1] == '\0') {
        mult = 1024ULL * 1024ULL * 1024ULL;
    } else {
        return false;
    }

    uint64_t res = 0;
    if (ckd_mul(&res, num, mult)) {
        return false;
    }
    *out = res;
    return true;
}

static bool load_patterns_from_file(crg_config_t *cfg, const char *path, bool *consumed_stdin) {
    FILE *fp = nullptr;
    bool is_stdin = (strcmp(path, "-") == 0);
    if (is_stdin) {
        fp = stdin;
        *consumed_stdin = true;
    } else {
        fp = fopen(path, "rb");
        if (fp == nullptr) {
            fprintf(stderr, "crg: %s: %s\n", path, strerror(errno));
            return false;
        }
    }

    char *line = nullptr;
    size_t cap = 0;
    ssize_t nread = 0;
    bool ok = true;

    while ((nread = getline(&line, &cap, fp)) >= 0) {
        size_t len = (size_t)nread;
        if (len > 0 && line[len - 1] == '\n') {
            len--;
        }
        if (len > 0 && line[len - 1] == '\r') {
            len--;
        }
        if (!push_str_grow(&cfg->patterns, &cfg->pattern_count, &cfg->pattern_cap, line, len)) {
            fprintf(stderr, "crg: out of memory reading pattern file '%s'\n", path);
            ok = false;
            break;
        }
    }

    if (ok && ferror(fp)) {
        fprintf(stderr, "crg: error reading '%s': %s\n", path, strerror(errno));
        ok = false;
    }

    free(line);
    if (!is_stdin) {
        fclose(fp);
    }
    return ok;
}

static bool split_long_opt(const char *arg, const char *name, const char **val_out, int *idx,
                           int argc, char **argv, bool *missing_val) {
    size_t nlen = strlen(name);
    if (strncmp(arg, name, nlen) != 0) {
        return false;
    }
    if (arg[nlen] == '=') {
        *val_out = arg + nlen + 1;
        return true;
    }
    if (arg[nlen] == '\0') {
        if (*idx + 1 >= argc) {
            *missing_val = true;
            return true;
        }
        *val_out = argv[++(*idx)];
        return true;
    }
    return false;
}

void crg_config_destroy(crg_config_t *cfg) {
    if (cfg == nullptr) {
        return;
    }
    for (size_t i = 0; i < cfg->pattern_count; ++i) {
        free(cfg->patterns[i]);
    }
    free(cfg->patterns);

    for (size_t i = 0; i < cfg->path_count; ++i) {
        free(cfg->paths[i]);
    }
    free(cfg->paths);

    for (size_t i = 0; i < cfg->ignore_file_count; ++i) {
        free(cfg->ignore_files[i]);
    }
    free(cfg->ignore_files);

    for (size_t i = 0; i < cfg->glob_count; ++i) {
        free(cfg->globs[i].pattern);
    }
    free(cfg->globs);

    for (size_t i = 0; i < cfg->type_count; ++i) {
        free(cfg->types[i]);
    }
    free(cfg->types);

    for (size_t i = 0; i < cfg->type_not_count; ++i) {
        free(cfg->types_not[i]);
    }
    free(cfg->types_not);

    for (size_t i = 0; i < cfg->type_op_count; ++i) {
        free(cfg->type_ops[i].spec);
    }
    free(cfg->type_ops);

    free(cfg->replacement);
    free(cfg->context_separator);
    free(cfg->field_match_separator);
    free(cfg->field_context_separator);
    memset(cfg, 0, sizeof(*cfg));
    g_ignore_file_ci = false;
}

void crg_cli_print_version(void) {
    printf("crg %s\n", CRG_VERSION);
}

void crg_cli_print_help(void) {
    fputs(
        "crg " CRG_VERSION " - ultra-fast ripgrep-compatible regex search tool in C23\n"
        "\n"
        "USAGE:\n"
        "    crg [OPTIONS] PATTERN [PATH ...]\n"
        "    crg [OPTIONS] -e PATTERN ... [PATH ...]\n"
        "    crg [OPTIONS] -f PATTERNFILE ... [PATH ...]\n"
        "    crg [OPTIONS] --files [PATH ...]\n"
        "    crg [OPTIONS] --type-list\n"
        "\n"
        "INPUT & PATTERN OPTIONS:\n"
        "    -e, --regexp <PATTERN>       A pattern to search for (repeatable)\n"
        "    -f, --file <FILE>            Search for patterns from FILE, one per line ('-' for stdin)\n"
        "    -i, --ignore-case            Case-insensitive search\n"
        "    -s, --case-sensitive         Case-sensitive search (default)\n"
        "    -S, --smart-case             Case-insensitive if pattern is all lowercase\n"
        "    -F, --fixed-strings          Treat patterns as literal strings\n"
        "    -w, --word-regexp            Only show matches surrounded by word boundaries\n"
        "    -x, --line-regexp            Only show matches matching an entire line\n"
        "    -v, --invert-match           Invert matching: show lines that do not match\n"
        "    -U, --multiline              Enable matching across multiple lines\n"
        "        --multiline-dotall       Allow '.' to match '\\n' when -U is enabled\n"
        "    -P, --pcre2                  Force PCRE2 regex engine\n"
        "\n"
        "FILTERING & TRAVERSAL OPTIONS:\n"
        "    -., --hidden                 Search hidden files and directories\n"
        "        --no-ignore              Do not respect ignore files\n"
        "        --no-ignore-vcs          Do not respect VCS ignore files (.gitignore, global)\n"
        "        --no-ignore-parent       Do not respect ignore files in parent directories\n"
        "        --no-require-git         Respect .gitignore even outside a git repository\n"
        "        --ignore-file <PATH>     Additional gitignore-format ignore file (repeatable)\n"
        "    -u, --unrestricted           Reduce filtering (-u: no-ignore, -uu: +hidden, -uuu: +binary)\n"
        "    -L, --follow                 Follow symbolic links\n"
        "    -d, --max-depth <NUM>        Descend at most NUM directories deep\n"
        "        --max-filesize <SIZE>    Ignore files larger than SIZE (K/M/G/KB/MB/GB/KiB/MiB/GiB)\n"
        "        --one-file-system        Do not cross filesystem boundaries\n"
        "    -g, --glob <GLOB>            Include or exclude files/dirs matching GLOB ('!' excludes)\n"
        "        --iglob <GLOB>           Case-insensitive --glob\n"
        "    -t, --type <TYPE>            Only search files matching TYPE (repeatable)\n"
        "    -T, --type-not <TYPE>        Do not search files matching TYPE (repeatable)\n"
        "        --type-add <SPEC>        Add a new glob for a file type (NAME:GLOB)\n"
        "        --type-list              Show all supported file types and exit\n"
        "\n"
        "CONTENT & PERFORMANCE OPTIONS:\n"
        "    -a, --text                   Search binary files as if they were text\n"
        "        --binary                 Search binary files, stopping on match\n"
        "        --mmap                   Prefer memory-mapped I/O when possible\n"
        "        --no-mmap                Never use memory-mapped I/O\n"
        "    -j, --threads <NUM>          Number of worker threads (0 = auto)\n"
        "\n",
        stdout);
    fputs(
        "OUTPUT OPTIONS:\n"
        "    -n, --line-number            Show 1-based line numbers\n"
        "    -N, --no-line-number         Suppress line numbers\n"
        "    -H, --with-filename          Print file path prefix for each match\n"
        "    -I, --no-filename            Never print file path prefix\n"
        "        --heading                Print file path above matches from that file\n"
        "        --no-heading             Print file path on each matching line\n"
        "        --column                 Show 1-based column number of first match\n"
        "    -b, --byte-offset            Show 0-based byte offset of each matching line\n"
        "    -c, --count                  Only show count of matching lines per file\n"
        "        --count-matches          Only show count of individual matches per file\n"
        "    -l, --files-with-matches     Only print paths with at least one match\n"
        "        --files-without-match    Only print paths with zero matches\n"
        "        --files                  Print each file that would be searched and exit\n"
        "    -o, --only-matching          Print only matched parts of a matching line\n"
        "    -r, --replace <TEXT>         Replace matches with TEXT ($0/$&/$1..$9/$$)\n"
        "    -A, --after-context <NUM>    Show NUM lines after each match\n"
        "    -B, --before-context <NUM>   Show NUM lines before each match\n"
        "    -C, --context <NUM>          Show NUM lines before and after each match\n"
        "    -m, --max-count <NUM>        Limit matches per file to NUM\n"
        "    -q, --quiet                  Do not print anything; exit 0 on first match\n"
        "    -0, --null                   Use NUL byte after file paths\n"
        "        --vimgrep                Show results with line and column for every match\n"
        "        --json                   Print results in JSON Lines format\n"
        "        --stats                  Print aggregate search statistics\n"
        "        --passthru               Print both matching and non-matching lines\n"
        "        --sort <path|none>       Sort results (path or none)\n"
        "        --color <WHEN>           Controls color output: auto, always, never\n"
        "        --no-messages            Suppress error messages\n"
        "    -h, --help                   Print this help message\n"
        "    -V, --version                Print version information\n",
        stdout);
}

int crg_cli_parse(int argc, char **argv, crg_config_t *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    g_ignore_file_ci = false;
    cfg->case_mode = CRG_CASE_SENSITIVE;
    cfg->max_depth = UINT32_MAX;
    cfg->binary_mode = CRG_BINARY_AUTO;
    cfg->mmap_mode = CRG_MMAP_AUTO;
    cfg->color_mode = CRG_COLOR_AUTO;
    cfg->show_errors = true;

    bool explicit_pat_opt = false;
    bool binary_explicit_text = false;
    bool consumed_stdin_for_pats = false;
    uint32_t unrestricted_count = 0;

    bool has_before_ctx = false;
    uint32_t before_ctx_val = 0;
    bool has_after_ctx = false;
    uint32_t after_ctx_val = 0;
    bool has_both_ctx = false;
    uint32_t both_ctx_val = 0;

    char **pos_args = nullptr;
    size_t pos_count = 0;
    size_t pos_cap = 0;
    bool end_of_opts = false;

    for (int i = 1; i < argc; ++i) {
        const char *arg = argv[i];
        if (end_of_opts || arg[0] != '-' || arg[1] == '\0') {
            if (!push_str_grow(&pos_args, &pos_count, &pos_cap, arg, strlen(arg))) {
                fprintf(stderr, "crg: out of memory\n");
                goto fail;
            }
            continue;
        }

        if (arg[1] == '-') {
            if (arg[2] == '\0') {
                end_of_opts = true;
                continue;
            }

            // Long options without value
            if (strcmp(arg, "--help") == 0) {
                cfg->show_help = true;
                continue;
            }
            if (strcmp(arg, "--version") == 0) {
                cfg->show_version = true;
                continue;
            }
            if (strcmp(arg, "--ignore-case") == 0) {
                cfg->case_mode = CRG_CASE_INSENSITIVE;
                continue;
            }
            if (strcmp(arg, "--case-sensitive") == 0) {
                cfg->case_mode = CRG_CASE_SENSITIVE;
                continue;
            }
            if (strcmp(arg, "--smart-case") == 0) {
                cfg->case_mode = CRG_CASE_SMART;
                continue;
            }
            if (strcmp(arg, "--fixed-strings") == 0) {
                cfg->fixed_strings = true;
                continue;
            }
            if (strcmp(arg, "--no-fixed-strings") == 0) {
                cfg->fixed_strings = false;
                continue;
            }
            if (strcmp(arg, "--word-regexp") == 0) {
                cfg->word_regexp = true;
                continue;
            }
            if (strcmp(arg, "--line-regexp") == 0) {
                cfg->line_regexp = true;
                continue;
            }
            if (strcmp(arg, "--invert-match") == 0) {
                cfg->invert_match = true;
                continue;
            }
            if (strcmp(arg, "--multiline") == 0) {
                cfg->multiline = true;
                continue;
            }
            if (strcmp(arg, "--no-multiline") == 0) {
                cfg->multiline = false;
                continue;
            }
            if (strcmp(arg, "--multiline-dotall") == 0) {
                cfg->multiline_dotall = true;
                continue;
            }
            if (strcmp(arg, "--no-multiline-dotall") == 0) {
                cfg->multiline_dotall = false;
                continue;
            }
            if (strcmp(arg, "--pcre2") == 0) {
                cfg->force_pcre2 = true;
                continue;
            }
            if (strcmp(arg, "--no-pcre2") == 0) {
                cfg->force_pcre2 = false;
                continue;
            }
            if (strcmp(arg, "--no-unicode") == 0 || strcmp(arg, "--no-pcre2-unicode") == 0) {
                cfg->no_unicode = true;
                continue;
            }
            if (strcmp(arg, "--unicode") == 0 || strcmp(arg, "--pcre2-unicode") == 0) {
                cfg->no_unicode = false;
                continue;
            }
            if (strcmp(arg, "--auto-hybrid-regex") == 0 ||
                strcmp(arg, "--no-auto-hybrid-regex") == 0) {
                continue;
            }
            if (strcmp(arg, "--no-config") == 0) {
                continue;
            }
            if (strcmp(arg, "--hidden") == 0) {
                cfg->hidden = true;
                continue;
            }
            if (strcmp(arg, "--no-hidden") == 0) {
                cfg->hidden = false;
                continue;
            }
            if (strcmp(arg, "--no-ignore") == 0) {
                cfg->no_ignore = true;
                continue;
            }
            if (strcmp(arg, "--ignore") == 0) {
                cfg->no_ignore = false;
                continue;
            }
            if (strcmp(arg, "--no-ignore-dot") == 0) {
                cfg->no_ignore_dot = true;
                continue;
            }
            if (strcmp(arg, "--ignore-dot") == 0) {
                cfg->no_ignore_dot = false;
                continue;
            }
            if (strcmp(arg, "--no-ignore-vcs") == 0) {
                cfg->no_ignore_vcs = true;
                continue;
            }
            if (strcmp(arg, "--ignore-vcs") == 0) {
                cfg->no_ignore_vcs = false;
                continue;
            }
            if (strcmp(arg, "--no-ignore-global") == 0) {
                cfg->no_ignore_global = true;
                continue;
            }
            if (strcmp(arg, "--ignore-global") == 0) {
                cfg->no_ignore_global = false;
                continue;
            }
            if (strcmp(arg, "--no-ignore-exclude") == 0) {
                cfg->no_ignore_exclude = true;
                continue;
            }
            if (strcmp(arg, "--ignore-exclude") == 0) {
                cfg->no_ignore_exclude = false;
                continue;
            }
            if (strcmp(arg, "--no-ignore-files") == 0) {
                cfg->no_ignore_files = true;
                continue;
            }
            if (strcmp(arg, "--ignore-files") == 0) {
                cfg->no_ignore_files = false;
                continue;
            }
            if (strcmp(arg, "--no-ignore-parent") == 0) {
                cfg->no_ignore_parent = true;
                continue;
            }
            if (strcmp(arg, "--ignore-parent") == 0) {
                cfg->no_ignore_parent = false;
                continue;
            }
            if (strcmp(arg, "--no-require-git") == 0) {
                cfg->no_require_git = true;
                continue;
            }
            if (strcmp(arg, "--require-git") == 0) {
                cfg->no_require_git = false;
                continue;
            }
            if (strcmp(arg, "--glob-case-insensitive") == 0) {
                cfg->glob_case_insensitive = true;
                continue;
            }
            if (strcmp(arg, "--no-glob-case-insensitive") == 0) {
                cfg->glob_case_insensitive = false;
                continue;
            }
            if (strcmp(arg, "--ignore-file-case-insensitive") == 0) {
                g_ignore_file_ci = true;
                continue;
            }
            if (strcmp(arg, "--no-ignore-file-case-insensitive") == 0) {
                g_ignore_file_ci = false;
                continue;
            }
            if (strcmp(arg, "--crlf") == 0) {
                cfg->crlf = true;
                continue;
            }
            if (strcmp(arg, "--no-crlf") == 0) {
                cfg->crlf = false;
                continue;
            }
            if (strcmp(arg, "--null-data") == 0) {
                cfg->null_data = true;
                continue;
            }
            if (strcmp(arg, "--no-null-data") == 0) {
                cfg->null_data = false;
                continue;
            }
            if (strcmp(arg, "--stop-on-nonmatch") == 0) {
                cfg->stop_on_nonmatch = true;
                continue;
            }
            if (strcmp(arg, "--no-stop-on-nonmatch") == 0) {
                cfg->stop_on_nonmatch = false;
                continue;
            }
            if (strcmp(arg, "--max-columns-preview") == 0) {
                cfg->max_columns_preview = true;
                continue;
            }
            if (strcmp(arg, "--no-max-columns-preview") == 0) {
                cfg->max_columns_preview = false;
                continue;
            }
            if (strcmp(arg, "--unrestricted") == 0) {
                unrestricted_count++;
                continue;
            }
            if (strcmp(arg, "--follow") == 0) {
                cfg->follow_symlinks = true;
                continue;
            }
            if (strcmp(arg, "--no-follow") == 0) {
                cfg->follow_symlinks = false;
                continue;
            }
            if (strcmp(arg, "--one-file-system") == 0) {
                cfg->one_file_system = true;
                continue;
            }
            if (strcmp(arg, "--type-list") == 0) {
                cfg->list_types = true;
                continue;
            }
            if (strcmp(arg, "--text") == 0) {
                cfg->binary_mode = CRG_BINARY_TEXT;
                binary_explicit_text = true;
                continue;
            }
            if (strcmp(arg, "--no-text") == 0) {
                cfg->binary_mode = CRG_BINARY_AUTO;
                binary_explicit_text = false;
                continue;
            }
            if (strcmp(arg, "--binary") == 0) {
                cfg->binary_mode = CRG_BINARY_SEARCH;
                binary_explicit_text = false;
                continue;
            }
            if (strcmp(arg, "--mmap") == 0) {
                cfg->mmap_mode = CRG_MMAP_ALWAYS;
                continue;
            }
            if (strcmp(arg, "--no-mmap") == 0) {
                cfg->mmap_mode = CRG_MMAP_NEVER;
                continue;
            }
            if (strcmp(arg, "--line-number") == 0) {
                cfg->show_line_number = true;
                cfg->line_number_set = true;
                continue;
            }
            if (strcmp(arg, "--no-line-number") == 0) {
                cfg->show_line_number = false;
                cfg->line_number_set = true;
                continue;
            }
            if (strcmp(arg, "--with-filename") == 0) {
                cfg->show_filename = true;
                cfg->filename_set = true;
                continue;
            }
            if (strcmp(arg, "--no-filename") == 0) {
                cfg->show_filename = false;
                cfg->filename_set = true;
                continue;
            }
            if (strcmp(arg, "--heading") == 0) {
                cfg->heading = true;
                cfg->heading_set = true;
                continue;
            }
            if (strcmp(arg, "--no-heading") == 0) {
                cfg->heading = false;
                cfg->heading_set = true;
                continue;
            }
            if (strcmp(arg, "--column") == 0) {
                cfg->show_column = true;
                cfg->column_set = true;
                continue;
            }
            if (strcmp(arg, "--no-column") == 0) {
                cfg->show_column = false;
                cfg->column_set = true;
                continue;
            }
            if (strcmp(arg, "--byte-offset") == 0) {
                cfg->show_byte_offset = true;
                continue;
            }
            if (strcmp(arg, "--count") == 0) {
                cfg->count_only = true;
                cfg->count_matches = false;
                continue;
            }
            if (strcmp(arg, "--count-matches") == 0) {
                cfg->count_matches = true;
                cfg->count_only = false;
                continue;
            }
            if (strcmp(arg, "--files-with-matches") == 0) {
                cfg->files_with_matches = true;
                cfg->files_without_match = false;
                continue;
            }
            if (strcmp(arg, "--files-without-match") == 0) {
                cfg->files_without_match = true;
                cfg->files_with_matches = false;
                continue;
            }
            if (strcmp(arg, "--files") == 0) {
                cfg->list_files = true;
                continue;
            }
            if (strcmp(arg, "--only-matching") == 0) {
                cfg->only_matching = true;
                continue;
            }
            if (strcmp(arg, "--quiet") == 0) {
                cfg->quiet = true;
                continue;
            }
            if (strcmp(arg, "--null") == 0) {
                cfg->print0 = true;
                continue;
            }
            if (strcmp(arg, "--vimgrep") == 0) {
                cfg->vimgrep = true;
                continue;
            }
            if (strcmp(arg, "--json") == 0) {
                cfg->json_output = true;
                continue;
            }
            if (strcmp(arg, "--no-json") == 0) {
                cfg->json_output = false;
                continue;
            }
            if (strcmp(arg, "--stats") == 0) {
                cfg->stats = true;
                continue;
            }
            if (strcmp(arg, "--no-stats") == 0) {
                cfg->stats = false;
                continue;
            }
            if (strcmp(arg, "--pretty") == 0) {
                cfg->color_mode = CRG_COLOR_ALWAYS;
                cfg->use_color = true;
                cfg->heading = true;
                cfg->heading_set = true;
                cfg->show_line_number = true;
                cfg->line_number_set = true;
                continue;
            }
            if (strcmp(arg, "--include-zero") == 0) {
                cfg->include_zero = true;
                continue;
            }
            if (strcmp(arg, "--no-include-zero") == 0) {
                cfg->include_zero = false;
                continue;
            }
            if (strcmp(arg, "--no-context-separator") == 0) {
                cfg->no_context_separator = true;
                continue;
            }
            if (strcmp(arg, "--sort-files") == 0) {
                cfg->sort_mode = CRG_SORT_PATH;
                cfg->sort_path = true;
                cfg->sort_reverse = false;
                continue;
            }
            if (strcmp(arg, "--no-sort-files") == 0) {
                cfg->sort_mode = CRG_SORT_NONE;
                cfg->sort_path = false;
                cfg->sort_reverse = false;
                continue;
            }
            if (strcmp(arg, "--trim") == 0) {
                cfg->trim = true;
                continue;
            }
            if (strcmp(arg, "--no-trim") == 0) {
                cfg->trim = false;
                continue;
            }
            if (strcmp(arg, "--passthru") == 0 || strcmp(arg, "--passthrough") == 0) {
                cfg->passthru = true;
                has_before_ctx = false;
                has_after_ctx = false;
                has_both_ctx = false;
                continue;
            }
            if (strcmp(arg, "--no-messages") == 0) {
                cfg->no_messages = true;
                cfg->show_errors = false;
                continue;
            }
            if (strcmp(arg, "--messages") == 0) {
                cfg->no_messages = false;
                cfg->show_errors = true;
                continue;
            }

            // Long options with value
            const char *val = nullptr;
            bool missing = false;

            if (split_long_opt(arg, "--regexp", &val, &i, argc, argv, &missing)) {
                if (missing) {
                    fprintf(stderr, "crg: option '--regexp' requires a value\n");
                    goto fail;
                }
                explicit_pat_opt = true;
                if (!push_str_grow(&cfg->patterns, &cfg->pattern_count, &cfg->pattern_cap, val,
                                   strlen(val))) {
                    fprintf(stderr, "crg: out of memory\n");
                    goto fail;
                }
                continue;
            }
            if (split_long_opt(arg, "--file", &val, &i, argc, argv, &missing)) {
                if (missing) {
                    fprintf(stderr, "crg: option '--file' requires a value\n");
                    goto fail;
                }
                explicit_pat_opt = true;
                if (!load_patterns_from_file(cfg, val, &consumed_stdin_for_pats)) {
                    goto fail;
                }
                continue;
            }
            if (split_long_opt(arg, "--ignore-file", &val, &i, argc, argv, &missing)) {
                if (missing) {
                    fprintf(stderr, "crg: option '--ignore-file' requires a value\n");
                    goto fail;
                }
                if (!push_str_simple(&cfg->ignore_files, &cfg->ignore_file_count, val)) {
                    fprintf(stderr, "crg: out of memory\n");
                    goto fail;
                }
                continue;
            }
            if (split_long_opt(arg, "--max-depth", &val, &i, argc, argv, &missing) ||
                split_long_opt(arg, "--maxdepth", &val, &i, argc, argv, &missing)) {
                if (missing) {
                    fprintf(stderr, "crg: option '--max-depth' requires a value\n");
                    goto fail;
                }
                if (!parse_u32_strict(val, &cfg->max_depth)) {
                    fprintf(stderr, "crg: invalid value for '--max-depth': '%s'\n", val);
                    goto fail;
                }
                continue;
            }
            if (split_long_opt(arg, "--max-filesize", &val, &i, argc, argv, &missing)) {
                if (missing) {
                    fprintf(stderr, "crg: option '--max-filesize' requires a value\n");
                    goto fail;
                }
                if (!parse_filesize(val, &cfg->max_filesize)) {
                    fprintf(stderr, "crg: invalid value for '--max-filesize': '%s'\n", val);
                    goto fail;
                }
                continue;
            }
            if (split_long_opt(arg, "--glob", &val, &i, argc, argv, &missing)) {
                if (missing) {
                    fprintf(stderr, "crg: option '--glob' requires a value\n");
                    goto fail;
                }
                if (!validate_cli_glob(val)) {
                    goto fail;
                }
                if (!push_glob(cfg, val, false)) {
                    fprintf(stderr, "crg: out of memory\n");
                    goto fail;
                }
                continue;
            }
            if (split_long_opt(arg, "--iglob", &val, &i, argc, argv, &missing)) {
                if (missing) {
                    fprintf(stderr, "crg: option '--iglob' requires a value\n");
                    goto fail;
                }
                if (!validate_cli_glob(val)) {
                    goto fail;
                }
                if (!push_glob(cfg, val, true)) {
                    fprintf(stderr, "crg: out of memory\n");
                    goto fail;
                }
                continue;
            }
            if (split_long_opt(arg, "--type", &val, &i, argc, argv, &missing)) {
                if (missing) {
                    fprintf(stderr, "crg: option '--type' requires a value\n");
                    goto fail;
                }
                if (!push_str_simple(&cfg->types, &cfg->type_count, val)) {
                    fprintf(stderr, "crg: out of memory\n");
                    goto fail;
                }
                continue;
            }
            if (split_long_opt(arg, "--type-not", &val, &i, argc, argv, &missing)) {
                if (missing) {
                    fprintf(stderr, "crg: option '--type-not' requires a value\n");
                    goto fail;
                }
                if (!push_str_simple(&cfg->types_not, &cfg->type_not_count, val)) {
                    fprintf(stderr, "crg: out of memory\n");
                    goto fail;
                }
                continue;
            }
            if (split_long_opt(arg, "--type-add", &val, &i, argc, argv, &missing)) {
                if (missing) {
                    fprintf(stderr, "crg: option '--type-add' requires a value\n");
                    goto fail;
                }
                if (strchr(val, ':') == nullptr) {
                    fprintf(stderr, "crg: invalid '--type-add' spec (expected NAME:GLOB): '%s'\n",
                            val);
                    goto fail;
                }
                if (!push_type_op(cfg, val, false)) {
                    fprintf(stderr, "crg: out of memory\n");
                    goto fail;
                }
                continue;
            }
            if (split_long_opt(arg, "--type-clear", &val, &i, argc, argv, &missing)) {
                if (missing) {
                    fprintf(stderr, "crg: option '--type-clear' requires a value\n");
                    goto fail;
                }
                if (!push_type_op(cfg, val, true)) {
                    fprintf(stderr, "crg: out of memory\n");
                    goto fail;
                }
                continue;
            }
            if (split_long_opt(arg, "--threads", &val, &i, argc, argv, &missing)) {
                if (missing) {
                    fprintf(stderr, "crg: option '--threads' requires a value\n");
                    goto fail;
                }
                if (!parse_u32_strict(val, &cfg->threads)) {
                    fprintf(stderr, "crg: invalid value for '--threads': '%s'\n", val);
                    goto fail;
                }
                continue;
            }
            if (split_long_opt(arg, "--replace", &val, &i, argc, argv, &missing)) {
                if (missing) {
                    fprintf(stderr, "crg: option '--replace' requires a value\n");
                    goto fail;
                }
                free(cfg->replacement);
                cfg->replacement = crg_strdup_checked(val, strlen(val));
                if (cfg->replacement == nullptr) {
                    fprintf(stderr, "crg: out of memory\n");
                    goto fail;
                }
                continue;
            }
            if (split_long_opt(arg, "--after-context", &val, &i, argc, argv, &missing)) {
                if (missing) {
                    fprintf(stderr, "crg: option '--after-context' requires a value\n");
                    goto fail;
                }
                if (!parse_u32_strict(val, &after_ctx_val)) {
                    fprintf(stderr, "crg: invalid value for '--after-context': '%s'\n", val);
                    goto fail;
                }
                has_after_ctx = true;
                cfg->passthru = false;
                continue;
            }
            if (split_long_opt(arg, "--before-context", &val, &i, argc, argv, &missing)) {
                if (missing) {
                    fprintf(stderr, "crg: option '--before-context' requires a value\n");
                    goto fail;
                }
                if (!parse_u32_strict(val, &before_ctx_val)) {
                    fprintf(stderr, "crg: invalid value for '--before-context': '%s'\n", val);
                    goto fail;
                }
                has_before_ctx = true;
                cfg->passthru = false;
                continue;
            }
            if (split_long_opt(arg, "--context", &val, &i, argc, argv, &missing)) {
                if (missing) {
                    fprintf(stderr, "crg: option '--context' requires a value\n");
                    goto fail;
                }
                if (!parse_u32_strict(val, &both_ctx_val)) {
                    fprintf(stderr, "crg: invalid value for '--context': '%s'\n", val);
                    goto fail;
                }
                has_both_ctx = true;
                cfg->passthru = false;
                continue;
            }
            if (split_long_opt(arg, "--max-count", &val, &i, argc, argv, &missing)) {
                if (missing) {
                    fprintf(stderr, "crg: option '--max-count' requires a value\n");
                    goto fail;
                }
                if (!parse_u64_strict(val, &cfg->max_count)) {
                    fprintf(stderr, "crg: invalid value for '--max-count': '%s'\n", val);
                    goto fail;
                }
                cfg->has_max_count = true;
                continue;
            }
            if (split_long_opt(arg, "--max-columns", &val, &i, argc, argv, &missing)) {
                if (missing) {
                    fprintf(stderr, "crg: option '--max-columns' requires a value\n");
                    goto fail;
                }
                if (!parse_u64_strict(val, &cfg->max_columns)) {
                    fprintf(stderr, "crg: invalid value for '--max-columns': '%s'\n", val);
                    goto fail;
                }
                continue;
            }
            if (split_long_opt(arg, "--sort", &val, &i, argc, argv, &missing)) {
                if (missing) {
                    fprintf(stderr, "crg: option '--sort' requires a value\n");
                    goto fail;
                }
                crg_sort_mode_t sm = CRG_SORT_NONE;
                if (!parse_sort_mode(val, &sm)) {
                    fprintf(stderr,
                            "crg: unsupported '--sort' value '%s' (expected none, path, modified, "
                            "accessed, or created)\n",
                            val);
                    goto fail;
                }
                cfg->sort_mode = sm;
                cfg->sort_path = (sm == CRG_SORT_PATH);
                cfg->sort_reverse = false;
                continue;
            }
            if (split_long_opt(arg, "--sortr", &val, &i, argc, argv, &missing)) {
                if (missing) {
                    fprintf(stderr, "crg: option '--sortr' requires a value\n");
                    goto fail;
                }
                crg_sort_mode_t sm = CRG_SORT_NONE;
                if (!parse_sort_mode(val, &sm)) {
                    fprintf(stderr,
                            "crg: unsupported '--sortr' value '%s' (expected none, path, modified, "
                            "accessed, or created)\n",
                            val);
                    goto fail;
                }
                cfg->sort_mode = sm;
                cfg->sort_path = (sm == CRG_SORT_PATH);
                cfg->sort_reverse = (sm != CRG_SORT_NONE);
                continue;
            }
            if (split_long_opt(arg, "--path-separator", &val, &i, argc, argv, &missing)) {
                if (missing) {
                    fprintf(stderr, "crg: option '--path-separator' requires a value\n");
                    goto fail;
                }
                size_t vlen = strlen(val);
                if (vlen == 0) {
                    cfg->path_separator = '\0';
                } else if (vlen == 1) {
                    cfg->path_separator = val[0];
                } else {
                    fprintf(stderr,
                            "crg: '--path-separator' must be a single byte (got '%s')\n", val);
                    goto fail;
                }
                continue;
            }
            if (split_long_opt(arg, "--context-separator", &val, &i, argc, argv, &missing)) {
                if (missing) {
                    fprintf(stderr, "crg: option '--context-separator' requires a value\n");
                    goto fail;
                }
                free(cfg->context_separator);
                cfg->context_separator = crg_unescape_str(val);
                if (cfg->context_separator == nullptr) {
                    fprintf(stderr, "crg: out of memory\n");
                    goto fail;
                }
                cfg->no_context_separator = false;
                continue;
            }
            if (split_long_opt(arg, "--field-match-separator", &val, &i, argc, argv, &missing)) {
                if (missing) {
                    fprintf(stderr, "crg: option '--field-match-separator' requires a value\n");
                    goto fail;
                }
                free(cfg->field_match_separator);
                cfg->field_match_separator = crg_unescape_str(val);
                if (cfg->field_match_separator == nullptr) {
                    fprintf(stderr, "crg: out of memory\n");
                    goto fail;
                }
                continue;
            }
            if (split_long_opt(arg, "--field-context-separator", &val, &i, argc, argv, &missing)) {
                if (missing) {
                    fprintf(stderr, "crg: option '--field-context-separator' requires a value\n");
                    goto fail;
                }
                free(cfg->field_context_separator);
                cfg->field_context_separator = crg_unescape_str(val);
                if (cfg->field_context_separator == nullptr) {
                    fprintf(stderr, "crg: out of memory\n");
                    goto fail;
                }
                continue;
            }
            if (split_long_opt(arg, "--hyperlink-format", &val, &i, argc, argv, &missing)) {
                if (missing) {
                    fprintf(stderr, "crg: option '--hyperlink-format' requires a value\n");
                    goto fail;
                }
                // Accepted for ripgrep compatibility
                continue;
            }
            if (split_long_opt(arg, "--engine", &val, &i, argc, argv, &missing)) {
                if (missing) {
                    fprintf(stderr, "crg: option '--engine' requires a value\n");
                    goto fail;
                }
                if (strcmp(val, "pcre2") == 0) {
                    cfg->force_pcre2 = true;
                } else if (strcmp(val, "default") == 0 || strcmp(val, "auto") == 0) {
                    cfg->force_pcre2 = false;
                } else {
                    fprintf(stderr,
                            "crg: invalid value for '--engine': '%s' (expected default, pcre2, or auto)\n",
                            val);
                    goto fail;
                }
                continue;
            }
            if (split_long_opt(arg, "--colors", &val, &i, argc, argv, &missing)) {
                if (missing) {
                    fprintf(stderr, "crg: option '--colors' requires a value\n");
                    goto fail;
                }
                if (!validate_colors_spec(val)) {
                    goto fail;
                }
                continue;
            }
            if (split_long_opt(arg, "--color", &val, &i, argc, argv, &missing)) {
                if (missing) {
                    fprintf(stderr, "crg: option '--color' requires a value\n");
                    goto fail;
                }
                if (strcmp(val, "auto") == 0) {
                    cfg->color_mode = CRG_COLOR_AUTO;
                } else if (strcmp(val, "always") == 0 || strcmp(val, "ansi") == 0) {
                    cfg->color_mode = CRG_COLOR_ALWAYS;
                } else if (strcmp(val, "never") == 0) {
                    cfg->color_mode = CRG_COLOR_NEVER;
                } else {
                    fprintf(stderr,
                            "crg: invalid value for '--color': '%s' (expected auto, always, or never)\n",
                            val);
                    goto fail;
                }
                continue;
            }

            fprintf(stderr, "crg: unrecognized option '%s'\n", arg);
            goto fail;
        }

        // Clustered short options: -inw, -uu, -C3, -ePAT, -tpy, etc.
        for (size_t k = 1; arg[k] != '\0'; ++k) {
            char ch = arg[k];
            const char *val = nullptr;

            // Helper lambda-equivalent: extract value for short options requiring an argument
            switch (ch) {
            case 'e':
            case 'f':
            case 'd':
            case 'g':
            case 't':
            case 'T':
            case 'j':
            case 'r':
            case 'A':
            case 'B':
            case 'C':
            case 'm':
            case 'M':
                if (arg[k + 1] != '\0') {
                    val = arg + k + 1;
                } else if (i + 1 < argc) {
                    val = argv[++i];
                } else {
                    fprintf(stderr, "crg: option '-%c' requires a value\n", ch);
                    goto fail;
                }
                // Consume the rest of this argv element
                k = strlen(arg) - 1;
                break;
            default:
                break;
            }

            switch (ch) {
            case 'e':
                explicit_pat_opt = true;
                if (!push_str_grow(&cfg->patterns, &cfg->pattern_count, &cfg->pattern_cap, val,
                                   strlen(val))) {
                    fprintf(stderr, "crg: out of memory\n");
                    goto fail;
                }
                break;
            case 'f':
                explicit_pat_opt = true;
                if (!load_patterns_from_file(cfg, val, &consumed_stdin_for_pats)) {
                    goto fail;
                }
                break;
            case 'i':
                cfg->case_mode = CRG_CASE_INSENSITIVE;
                break;
            case 's':
                cfg->case_mode = CRG_CASE_SENSITIVE;
                break;
            case 'S':
                cfg->case_mode = CRG_CASE_SMART;
                break;
            case 'F':
                cfg->fixed_strings = true;
                break;
            case 'w':
                cfg->word_regexp = true;
                break;
            case 'x':
                cfg->line_regexp = true;
                break;
            case 'v':
                cfg->invert_match = true;
                break;
            case 'U':
                cfg->multiline = true;
                break;
            case 'P':
                cfg->force_pcre2 = true;
                break;
            case '.':
                cfg->hidden = true;
                break;
            case 'u':
                unrestricted_count++;
                break;
            case 'L':
                cfg->follow_symlinks = true;
                break;
            case 'd':
                if (!parse_u32_strict(val, &cfg->max_depth)) {
                    fprintf(stderr, "crg: invalid value for '-d': '%s'\n", val);
                    goto fail;
                }
                break;
            case 'g':
                if (!validate_cli_glob(val)) {
                    goto fail;
                }
                if (!push_glob(cfg, val, false)) {
                    fprintf(stderr, "crg: out of memory\n");
                    goto fail;
                }
                break;
            case 't':
                if (!push_str_simple(&cfg->types, &cfg->type_count, val)) {
                    fprintf(stderr, "crg: out of memory\n");
                    goto fail;
                }
                break;
            case 'T':
                if (!push_str_simple(&cfg->types_not, &cfg->type_not_count, val)) {
                    fprintf(stderr, "crg: out of memory\n");
                    goto fail;
                }
                break;
            case 'a':
                cfg->binary_mode = CRG_BINARY_TEXT;
                binary_explicit_text = true;
                break;
            case 'j':
                if (!parse_u32_strict(val, &cfg->threads)) {
                    fprintf(stderr, "crg: invalid value for '-j': '%s'\n", val);
                    goto fail;
                }
                break;
            case 'n':
                cfg->show_line_number = true;
                cfg->line_number_set = true;
                break;
            case 'N':
                cfg->show_line_number = false;
                cfg->line_number_set = true;
                break;
            case 'H':
                cfg->show_filename = true;
                cfg->filename_set = true;
                break;
            case 'I':
                cfg->show_filename = false;
                cfg->filename_set = true;
                break;
            case 'b':
                cfg->show_byte_offset = true;
                break;
            case 'c':
                cfg->count_only = true;
                cfg->count_matches = false;
                break;
            case 'l':
                cfg->files_with_matches = true;
                cfg->files_without_match = false;
                break;
            case 'o':
                cfg->only_matching = true;
                break;
            case 'r':
                free(cfg->replacement);
                cfg->replacement = crg_strdup_checked(val, strlen(val));
                if (cfg->replacement == nullptr) {
                    fprintf(stderr, "crg: out of memory\n");
                    goto fail;
                }
                break;
            case 'A':
                if (!parse_u32_strict(val, &after_ctx_val)) {
                    fprintf(stderr, "crg: invalid value for '-A': '%s'\n", val);
                    goto fail;
                }
                has_after_ctx = true;
                cfg->passthru = false;
                break;
            case 'B':
                if (!parse_u32_strict(val, &before_ctx_val)) {
                    fprintf(stderr, "crg: invalid value for '-B': '%s'\n", val);
                    goto fail;
                }
                has_before_ctx = true;
                cfg->passthru = false;
                break;
            case 'C':
                if (!parse_u32_strict(val, &both_ctx_val)) {
                    fprintf(stderr, "crg: invalid value for '-C': '%s'\n", val);
                    goto fail;
                }
                has_both_ctx = true;
                cfg->passthru = false;
                break;
            case 'm':
                if (!parse_u64_strict(val, &cfg->max_count)) {
                    fprintf(stderr, "crg: invalid value for '-m': '%s'\n", val);
                    goto fail;
                }
                cfg->has_max_count = true;
                break;
            case 'M':
                if (!parse_u64_strict(val, &cfg->max_columns)) {
                    fprintf(stderr, "crg: invalid value for '-M': '%s'\n", val);
                    goto fail;
                }
                break;
            case 'p':
                cfg->color_mode = CRG_COLOR_ALWAYS;
                cfg->use_color = true;
                cfg->heading = true;
                cfg->heading_set = true;
                cfg->show_line_number = true;
                cfg->line_number_set = true;
                break;
            case 'q':
                cfg->quiet = true;
                break;
            case '0':
                cfg->print0 = true;
                break;
            case 'h':
                cfg->show_help = true;
                break;
            case 'V':
                cfg->show_version = true;
                break;
            default:
                fprintf(stderr, "crg: unrecognized option '-%c'\n", ch);
                goto fail;
            }
        }
    }

    // Resolve context (-A / -B / -C) vs --passthru precedence
    if (!cfg->passthru) {
        cfg->before_ctx = has_before_ctx ? before_ctx_val : (has_both_ctx ? both_ctx_val : 0u);
        cfg->after_ctx = has_after_ctx ? after_ctx_val : (has_both_ctx ? both_ctx_val : 0u);
    } else {
        cfg->before_ctx = 0;
        cfg->after_ctx = 0;
    }

    // Apply -u / --unrestricted levels
    if (unrestricted_count >= 1) {
        cfg->no_ignore = true;
    }
    if (unrestricted_count >= 2) {
        cfg->hidden = true;
    }
    if (unrestricted_count >= 3 && !binary_explicit_text) {
        cfg->binary_mode = CRG_BINARY_SEARCH;
    }

    // Early exit modes (--help, --version, --type-list) do not require a pattern
    if (cfg->show_help || cfg->show_version || cfg->list_types) {
        for (size_t i = 0; i < pos_count; ++i) {
            free(pos_args[i]);
        }
        free(pos_args);
        return 0;
    }

    // Distribute positional arguments into pattern (if needed) and paths
    size_t path_start = 0;
    if (!explicit_pat_opt && !cfg->list_files) {
        if (pos_count == 0) {
            fprintf(stderr, "crg: missing required pattern (use --help for usage)\n");
            goto fail;
        }
        if (!push_str_grow(&cfg->patterns, &cfg->pattern_count, &cfg->pattern_cap, pos_args[0],
                           strlen(pos_args[0]))) {
            fprintf(stderr, "crg: out of memory\n");
            goto fail;
        }
        path_start = 1;
    }

    if (pos_count > path_start) {
        cfg->has_explicit_paths = true;
    }

    for (size_t i = path_start; i < pos_count; ++i) {
        if (strcmp(pos_args[i], "-") == 0) {
            cfg->search_stdin = true;
        } else {
            if (!push_str_grow(&cfg->paths, &cfg->path_count, &cfg->path_cap, pos_args[i],
                               strlen(pos_args[i]))) {
                fprintf(stderr, "crg: out of memory\n");
                goto fail;
            }
        }
    }

    for (size_t i = 0; i < pos_count; ++i) {
        free(pos_args[i]);
    }
    free(pos_args);
    pos_args = nullptr;
    pos_count = 0;

    // Stdin vs default "." detection
    if (cfg->path_count == 0 && !cfg->search_stdin) {
        if (!cfg->list_files && !consumed_stdin_for_pats && is_stdin_readable()) {
            cfg->search_stdin = true;
        } else {
            if (!push_str_grow(&cfg->paths, &cfg->path_count, &cfg->path_cap, ".", 1)) {
                fprintf(stderr, "crg: out of memory\n");
                crg_config_destroy(cfg);
                return 2;
            }
        }
    }

    // TTY & output defaults matching ripgrep
    cfg->stdout_is_tty = (isatty(STDOUT_FILENO) != 0);

    const char *no_color_env = getenv("NO_COLOR");
    bool no_color_set = (no_color_env != nullptr && no_color_env[0] != '\0');
    switch (cfg->color_mode) {
    case CRG_COLOR_ALWAYS:
        cfg->use_color = true;
        break;
    case CRG_COLOR_NEVER:
        cfg->use_color = false;
        break;
    case CRG_COLOR_AUTO:
    default:
        cfg->use_color = cfg->stdout_is_tty && !no_color_set;
        break;
    }

    if (!cfg->heading_set) {
        cfg->heading = cfg->stdout_is_tty;
    }

    if (!cfg->line_number_set) {
        cfg->show_line_number = cfg->stdout_is_tty || cfg->show_column;
    }

    if (!cfg->filename_set) {
        size_t total_inputs = cfg->path_count + (cfg->search_stdin ? 1u : 0u);
        if (total_inputs > 1) {
            cfg->show_filename = true;
        } else if (cfg->search_stdin) {
            cfg->show_filename = false;
        } else if (cfg->path_count == 1) {
            struct stat st;
            if (stat(cfg->paths[0], &st) == 0 && S_ISDIR(st.st_mode)) {
                cfg->show_filename = true;
            } else {
                cfg->show_filename = false;
            }
        }
    }

    // --vimgrep overrides (respecting explicit -I, -N, --no-column)
    if (cfg->vimgrep) {
        if (!cfg->filename_set) {
            cfg->show_filename = true;
            cfg->filename_set = true;
        }
        if (!cfg->line_number_set) {
            cfg->show_line_number = true;
            cfg->line_number_set = true;
        }
        if (!cfg->column_set) {
            cfg->show_column = true;
        }
        cfg->heading = false;
        cfg->heading_set = true;
        cfg->only_matching = false;
    }

    // --json implies no ANSI color and no headings
    if (cfg->json_output) {
        cfg->use_color = false;
        cfg->heading = false;
    }

    return 0;

fail:
    for (size_t i = 0; i < pos_count; ++i) {
        free(pos_args[i]);
    }
    free(pos_args);
    crg_config_destroy(cfg);
    return 2;
}
