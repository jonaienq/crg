#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

#include "ignore.h"
#include "simd.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

constexpr size_t CRG_IGNORE_MAX_FILE_BYTES = 16ULL * 1024ULL * 1024ULL;
constexpr size_t CRG_IGNORE_MAX_PARENTS = 128;

extern bool crg_cli_ignore_file_ci(void);
extern crg_ign_decision_t crg_ignore_eval(const crg_ignore_ctx_t *ictx,
                                          const crg_ignore_frame_t *frame,
                                          const char *rel_path, size_t rel_len,
                                          const char *name, size_t name_len, bool is_dir);
extern bool crg_ignore_can_whitelist(const crg_ignore_ctx_t *ictx,
                                     const crg_ignore_frame_t *frame);

// ============================================================================
// Iterative ReDoS-safe glob matcher (*, ?, [...], **/, {a,b} braces)
// ============================================================================

static bool match_char_class(const char *pat, size_t plen, size_t *pi, unsigned char ch, bool ci) {
    size_t j = *pi + 1;
    if (j >= plen) {
        return false;
    }
    bool neg = false;
    if (pat[j] == '!' || pat[j] == '^') {
        neg = true;
        j++;
    }
    unsigned char orig_ch = ch;
    unsigned char low_ch = ci ? crg_ascii_tolower(ch) : ch;
    unsigned char up_ch =
        (ci && orig_ch >= 'a' && orig_ch <= 'z') ? (unsigned char)(orig_ch - 32) : orig_ch;
    bool matched = false;
    bool first = true;
    while (j < plen) {
        if (pat[j] == ']' && !first) {
            *pi = j + 1;
            return neg ? !matched : matched;
        }
        first = false;
        unsigned char c1 = (unsigned char)pat[j++];
        if (c1 == '\\' && j < plen) {
            c1 = (unsigned char)pat[j++];
        }
        if (j + 1 < plen && pat[j] == '-' && pat[j + 1] != ']') {
            j++;
            unsigned char c2 = (unsigned char)pat[j++];
            if (c2 == '\\' && j < plen) {
                c2 = (unsigned char)pat[j++];
            }
            if (ci) {
                if ((orig_ch >= c1 && orig_ch <= c2) || (low_ch >= c1 && low_ch <= c2) ||
                    (up_ch >= c1 && up_ch <= c2)) {
                    matched = true;
                }
            } else {
                if (orig_ch >= c1 && orig_ch <= c2) {
                    matched = true;
                }
            }
        } else {
            if (ci) {
                if (low_ch == crg_ascii_tolower(c1)) {
                    matched = true;
                }
            } else {
                if (orig_ch == c1) {
                    matched = true;
                }
            }
        }
    }
    // Unclosed '[' treated as literal '['
    *pi += 1;
    return orig_ch == '[';
}

static bool glob_match_nobrace(const char *pat, size_t plen, const char *str, size_t slen, bool ci,
                               bool slash_boundary) {
    size_t pi = 0;
    size_t si = 0;

    size_t star_pi = (size_t)-1;
    size_t star_si = 0;
    bool star_cross_slash = false;

    size_t dstar_pi = (size_t)-1;
    size_t dstar_si = 0;
    bool dstar_dir_prefix = false;

    while (si < slen) {
        if (pi < plen) {
            unsigned char pc = (unsigned char)pat[pi];
            if (pc == '*') {
                bool is_double = (pi + 1 < plen && pat[pi + 1] == '*');
                while (pi < plen && pat[pi] == '*') {
                    pi++;
                }
                if (is_double || !slash_boundary) {
                    if (is_double && slash_boundary && pi < plen && pat[pi] == '/') {
                        pi++;
                        dstar_pi = pi;
                        dstar_si = si;
                        dstar_dir_prefix = true;
                        star_pi = (size_t)-1;
                        continue;
                    }
                    dstar_pi = pi;
                    dstar_si = si;
                    dstar_dir_prefix = false;
                    star_pi = pi;
                    star_si = si;
                    star_cross_slash = true;
                } else {
                    star_pi = pi;
                    star_si = si;
                    star_cross_slash = false;
                }
                continue;
            }
            if (pc == '?') {
                if (!slash_boundary || str[si] != '/') {
                    pi++;
                    si++;
                    continue;
                }
            } else if (pc == '[') {
                if (!slash_boundary || str[si] != '/') {
                    size_t next_pi = pi;
                    if (match_char_class(pat, plen, &next_pi, (unsigned char)str[si], ci)) {
                        pi = next_pi;
                        si++;
                        continue;
                    }
                }
            } else {
                if (pc == '\\' && pi + 1 < plen) {
                    pi++;
                    pc = (unsigned char)pat[pi];
                }
                unsigned char sc = (unsigned char)str[si];
                if (ci) {
                    if (crg_ascii_tolower(pc) == crg_ascii_tolower(sc)) {
                        pi++;
                        si++;
                        continue;
                    }
                } else if (pc == sc) {
                    pi++;
                    si++;
                    continue;
                }
            }
        }

        if (star_pi != (size_t)-1) {
            if (star_cross_slash || str[star_si] != '/') {
                star_si++;
                si = star_si;
                pi = star_pi;
                continue;
            }
        }
        if (dstar_pi != (size_t)-1) {
            if (dstar_dir_prefix) {
                while (dstar_si < slen && str[dstar_si] != '/') {
                    dstar_si++;
                }
                if (dstar_si < slen) {
                    dstar_si++;
                    si = dstar_si;
                    pi = dstar_pi;
                    star_pi = (size_t)-1;
                    continue;
                }
                return false;
            }
            dstar_si++;
            si = dstar_si;
            pi = dstar_pi;
            star_pi = (size_t)-1;
            continue;
        }
        return false;
    }

    while (pi < plen && pat[pi] == '*') {
        pi++;
    }
    return pi == plen;
}

static size_t skip_glob_class(const char *pat, size_t plen, size_t pos) {
    size_t j = pos + 1;
    if (j < plen && (pat[j] == '!' || pat[j] == '^')) {
        j++;
    }
    bool first = true;
    while (j < plen) {
        if (pat[j] == ']' && !first) {
            return j + 1;
        }
        first = false;
        if (pat[j] == '\\' && j + 1 < plen) {
            j += 2;
        } else {
            j++;
        }
    }
    return pos + 1;
}

static bool glob_match_brace(const char *pat, size_t plen, const char *str, size_t slen, bool ci,
                             bool slash_boundary, int depth, int *budget) {
    if (depth > 8 || *budget <= 0) {
        return glob_match_nobrace(pat, plen, str, slen, ci, slash_boundary);
    }

    size_t open_pos = plen;
    for (size_t i = 0; i < plen;) {
        if (pat[i] == '\\') {
            i += (i + 1 < plen) ? 2u : 1u;
        } else if (pat[i] == '[') {
            i = skip_glob_class(pat, plen, i);
        } else if (pat[i] == '{') {
            open_pos = i;
            break;
        } else {
            i++;
        }
    }
    if (open_pos == plen) {
        return glob_match_nobrace(pat, plen, str, slen, ci, slash_boundary);
    }

    size_t close_pos = plen;
    int nest = 1;
    for (size_t i = open_pos + 1; i < plen;) {
        if (pat[i] == '\\') {
            i += (i + 1 < plen) ? 2u : 1u;
        } else if (pat[i] == '[') {
            i = skip_glob_class(pat, plen, i);
        } else if (pat[i] == '{') {
            nest++;
            i++;
        } else if (pat[i] == '}') {
            nest--;
            if (nest == 0) {
                close_pos = i;
                break;
            }
            i++;
        } else {
            i++;
        }
    }
    if (close_pos == plen) {
        return glob_match_nobrace(pat, plen, str, slen, ci, slash_boundary);
    }

    size_t prefix_len = open_pos;
    const char *suffix = pat + close_pos + 1;
    size_t suffix_len = plen - (close_pos + 1);

    size_t alt_start = open_pos + 1;
    nest = 0;
    for (size_t i = open_pos + 1; i <= close_pos;) {
        bool at_split = (i == close_pos);
        if (!at_split) {
            if (pat[i] == '\\') {
                i += (i + 1 < close_pos) ? 2u : 1u;
                continue;
            }
            if (pat[i] == '[') {
                i = skip_glob_class(pat, close_pos, i);
                continue;
            }
            if (pat[i] == '{') {
                nest++;
                i++;
                continue;
            }
            if (pat[i] == '}') {
                if (nest > 0) {
                    nest--;
                }
                i++;
                continue;
            }
            if (pat[i] == ',' && nest == 0) {
                at_split = true;
            } else {
                i++;
                continue;
            }
        }

        if (*budget <= 0) {
            return false;
        }
        (*budget)--;

        size_t alt_len = i - alt_start;
        size_t new_len = prefix_len + alt_len + suffix_len;
        char stack_buf[512];
        char *buf = stack_buf;
        if (new_len >= sizeof(stack_buf)) {
            buf = (char *)malloc(new_len + 1);
            if (buf == nullptr) {
                return false;
            }
        }
        if (prefix_len > 0) {
            memcpy(buf, pat, prefix_len);
        }
        if (alt_len > 0) {
            memcpy(buf + prefix_len, pat + alt_start, alt_len);
        }
        if (suffix_len > 0) {
            memcpy(buf + prefix_len + alt_len, suffix, suffix_len);
        }
        buf[new_len] = '\0';

        bool ok = glob_match_brace(buf, new_len, str, slen, ci, slash_boundary, depth + 1, budget);
        if (buf != stack_buf) {
            free(buf);
        }
        if (ok) {
            return true;
        }

        if (i == close_pos) {
            break;
        }
        alt_start = i + 1;
        i++;
    }
    return false;
}

static bool crg_glob_match_impl(const char *pat, size_t plen, const char *str, size_t slen, bool ci,
                                bool slash_boundary) {
    if (CRG_LIKELY(memchr(pat, '{', plen) == nullptr)) {
        return glob_match_nobrace(pat, plen, str, slen, ci, slash_boundary);
    }
    int budget = 256;
    return glob_match_brace(pat, plen, str, slen, ci, slash_boundary, 0, &budget);
}

bool crg_glob_match(const char *pat, size_t plen, const char *str, size_t slen, bool ci) {
    return crg_glob_match_impl(pat, plen, str, slen, ci, true);
}

// ============================================================================
// Built-in ripgrep file-type definitions + --type-add support
// ============================================================================

typedef struct {
    const char *name;
    const char *const *globs;
} crg_builtin_type_t;

static const char *const T_ASM[] = {"*.S", "*.asm", "*.s", nullptr};
static const char *const T_BAZEL[] = {
    "*.BUILD", "*.bazel", "*.bazelrc", "*.bzl", "BUILD", "MODULE.bazel", "WORKSPACE",
    "WORKSPACE.bazel", "WORKSPACE.bzlmod", nullptr};
static const char *const T_C[] = {"*.[chH]", "*.[chH].in", "*.cats", nullptr};
static const char *const T_CFG[] = {"*.cfg", "*.conf", "*.config", "*.ini", nullptr};
static const char *const T_CLOJURE[] = {"*.clj", "*.cljc", "*.cljs", "*.cljx", nullptr};
static const char *const T_CMAKE[] = {"*.cmake", "CMakeLists.txt", nullptr};
static const char *const T_CPP[] = {"*.[ChH]", "*.[ChH].in", "*.[ch]pp", "*.[ch]pp.in",
                                    "*.[ch]xx", "*.[ch]xx.in", "*.cc", "*.cc.in", "*.hh",
                                    "*.hh.in", "*.inl", nullptr};
static const char *const T_CS[] = {"*.cs", nullptr};
static const char *const T_CSS[] = {"*.css", "*.scss", nullptr};
static const char *const T_CSV[] = {"*.csv", nullptr};
static const char *const T_DART[] = {"*.dart", nullptr};
static const char *const T_DIFF[] = {"*.diff", "*.patch", nullptr};
static const char *const T_DOCKER[] = {"*Dockerfile*", "*Containerfile*", nullptr};
static const char *const T_ELISP[] = {"*.el", nullptr};
static const char *const T_ELIXIR[] = {"*.eex", "*.ex", "*.exs", "*.heex", "*.leex", "*.livemd",
                                       nullptr};
static const char *const T_ERLANG[] = {"*.erl", "*.hrl", nullptr};
static const char *const T_GO[] = {"*.go", nullptr};
static const char *const T_GRAPHQL[] = {"*.graphql", "*.graphqls", "*.gql", nullptr};
static const char *const T_GROOVY[] = {"*.gradle", "*.groovy", nullptr};
static const char *const T_HASKELL[] = {"*.c2hs", "*.cpphs", "*.hs", "*.hsc", "*.lhs", nullptr};
static const char *const T_HTML[] = {"*.ejs", "*.htm", "*.html", nullptr};
static const char *const T_INI[] = {"*.ini", nullptr};
static const char *const T_JAVA[] = {"*.java", "*.jsp", "*.jspx", "*.properties", nullptr};
static const char *const T_JS[] = {"*.cjs", "*.js", "*.jsx", "*.mjs", "*.vue", nullptr};
static const char *const T_JSON[] = {"*.json", "*.sarif", "composer.lock", nullptr};
static const char *const T_JULIA[] = {"*.jl", nullptr};
static const char *const T_KOTLIN[] = {"*.kt", "*.kts", nullptr};
static const char *const T_LISP[] = {"*.el", "*.jl", "*.lisp", "*.lsp", "*.sc", "*.scm", nullptr};
static const char *const T_LOCK[] = {"*.lock", "package-lock.json", nullptr};
static const char *const T_LOG[] = {"*.log", nullptr};
static const char *const T_LUA[] = {"*.lua", nullptr};
static const char *const T_MAKE[] = {"*.mak", "*.mk", "Makefile.*", "[Gg][Nn][Uu]makefile",
                                     "[Gg][Nn][Uu]makefile.am", "[Gg][Nn][Uu]makefile.in",
                                     "[Mm]akefile", "[Mm]akefile.am", "[Mm]akefile.in", nullptr};
static const char *const T_MD[] = {"*.markdown", "*.md", "*.mdown", "*.mdwn", "*.mdx", "*.mkd",
                                   "*.mkdn", nullptr};
static const char *const T_MESON[] = {"meson.build", "meson.options", "meson_options.txt", nullptr};
static const char *const T_NIX[] = {"*.nix", nullptr};
static const char *const T_OCAML[] = {"*.ml", "*.mli", "*.mll", "*.mly", nullptr};
static const char *const T_PATCH[] = {"*.patch", "*.diff", nullptr};
static const char *const T_PERL[] = {"*.PL", "*.perl", "*.pl", "*.plh", "*.plx", "*.pm", "*.t",
                                     nullptr};
static const char *const T_PHP[] = {"*.php", "*.php3", "*.php4", "*.php5", "*.php7", "*.php8",
                                    "*.pht", "*.phtml", nullptr};
static const char *const T_PROTO[] = {"*.proto", nullptr};
static const char *const T_PY[] = {"*.py", "*.pyi", nullptr};
static const char *const T_R[] = {"*.R", "*.Rmd", "*.Rnw", "*.r", "*.rmd", "*.rnw", nullptr};
static const char *const T_RUBY[] = {"*.gemspec", "*.rake", "*.rb", "*.rbw", ".irbrc", "Gemfile",
                                     "Rakefile", "config.ru", nullptr};
static const char *const T_RUST[] = {"*.rs", nullptr};
static const char *const T_SCALA[] = {"*.sbt", "*.scala", nullptr};
static const char *const T_SCSS[] = {"*.scss", "*.sass", nullptr};
static const char *const T_SH[] = {
    "*.bash", "*.bashrc", "*.csh", "*.cshrc", "*.env", "*.ksh", "*.kshrc", "*.sh", "*.tcsh",
    "*.zsh", ".bash_login", ".bash_logout", ".bash_profile", ".bashrc", ".cshrc", ".env", ".kshrc",
    ".login", ".logout", ".profile", ".tcshrc", ".zlogin", ".zlogout", ".zprofile", ".zshenv",
    ".zshrc", "bash_login", "bash_logout", "bash_profile", "bashrc", "profile", "zlogin",
    "zlogout", "zprofile", "zshenv", "zshrc", nullptr};
static const char *const T_SQL[] = {"*.psql", "*.sql", nullptr};
static const char *const T_SVELTE[] = {"*.svelte", "*.svelte.ts", nullptr};
static const char *const T_SWIFT[] = {"*.swift", nullptr};
static const char *const T_TEX[] = {"*.bib", "*.cls", "*.dtx", "*.ins", "*.ltx", "*.sty", "*.tex",
                                    nullptr};
static const char *const T_TF[] = {"*.terraform.lock.hcl", "*.terraformrc", "*.tf", "*.tf.json",
                                   "*.tfrc", "*.tfvars", "*.tfvars.json", "terraform.rc", nullptr};
static const char *const T_TOML[] = {"*.toml", "Cargo.lock", nullptr};
static const char *const T_TS[] = {"*.cts", "*.mts", "*.ts", "*.tsx", nullptr};
static const char *const T_TXT[] = {"*.txt", nullptr};
static const char *const T_VIM[] = {"*.vim", ".gvimrc", ".vimrc", "_gvimrc", "_vimrc", "gvimrc",
                                    "vimrc", nullptr};
static const char *const T_VUE[] = {"*.vue", nullptr};
static const char *const T_XML[] = {"*.dtd", "*.rng", "*.sch", "*.xhtml", "*.xjb", "*.xml",
                                    "*.xml.dist", "*.xsd", "*.xsl", "*.xslt", nullptr};
static const char *const T_YAML[] = {"*.yaml", "*.yml", nullptr};
static const char *const T_ZIG[] = {"*.zig", nullptr};

// Sorted alphabetically by type name
static const crg_builtin_type_t BUILTIN_TYPES[] = {
    {"asm", T_ASM},         {"bazel", T_BAZEL},
    {"c", T_C},               {"cfg", T_CFG},         {"clojure", T_CLOJURE},
    {"cmake", T_CMAKE},       {"config", T_CFG},      {"cpp", T_CPP},
    {"cs", T_CS},             {"csharp", T_CS},       {"css", T_CSS},
    {"csv", T_CSV},           {"dart", T_DART},       {"diff", T_DIFF},
    {"docker", T_DOCKER},     {"dockerfile", T_DOCKER}, {"elisp", T_ELISP},
    {"elixir", T_ELIXIR},     {"erlang", T_ERLANG},   {"go", T_GO},
    {"graphql", T_GRAPHQL},   {"groovy", T_GROOVY},   {"haskell", T_HASKELL},
    {"html", T_HTML},         {"ini", T_INI},         {"java", T_JAVA},
    {"js", T_JS},             {"json", T_JSON},       {"julia", T_JULIA},
    {"kotlin", T_KOTLIN},     {"lisp", T_LISP},       {"lock", T_LOCK},
    {"log", T_LOG},           {"lua", T_LUA},         {"make", T_MAKE},
    {"markdown", T_MD},       {"md", T_MD},           {"meson", T_MESON},
    {"nix", T_NIX},           {"ocaml", T_OCAML},     {"patch", T_PATCH},
    {"perl", T_PERL},         {"php", T_PHP},         {"proto", T_PROTO},
    {"py", T_PY},             {"python", T_PY},       {"r", T_R},
    {"ruby", T_RUBY},         {"rust", T_RUST},       {"scala", T_SCALA},
    {"scss", T_SCSS},         {"sh", T_SH},           {"sql", T_SQL},
    {"svelte", T_SVELTE},     {"swift", T_SWIFT},     {"terraform", T_TF},
    {"tex", T_TEX},           {"tf", T_TF},           {"toml", T_TOML},
    {"ts", T_TS},             {"txt", T_TXT},         {"vim", T_VIM},
    {"vue", T_VUE},           {"xml", T_XML},         {"yaml", T_YAML},
    {"zig", T_ZIG},
};
static constexpr size_t NUM_BUILTIN_TYPES = sizeof(BUILTIN_TYPES) / sizeof(BUILTIN_TYPES[0]);

typedef struct {
    char *name;
    char **globs;
    size_t glob_count;
    size_t glob_cap;
} crg_type_entry_t;

typedef struct {
    crg_type_entry_t *entries;
    size_t count;
    size_t cap;
} crg_type_table_t;

static void type_table_destroy(crg_type_table_t *tt) {
    for (size_t i = 0; i < tt->count; ++i) {
        free(tt->entries[i].name);
        for (size_t j = 0; j < tt->entries[i].glob_count; ++j) {
            free(tt->entries[i].globs[j]);
        }
        free(tt->entries[i].globs);
    }
    free(tt->entries);
    *tt = (crg_type_table_t){0};
}

static crg_type_entry_t *type_table_find(crg_type_table_t *tt, const char *name, size_t nlen) {
    for (size_t i = 0; i < tt->count; ++i) {
        if (strlen(tt->entries[i].name) == nlen && memcmp(tt->entries[i].name, name, nlen) == 0) {
            return &tt->entries[i];
        }
    }
    return nullptr;
}

static bool type_entry_add_glob(crg_type_entry_t *e, const char *glob, size_t glen) {
    if (e->glob_count >= e->glob_cap) {
        size_t ncap = (e->glob_cap == 0) ? 8 : (e->glob_cap * 2);
        char **ng = (char **)realloc(e->globs, ncap * sizeof(char *));
        if (ng == nullptr) {
            return false;
        }
        e->globs = ng;
        e->glob_cap = ncap;
    }
    char *dup = (char *)malloc(glen + 1);
    if (dup == nullptr) {
        return false;
    }
    memcpy(dup, glob, glen);
    dup[glen] = '\0';
    e->globs[e->glob_count++] = dup;
    return true;
}

static crg_type_entry_t *type_table_get_or_add(crg_type_table_t *tt, const char *name,
                                               size_t nlen) {
    crg_type_entry_t *e = type_table_find(tt, name, nlen);
    if (e != nullptr) {
        return e;
    }
    if (tt->count >= tt->cap) {
        size_t ncap = (tt->cap == 0) ? 128 : (tt->cap * 2);
        crg_type_entry_t *ne = (crg_type_entry_t *)realloc(tt->entries, ncap * sizeof(*ne));
        if (ne == nullptr) {
            return nullptr;
        }
        tt->entries = ne;
        tt->cap = ncap;
    }
    char *ndup = (char *)malloc(nlen + 1);
    if (ndup == nullptr) {
        return nullptr;
    }
    memcpy(ndup, name, nlen);
    ndup[nlen] = '\0';
    crg_type_entry_t *slot = &tt->entries[tt->count++];
    *slot = (crg_type_entry_t){.name = ndup};
    return slot;
}

static void type_table_remove(crg_type_table_t *tt, const char *name, size_t nlen) {
    for (size_t i = 0; i < tt->count; ++i) {
        if (strlen(tt->entries[i].name) == nlen && memcmp(tt->entries[i].name, name, nlen) == 0) {
            free(tt->entries[i].name);
            for (size_t j = 0; j < tt->entries[i].glob_count; ++j) {
                free(tt->entries[i].globs[j]);
            }
            free(tt->entries[i].globs);
            if (i + 1 < tt->count) {
                memmove(&tt->entries[i], &tt->entries[i + 1],
                        (tt->count - i - 1) * sizeof(crg_type_entry_t));
            }
            tt->count--;
            return;
        }
    }
}

static bool type_table_build(crg_type_table_t *tt, const crg_config_t *cfg) {
    *tt = (crg_type_table_t){0};
    for (size_t i = 0; i < NUM_BUILTIN_TYPES; ++i) {
        const char *name = BUILTIN_TYPES[i].name;
        crg_type_entry_t *e = type_table_get_or_add(tt, name, strlen(name));
        if (e == nullptr) {
            type_table_destroy(tt);
            return false;
        }
        for (size_t j = 0; BUILTIN_TYPES[i].globs[j] != nullptr; ++j) {
            const char *g = BUILTIN_TYPES[i].globs[j];
            if (!type_entry_add_glob(e, g, strlen(g))) {
                type_table_destroy(tt);
                return false;
            }
        }
    }

    if (cfg != nullptr && cfg->type_op_count > 0) {
        for (size_t i = 0; i < cfg->type_op_count; ++i) {
            const char *spec = cfg->type_ops[i].spec;
            if (spec == nullptr || spec[0] == '\0') {
                continue;
            }
            if (cfg->type_ops[i].is_clear) {
                type_table_remove(tt, spec, strlen(spec));
                continue;
            }
            const char *colon = strchr(spec, ':');
            if (colon == nullptr || colon == spec || colon[1] == '\0') {
                continue;
            }
            size_t nlen = (size_t)(colon - spec);
            const char *rhs = colon + 1;
            crg_type_entry_t *e = type_table_get_or_add(tt, spec, nlen);
            if (e == nullptr) {
                continue;
            }
            // Support NAME:include:OTHER[,OTHER2,...] syntax
            if (strncmp(rhs, "include:", 8) == 0 && rhs[8] != '\0') {
                const char *p = rhs + 8;
                while (*p != '\0') {
                    const char *comma = strchr(p, ',');
                    size_t tlen = comma ? (size_t)(comma - p) : strlen(p);
                    if (tlen > 0) {
                        if (tlen == 3 && memcmp(p, "all", 3) == 0) {
                            for (size_t k = 0; k < tt->count; ++k) {
                                if (&tt->entries[k] == e) {
                                    continue;
                                }
                                for (size_t j = 0; j < tt->entries[k].glob_count; ++j) {
                                    const char *og = tt->entries[k].globs[j];
                                    (void)type_entry_add_glob(e, og, strlen(og));
                                }
                            }
                        } else {
                            crg_type_entry_t *other = type_table_find(tt, p, tlen);
                            if (other != nullptr && other != e) {
                                for (size_t j = 0; j < other->glob_count; ++j) {
                                    const char *og = other->globs[j];
                                    (void)type_entry_add_glob(e, og, strlen(og));
                                }
                            }
                        }
                    }
                    if (comma == nullptr) {
                        break;
                    }
                    p = comma + 1;
                }
            } else {
                (void)type_entry_add_glob(e, rhs, strlen(rhs));
            }
        }
    }
    return true;
}

static int cmp_type_entry(const void *a, const void *b) {
    const crg_type_entry_t *ea = (const crg_type_entry_t *)a;
    const crg_type_entry_t *eb = (const crg_type_entry_t *)b;
    return strcmp(ea->name, eb->name);
}

void crg_types_print_list(const crg_config_t *cfg) {
    crg_type_table_t tt = {0};
    if (!type_table_build(&tt, cfg)) {
        return;
    }
    qsort(tt.entries, tt.count, sizeof(crg_type_entry_t), cmp_type_entry);
    for (size_t i = 0; i < tt.count; ++i) {
        printf("%s: ", tt.entries[i].name);
        for (size_t j = 0; j < tt.entries[i].glob_count; ++j) {
            if (j > 0) {
                fputs(", ", stdout);
            }
            fputs(tt.entries[i].globs[j], stdout);
        }
        putchar('\n');
    }
    type_table_destroy(&tt);
}

// ============================================================================
// Ruleset + O(1) hash tables (exact name & simple *.ext)
// ============================================================================

typedef enum : uint8_t {
    RULE_EXACT_NAME = 0,
    RULE_EXT_SIMPLE = 1,
    RULE_PREFIX_NAME = 2,
    RULE_SUFFIX_NAME = 3,
    RULE_CONTAINS_NAME = 4,
    RULE_GLOB_NAME = 5,
    RULE_EXACT_PATH = 6,
    RULE_GLOB_PATH = 7,
} crg_rule_kind_t;

typedef struct {
    const char *pat;
    uint32_t pat_len;
    int32_t rule_idx;
    crg_rule_kind_t kind;
    bool negated;
    bool dir_only;
} crg_misc_rule_t;

typedef struct {
    uint64_t hash; // 0 == empty slot; non-zero hashes map 0 -> 1
    const char *key;
    uint32_t key_len;
    int32_t file_idx;
    int32_t dir_idx;
    bool file_neg;
    bool dir_neg;
} crg_ht_slot_t;

typedef struct {
    crg_ht_slot_t *slots;
    uint32_t mask;
    uint32_t count;
} crg_ht_t;

typedef struct {
    crg_ht_t exact_ht;
    crg_ht_t ext_ht;
    crg_misc_rule_t *misc;
    uint32_t num_misc;
    uint32_t total_rules;
    bool has_anchored;
    bool has_negation;
    bool has_any;
} crg_ruleset_t;

typedef struct {
    const char *pat;
    uint32_t pat_len;
    bool negated;
    bool dir_only;
    bool anchored;
    bool ci;
} crg_cli_glob_t;

typedef struct {
    crg_ht_t ext_ht;
    crg_ht_t exact_ht;
    const char **globs;
    uint32_t *glob_lens;
    uint32_t glob_count;
    bool match_all;
    bool active;
} crg_type_filter_t;

struct crg_ignore_frame {
    // Isolate mutable atomic refcount on its own cache line (128B on Apple Silicon)
    alignas(CRG_CACHE_LINE) _Atomic uint32_t refcount;

    alignas(CRG_CACHE_LINE) struct crg_ignore_frame *parent;
    const struct crg_ignore_frame *top_rgignore;
    const struct crg_ignore_frame *top_ignore;
    const struct crg_ignore_frame *top_gitignore;
    const struct crg_ignore_frame *top_git_exclude;

    const struct crg_ignore_frame *prev_rgignore;
    const struct crg_ignore_frame *prev_ignore;
    const struct crg_ignore_frame *prev_gitignore;
    const struct crg_ignore_frame *prev_git_exclude;

    // Below search root: dir path relative to search root (no leading/trailing '/')
    const char *dir_rel;
    uint32_t dir_rel_len;

    // Above search root: search root path relative to this frame's dir (ends with '/')
    const char *prefix_from_owner;
    uint32_t prefix_len;

    // For --ignore-file: search root path relative to CWD (ends with '/' when non-empty)
    const char *cwd_prefix;
    uint32_t cwd_prefix_len;

    bool in_git;
    bool is_git_root;
    bool has_negation;
    bool chain_has_anchored;

    crg_ruleset_t rgignore;
    crg_ruleset_t ignore;
    crg_ruleset_t gitignore;
    crg_ruleset_t git_exclude;

    crg_arena_t arena;
};

struct crg_ignore_ctx {
    crg_arena_t arena;
    bool no_ignore;
    bool no_ignore_dot;
    bool no_ignore_vcs;
    bool no_ignore_global;
    bool no_ignore_exclude;
    bool no_ignore_files;
    bool no_ignore_parent;
    bool require_git;
    bool show_errors;
    bool ignore_disabled;
    bool has_anchored_global;
    bool ignore_file_ci;
    bool has_ignore_file_negation;
    bool cwd_disjoint;

    char cwd[PATH_MAX];
    size_t cwd_len;

    char root_abs[PATH_MAX];
    size_t root_abs_len;

    // For --ignore-file & global gitignore (anchored relative to CWD):
    // If root_abs is under cwd: prepend cwd_prefix to rel_path.
    // If cwd is under root_abs: strip cwd_strip_prefix from rel_path.
    const char *cwd_prefix;
    uint32_t cwd_prefix_len;
    const char *cwd_strip_prefix;
    uint32_t cwd_strip_prefix_len;

    // Tier 1: CLI -g / --iglob overrides
    crg_cli_glob_t *cli_globs;
    size_t cli_glob_count;
    bool has_positive_cli_glob;

    // Tier 6: Global gitignore
    crg_ruleset_t global_gitignore;

    // Tier 7: --ignore-file rulesets
    crg_ruleset_t *ignore_files;
    size_t num_ignore_files;

    // File-type filters (-t / -T)
    crg_type_filter_t type_inc;
    crg_type_filter_t type_exc;

    // Root frame owned by context
    crg_ignore_frame_t *root_frame;
};

CRG_INLINE uint64_t ht_hash(const char *s, size_t len) {
    uint64_t h = crg_hash_bytes(s, len);
    return h == 0 ? 1 : h;
}

CRG_INLINE uint64_t ht_hash_ci(const char *s, size_t len) {
    uint64_t h = crg_hash_bytes_ci(s, len);
    return h == 0 ? 1 : h;
}

static bool ht_init(crg_arena_t *arena, crg_ht_t *ht, uint32_t expected_entries) {
    if (expected_entries == 0) {
        *ht = (crg_ht_t){0};
        return true;
    }
    uint32_t cap = 8;
    while (cap < expected_entries * 2u && cap < (1u << 24)) {
        cap <<= 1;
    }
    crg_ht_slot_t *slots =
        (crg_ht_slot_t *)crg_arena_alloc_aligned(arena, (size_t)cap * sizeof(crg_ht_slot_t), 16);
    if (slots == nullptr) {
        return false;
    }
    memset(slots, 0, (size_t)cap * sizeof(crg_ht_slot_t));
    ht->slots = slots;
    ht->mask = cap - 1;
    ht->count = 0;
    return true;
}

static void ht_insert_ex(crg_ht_t *ht, const char *key, uint32_t key_len, int32_t rule_idx,
                         bool negated, bool dir_only, bool ci) {
    if (ht->slots == nullptr) {
        return;
    }
    uint64_t h = ci ? ht_hash_ci(key, key_len) : ht_hash(key, key_len);
    uint32_t idx = (uint32_t)h & ht->mask;
    for (;;) {
        crg_ht_slot_t *slot = &ht->slots[idx];
        if (slot->hash == 0) {
            slot->hash = h;
            slot->key = key;
            slot->key_len = key_len;
            slot->dir_idx = rule_idx;
            slot->dir_neg = negated;
            if (!dir_only) {
                slot->file_idx = rule_idx;
                slot->file_neg = negated;
            } else {
                slot->file_idx = -1;
                slot->file_neg = false;
            }
            ht->count++;
            return;
        }
        bool eq = (slot->hash == h && slot->key_len == key_len) &&
                  (ci ? crg_simd_eq_ci(slot->key, key, key_len)
                      : (memcmp(slot->key, key, key_len) == 0));
        if (eq) {
            if (rule_idx > slot->dir_idx) {
                slot->dir_idx = rule_idx;
                slot->dir_neg = negated;
            }
            if (!dir_only && rule_idx > slot->file_idx) {
                slot->file_idx = rule_idx;
                slot->file_neg = negated;
            }
            return;
        }
        idx = (idx + 1) & ht->mask;
    }
}

static void ht_insert(crg_ht_t *ht, const char *key, uint32_t key_len, int32_t rule_idx,
                      bool negated, bool dir_only) {
    ht_insert_ex(ht, key, key_len, rule_idx, negated, dir_only, false);
}

CRG_INLINE bool ht_lookup_ci(const crg_ht_t *ht, const char *key, uint32_t key_len, uint64_t h,
                             bool is_dir, int32_t *out_idx, bool *out_neg) {
    if (ht->slots == nullptr) {
        return false;
    }
    uint32_t idx = (uint32_t)h & ht->mask;
    for (;;) {
        const crg_ht_slot_t *slot = &ht->slots[idx];
        if (slot->hash == 0) {
            return false;
        }
        if (slot->hash == h && slot->key_len == key_len &&
            crg_simd_eq_ci(slot->key, key, key_len)) {
            int32_t ridx = is_dir ? slot->dir_idx : slot->file_idx;
            if (ridx < 0) {
                return false;
            }
            *out_idx = ridx;
            *out_neg = is_dir ? slot->dir_neg : slot->file_neg;
            return true;
        }
        idx = (idx + 1) & ht->mask;
    }
}

CRG_INLINE bool ht_lookup(const crg_ht_t *ht, const char *key, uint32_t key_len, uint64_t h,
                          bool is_dir, int32_t *out_idx, bool *out_neg) {
    if (ht->slots == nullptr) {
        return false;
    }
    uint32_t idx = (uint32_t)h & ht->mask;
    for (;;) {
        const crg_ht_slot_t *slot = &ht->slots[idx];
        if (slot->hash == 0) {
            return false;
        }
        if (slot->hash == h && slot->key_len == key_len && memcmp(slot->key, key, key_len) == 0) {
            int32_t ridx = is_dir ? slot->dir_idx : slot->file_idx;
            if (ridx < 0) {
                return false;
            }
            *out_idx = ridx;
            *out_neg = is_dir ? slot->dir_neg : slot->file_neg;
            return true;
        }
        idx = (idx + 1) & ht->mask;
    }
}

static bool gitignore_path_glob_match(const char *pat, size_t plen, const char *str, size_t slen,
                                      bool ci) {
    size_t ppos = 0;
    size_t spos = 0;
    size_t star_ppos = (size_t)-1;
    size_t star_spos = 0;

    for (;;) {
        if (ppos <= plen && spos <= slen) {
            size_t pend = ppos;
            while (pend < plen && pat[pend] != '/') {
                pend++;
            }
            size_t pseg_len = pend - ppos;

            if (pseg_len == 2 && pat[ppos] == '*' && pat[ppos + 1] == '*') {
                if (pend == plen) {
                    if (ppos == 0) {
                        return true;
                    }
                    return spos < slen;
                }
                ppos = pend + 1;
                star_ppos = ppos;
                star_spos = spos;
                continue;
            }

            if (spos < slen) {
                size_t send = spos;
                while (send < slen && str[send] != '/') {
                    send++;
                }
                size_t sseg_len = send - spos;

                if (crg_glob_match_impl(pat + ppos, pseg_len, str + spos, sseg_len, ci, false)) {
                    bool p_more = (pend < plen);
                    bool s_more = (send < slen);
                    if (!p_more && !s_more) {
                        return true;
                    }
                    if (p_more && s_more) {
                        ppos = pend + 1;
                        spos = send + 1;
                        continue;
                    }
                }
            }
        }

        if (star_ppos != (size_t)-1 && star_spos < slen) {
            size_t next_s = star_spos;
            while (next_s < slen && str[next_s] != '/') {
                next_s++;
            }
            if (next_s < slen) {
                star_spos = next_s + 1;
                spos = star_spos;
                ppos = star_ppos;
                continue;
            }
        }
        return false;
    }
}

typedef struct {
    crg_rule_kind_t kind;
    bool negated;
    bool dir_only;
    bool anchored;
    const char *pat;
    uint32_t pat_len;
    int32_t rule_idx;
} parsed_rule_t;

static uint32_t unescape_literal(const char *src, size_t len, char *dst) {
    uint32_t out = 0;
    for (size_t i = 0; i < len; ++i) {
        if (src[i] == '\\' && i + 1 < len) {
            dst[out++] = src[++i];
        } else {
            dst[out++] = src[i];
        }
    }
    dst[out] = '\0';
    return out;
}

static bool has_unescaped_glob_meta(const char *s, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        if (s[i] == '\\' && i + 1 < len) {
            i++;
            continue;
        }
        if (s[i] == '*' || s[i] == '?' || s[i] == '[' || s[i] == '{' || s[i] == '}') {
            return true;
        }
    }
    return false;
}

static bool parse_single_pattern(crg_arena_t *arena, const char *raw, size_t raw_len,
                                 bool from_file, int32_t rule_idx, parsed_rule_t *out) {
    if (from_file) {
        while (raw_len > 0 && raw[raw_len - 1] == '\r') {
            raw_len--;
        }
        if (raw_len == 0 || raw[0] == '#') {
            return false;
        }
        while (raw_len > 0 && raw[raw_len - 1] == ' ') {
            size_t bs = 0;
            for (size_t k = raw_len - 1; k > 0 && raw[k - 1] == '\\'; --k) {
                bs++;
            }
            if ((bs & 1u) != 0) {
                break;
            }
            raw_len--;
        }
        if (raw_len == 0) {
            return false;
        }
    } else if (raw_len == 0) {
        return false;
    }

    bool negated = false;
    if (raw[0] == '!') {
        negated = true;
        raw++;
        raw_len--;
        if (raw_len == 0) {
            return false;
        }
    }

    bool dir_only = false;
    if (raw_len > 0 && raw[raw_len - 1] == '/') {
        dir_only = true;
        while (raw_len > 0 && raw[raw_len - 1] == '/') {
            raw_len--;
            size_t bs = 0;
            for (size_t k = raw_len; k > 0 && raw[k - 1] == '\\'; --k) {
                bs++;
            }
            if ((bs & 1u) != 0) {
                raw_len--;
            }
        }
        if (raw_len == 0) {
            return false;
        }
    }

    bool anchored = false;
    if (raw[0] == '/') {
        anchored = true;
        while (raw_len > 0 && raw[0] == '/') {
            raw++;
            raw_len--;
        }
        if (raw_len == 0) {
            return false;
        }
    } else if (raw_len >= 3 && raw[0] == '*' && raw[1] == '*' && raw[2] == '/') {
        const char *after = raw + 3;
        size_t after_len = raw_len - 3;
        while (after_len >= 3 && after[0] == '*' && after[1] == '*' && after[2] == '/') {
            after += 3;
            after_len -= 3;
        }
        if (after_len == 0) {
            return false;
        }
        if (memchr(after, '/', after_len) == nullptr) {
            raw = after;
            raw_len = after_len;
            anchored = false;
        } else {
            anchored = true;
        }
    } else if (memchr(raw, '/', raw_len) != nullptr) {
        anchored = true;
    }

    out->negated = negated;
    out->dir_only = dir_only;
    out->anchored = anchored;
    out->rule_idx = rule_idx;

    if (anchored) {
        if (!has_unescaped_glob_meta(raw, raw_len)) {
            char *buf = (char *)crg_arena_alloc_aligned(arena, raw_len + 1, 1);
            if (buf == nullptr) {
                return false;
            }
            out->pat_len = unescape_literal(raw, raw_len, buf);
            out->pat = buf;
            out->kind = RULE_EXACT_PATH;
        } else {
            char *buf = crg_arena_strndup(arena, raw, raw_len);
            if (buf == nullptr) {
                return false;
            }
            out->pat = buf;
            out->pat_len = (uint32_t)raw_len;
            out->kind = RULE_GLOB_PATH;
        }
        return true;
    }

    if (!has_unescaped_glob_meta(raw, raw_len)) {
        char *buf = (char *)crg_arena_alloc_aligned(arena, raw_len + 1, 1);
        if (buf == nullptr) {
            return false;
        }
        out->pat_len = unescape_literal(raw, raw_len, buf);
        out->pat = buf;
        out->kind = RULE_EXACT_NAME;
        return true;
    }

    if (raw[0] == '*' && raw_len >= 2 && !has_unescaped_glob_meta(raw + 1, raw_len - 1)) {
        char *buf = (char *)crg_arena_alloc_aligned(arena, raw_len, 1);
        if (buf == nullptr) {
            return false;
        }
        uint32_t ulen = unescape_literal(raw + 1, raw_len - 1, buf);
        if (ulen >= 2 && buf[0] == '.' && memchr(buf + 1, '.', ulen - 1) == nullptr) {
            out->pat = buf + 1;
            out->pat_len = ulen - 1;
            out->kind = RULE_EXT_SIMPLE;
        } else {
            out->pat = buf;
            out->pat_len = ulen;
            out->kind = RULE_SUFFIX_NAME;
        }
        return true;
    }

    if (raw_len >= 2 && raw[raw_len - 1] == '*' && !has_unescaped_glob_meta(raw, raw_len - 1)) {
        size_t bs = 0;
        for (size_t k = raw_len - 1; k > 0 && raw[k - 1] == '\\'; --k) {
            bs++;
        }
        if ((bs & 1u) == 0) {
            char *buf = (char *)crg_arena_alloc_aligned(arena, raw_len, 1);
            if (buf == nullptr) {
                return false;
            }
            out->pat_len = unescape_literal(raw, raw_len - 1, buf);
            out->pat = buf;
            out->kind = RULE_PREFIX_NAME;
            return true;
        }
    }

    if (raw_len >= 3 && raw[0] == '*' && raw[raw_len - 1] == '*' &&
        !has_unescaped_glob_meta(raw + 1, raw_len - 2)) {
        size_t bs = 0;
        for (size_t k = raw_len - 1; k > 1 && raw[k - 1] == '\\'; --k) {
            bs++;
        }
        if ((bs & 1u) == 0) {
            char *buf = (char *)crg_arena_alloc_aligned(arena, raw_len - 1, 1);
            if (buf == nullptr) {
                return false;
            }
            out->pat_len = unescape_literal(raw + 1, raw_len - 2, buf);
            out->pat = buf;
            out->kind = RULE_CONTAINS_NAME;
            return true;
        }
    }

    char *buf = crg_arena_strndup(arena, raw, raw_len);
    if (buf == nullptr) {
        return false;
    }
    out->pat = buf;
    out->pat_len = (uint32_t)raw_len;
    out->kind = RULE_GLOB_NAME;
    return true;
}

static bool ruleset_build_from_parsed(crg_arena_t *arena, const parsed_rule_t *rules, size_t n,
                                      crg_ruleset_t *rs, bool ci) {
    *rs = (crg_ruleset_t){0};
    if (n == 0) {
        return true;
    }

    uint32_t n_exact = 0;
    uint32_t n_ext = 0;
    uint32_t n_misc = 0;
    bool has_anchored = false;
    bool has_negation = false;

    for (size_t i = 0; i < n; ++i) {
        if (rules[i].anchored) {
            has_anchored = true;
        }
        if (rules[i].negated) {
            has_negation = true;
        }
        if (rules[i].kind == RULE_EXACT_NAME) {
            n_exact++;
        } else if (rules[i].kind == RULE_EXT_SIMPLE) {
            n_ext++;
        } else {
            n_misc++;
        }
    }

    if (!ht_init(arena, &rs->exact_ht, n_exact) || !ht_init(arena, &rs->ext_ht, n_ext)) {
        return false;
    }
    if (n_misc > 0) {
        rs->misc = (crg_misc_rule_t *)crg_arena_alloc_aligned(
            arena, (size_t)n_misc * sizeof(crg_misc_rule_t), 8);
        if (rs->misc == nullptr) {
            return false;
        }
    }

    uint32_t mi = 0;
    for (size_t i = 0; i < n; ++i) {
        const parsed_rule_t *r = &rules[i];
        if (r->kind == RULE_EXACT_NAME) {
            ht_insert_ex(&rs->exact_ht, r->pat, r->pat_len, r->rule_idx, r->negated, r->dir_only,
                         ci);
        } else if (r->kind == RULE_EXT_SIMPLE) {
            ht_insert_ex(&rs->ext_ht, r->pat, r->pat_len, r->rule_idx, r->negated, r->dir_only, ci);
        } else {
            rs->misc[mi++] = (crg_misc_rule_t){
                .pat = r->pat,
                .pat_len = r->pat_len,
                .rule_idx = r->rule_idx,
                .kind = r->kind,
                .negated = r->negated,
                .dir_only = r->dir_only,
            };
        }
    }

    rs->num_misc = mi;
    rs->total_rules = (uint32_t)n;
    rs->has_anchored = has_anchored;
    rs->has_negation = has_negation;
    rs->has_any = true;
    return true;
}

static bool ruleset_parse_buffer(crg_arena_t *arena, const char *buf, size_t len,
                                 crg_ruleset_t *rs, bool ci) {
    *rs = (crg_ruleset_t){0};
    if (buf == nullptr || len == 0) {
        return true;
    }

    if (len >= 3 && (unsigned char)buf[0] == 0xEF && (unsigned char)buf[1] == 0xBB &&
        (unsigned char)buf[2] == 0xBF) {
        buf += 3;
        len -= 3;
    }

    parsed_rule_t stack_rules[64] = {0};
    parsed_rule_t *rules = stack_rules;
    size_t cap = 64;
    size_t count = 0;
    bool heap_alloc = false;

    size_t pos = 0;
    int32_t rule_idx = 0;
    while (pos < len) {
        const char *nl = (const char *)memchr(buf + pos, '\n', len - pos);
        size_t line_end = nl ? (size_t)(nl - buf) : len;
        size_t line_len = line_end - pos;

        parsed_rule_t pr = {0};
        if (parse_single_pattern(arena, buf + pos, line_len, true, rule_idx, &pr)) {
            if (count >= cap) {
                size_t ncap = cap * 2;
                parsed_rule_t *nrules = (parsed_rule_t *)malloc(ncap * sizeof(parsed_rule_t));
                if (nrules == nullptr) {
                    if (heap_alloc) {
                        free(rules);
                    }
                    return false;
                }
                memcpy(nrules, rules, count * sizeof(parsed_rule_t));
                if (heap_alloc) {
                    free(rules);
                }
                rules = nrules;
                cap = ncap;
                heap_alloc = true;
            }
            rules[count++] = pr;
            rule_idx++;
        }
        pos = nl ? (line_end + 1) : len;
    }

    bool ok = ruleset_build_from_parsed(arena, rules, count, rs, ci);
    if (heap_alloc) {
        free(rules);
    }
    return ok;
}

// ============================================================================
// File reading helpers for ignore files
// ============================================================================

static char *read_file_fd(int fd, size_t *out_len, int *out_err) {
    *out_len = 0;
    if (out_err != nullptr) {
        *out_err = 0;
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        if (out_err != nullptr) {
            *out_err = errno;
        }
        return nullptr;
    }
    if (S_ISDIR(st.st_mode)) {
        if (out_err != nullptr) {
            *out_err = EISDIR;
        }
        return nullptr;
    }
    if (!S_ISREG(st.st_mode)) {
        if (out_err != nullptr) {
            *out_err = EINVAL;
        }
        return nullptr;
    }
    if (st.st_size <= 0) {
        return nullptr;
    }
    size_t sz = (size_t)st.st_size;
    if (sz > CRG_IGNORE_MAX_FILE_BYTES) {
        sz = CRG_IGNORE_MAX_FILE_BYTES;
    }
    char *buf = (char *)malloc(sz);
    if (buf == nullptr) {
        if (out_err != nullptr) {
            *out_err = ENOMEM;
        }
        return nullptr;
    }
    size_t total = 0;
    while (total < sz) {
        ssize_t n = read(fd, buf + total, sz - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (out_err != nullptr) {
                *out_err = errno;
            }
            free(buf);
            return nullptr;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
    if (total == 0) {
        free(buf);
        return nullptr;
    }
    *out_len = total;
    return buf;
}

static char *read_file_at(int dirfd, const char *rel_name, size_t *out_len, int *out_err) {
    *out_len = 0;
    if (out_err != nullptr) {
        *out_err = 0;
    }
    int fd = openat(dirfd, rel_name, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (out_err != nullptr) {
            *out_err = errno;
        }
        return nullptr;
    }
    char *buf = read_file_fd(fd, out_len, out_err);
    close(fd);
    return buf;
}

static char *read_file_path(const char *path, size_t *out_len, int *out_err) {
    *out_len = 0;
    if (out_err != nullptr) {
        *out_err = 0;
    }
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (out_err != nullptr) {
            *out_err = errno;
        }
        return nullptr;
    }
    char *buf = read_file_fd(fd, out_len, out_err);
    close(fd);
    return buf;
}

static bool load_ruleset_fd(crg_arena_t *arena, int fd, crg_ruleset_t *rs, bool ci) {
    if (fd < 0) {
        return false;
    }
    size_t len = 0;
    char *buf = read_file_fd(fd, &len, nullptr);
    if (buf == nullptr) {
        return false;
    }
    bool ok = ruleset_parse_buffer(arena, buf, len, rs, ci);
    free(buf);
    return ok && rs->has_any;
}

static bool load_ruleset_at(crg_arena_t *arena, int dirfd, const char *rel_name,
                            crg_ruleset_t *rs, bool show_errors, const char *dir_display, bool ci) {
    size_t len = 0;
    int err = 0;
    char *buf = read_file_at(dirfd, rel_name, &len, &err);
    if (buf == nullptr) {
        if (show_errors && err != 0 && err != ENOENT && err != ENOTDIR) {
            if (dir_display == nullptr || dir_display[0] == '\0') {
                fprintf(stderr, "crg: %s: %s\n", rel_name, strerror(err));
            } else if (dir_display[0] == '/' && dir_display[1] == '\0') {
                fprintf(stderr, "crg: /%s: %s\n", rel_name, strerror(err));
            } else {
                fprintf(stderr, "crg: %s/%s: %s\n", dir_display, rel_name, strerror(err));
            }
        }
        return false;
    }
    bool ok = ruleset_parse_buffer(arena, buf, len, rs, ci);
    free(buf);
    return ok && rs->has_any;
}

static bool load_ruleset_path(crg_arena_t *arena, const char *path, crg_ruleset_t *rs,
                              bool show_errors, bool ci) {
    size_t len = 0;
    int err = 0;
    char *buf = read_file_path(path, &len, &err);
    if (buf == nullptr) {
        if (show_errors && err != 0) {
            fprintf(stderr, "crg: %s: %s\n", path, strerror(err));
        }
        return false;
    }
    bool ok = ruleset_parse_buffer(arena, buf, len, rs, ci);
    free(buf);
    return ok && rs->has_any;
}

static bool parse_first_line_trimmed(const char *buf, size_t len, char *out, size_t out_cap) {
    size_t p = 0;
    while (p < len && (buf[p] == ' ' || buf[p] == '\t')) {
        p++;
    }
    size_t end = p;
    while (end < len && buf[end] != '\n' && buf[end] != '\r') {
        end++;
    }
    while (end > p && (buf[end - 1] == ' ' || buf[end - 1] == '\t')) {
        end--;
    }
    size_t glen = end - p;
    if (glen == 0 || glen >= out_cap) {
        return false;
    }
    memcpy(out, buf + p, glen);
    out[glen] = '\0';
    return true;
}

static bool parse_gitdir_file_buf(const char *buf, size_t len, char *out, size_t out_cap) {
    if (len < 7 || memcmp(buf, "gitdir:", 7) != 0) {
        return false;
    }
    return parse_first_line_trimmed(buf + 7, len - 7, out, out_cap);
}

static bool load_git_exclude_at(crg_arena_t *arena, int dirfd, crg_ruleset_t *rs, bool show_errors,
                                const char *dir_display, bool ci) {
    if (load_ruleset_at(arena, dirfd, ".git/info/exclude", rs, show_errors, dir_display, ci)) {
        return true;
    }
    size_t len = 0;
    char *buf = read_file_at(dirfd, ".git", &len, nullptr);
    if (buf == nullptr) {
        return false;
    }
    char gitdir[PATH_MAX];
    bool ok = parse_gitdir_file_buf(buf, len, gitdir, sizeof(gitdir));
    free(buf);
    if (!ok) {
        return false;
    }

    // Resolve real_gitdir: absolute, CWD-relative (matches ripgrep's resolve_git_commondir),
    // or worktree-dir-relative.
    char real_gitdir[PATH_MAX];
    if (gitdir[0] == '/') {
        snprintf(real_gitdir, sizeof(real_gitdir), "%s", gitdir);
    } else {
        struct stat st;
        if (stat(gitdir, &st) == 0 && S_ISDIR(st.st_mode)) {
            snprintf(real_gitdir, sizeof(real_gitdir), "%s", gitdir);
        } else if (dir_display != nullptr && dir_display[0] != '\0') {
            int n = snprintf(real_gitdir, sizeof(real_gitdir), "%s/%s",
                             (dir_display[0] == '/' && dir_display[1] == '\0') ? "" : dir_display,
                             gitdir);
            if (n <= 0 || (size_t)n >= sizeof(real_gitdir)) {
                return false;
            }
        } else {
            snprintf(real_gitdir, sizeof(real_gitdir), "%s", gitdir);
        }
    }

    // Linked git worktrees have a `commondir` file pointing to the shared `.git` directory
    // containing `info/exclude`.
    char commondir_file[PATH_MAX];
    int cn = snprintf(commondir_file, sizeof(commondir_file), "%s/commondir", real_gitdir);
    if (cn > 0 && (size_t)cn < sizeof(commondir_file)) {
        size_t cd_len = 0;
        char *cd_buf = read_file_path(commondir_file, &cd_len, nullptr);
        if (cd_buf != nullptr) {
            char cd_rel[PATH_MAX];
            bool cd_ok = parse_first_line_trimmed(cd_buf, cd_len, cd_rel, sizeof(cd_rel));
            free(cd_buf);
            if (cd_ok) {
                char excl_path[PATH_MAX];
                int en = 0;
                if (cd_rel[0] == '/') {
                    en = snprintf(excl_path, sizeof(excl_path), "%s/info/exclude", cd_rel);
                } else {
                    en = snprintf(excl_path, sizeof(excl_path), "%s/%s/info/exclude", real_gitdir,
                                  cd_rel);
                }
                if (en > 0 && (size_t)en < sizeof(excl_path)) {
                    if (load_ruleset_path(arena, excl_path, rs, false, ci)) {
                        return true;
                    }
                }
            }
        }
    }

    // Fallback for non-worktree `.git` file (e.g. git submodules)
    char excl_path[PATH_MAX];
    int n = snprintf(excl_path, sizeof(excl_path), "%s/info/exclude", real_gitdir);
    if (n <= 0 || (size_t)n >= sizeof(excl_path)) {
        return false;
    }
    return load_ruleset_path(arena, excl_path, rs, false, ci);
}

static bool find_excludesfile_in_gitconfig(const char *cfg_path, char *out_path, size_t out_cap) {
    size_t len = 0;
    char *buf = read_file_path(cfg_path, &len, nullptr);
    if (buf == nullptr) {
        return false;
    }
    bool in_core = false;
    bool found = false;
    size_t pos = 0;
    while (pos < len) {
        const char *nl = (const char *)memchr(buf + pos, '\n', len - pos);
        size_t line_end = nl ? (size_t)(nl - buf) : len;
        size_t s = pos;
        size_t e = line_end;
        while (s < e && (buf[s] == ' ' || buf[s] == '\t' || buf[s] == '\r')) {
            s++;
        }
        while (e > s && (buf[e - 1] == ' ' || buf[e - 1] == '\t' || buf[e - 1] == '\r')) {
            e--;
        }
        if (s < e && buf[s] != '#' && buf[s] != ';') {
            if (buf[s] == '[') {
                size_t close = s + 1;
                while (close < e && buf[close] != ']') {
                    close++;
                }
                size_t slen = close - (s + 1);
                in_core = (slen == 4 && crg_simd_eq_ci(buf + s + 1, "core", 4));
            } else if (in_core) {
                const char *eq = (const char *)memchr(buf + s, '=', e - s);
                if (eq != nullptr) {
                    size_t ks = s;
                    size_t ke = (size_t)(eq - buf);
                    while (ke > ks && (buf[ke - 1] == ' ' || buf[ke - 1] == '\t')) {
                        ke--;
                    }
                    if (ke - ks == 12 && crg_simd_eq_ci(buf + ks, "excludesfile", 12)) {
                        size_t vs = (size_t)(eq - buf) + 1;
                        size_t ve = e;
                        while (vs < ve && (buf[vs] == ' ' || buf[vs] == '\t')) {
                            vs++;
                        }
                        if (vs < ve && buf[vs] == '"') {
                            vs++;
                            size_t q = vs;
                            while (q < ve && buf[q] != '"') {
                                q++;
                            }
                            ve = q;
                        } else {
                            for (size_t c = vs; c < ve; ++c) {
                                if (buf[c] == '#' || buf[c] == ';') {
                                    ve = c;
                                    break;
                                }
                            }
                            while (ve > vs && (buf[ve - 1] == ' ' || buf[ve - 1] == '\t')) {
                                ve--;
                            }
                        }
                        size_t vlen = ve - vs;
                        if (vlen > 0 && vlen < out_cap) {
                            memcpy(out_path, buf + vs, vlen);
                            out_path[vlen] = '\0';
                            found = true;
                        }
                    }
                }
            }
        }
        pos = nl ? (line_end + 1) : len;
    }
    free(buf);
    return found;
}

static void load_global_gitignore(crg_ignore_ctx_t *ctx) {
    const char *home = getenv("HOME");
    const char *xdg = getenv("XDG_CONFIG_HOME");
    char cfg_path[PATH_MAX];
    char excl_raw[PATH_MAX];
    char excl_path[PATH_MAX];
    bool has_excl = false;

    if (xdg != nullptr && xdg[0] != '\0') {
        int n = snprintf(cfg_path, sizeof(cfg_path), "%s/git/config", xdg);
        if (n > 0 && (size_t)n < sizeof(cfg_path)) {
            if (find_excludesfile_in_gitconfig(cfg_path, excl_raw, sizeof(excl_raw))) {
                has_excl = true;
            }
        }
    } else if (home != nullptr && home[0] != '\0') {
        int n = snprintf(cfg_path, sizeof(cfg_path), "%s/.config/git/config", home);
        if (n > 0 && (size_t)n < sizeof(cfg_path)) {
            if (find_excludesfile_in_gitconfig(cfg_path, excl_raw, sizeof(excl_raw))) {
                has_excl = true;
            }
        }
    }

    if (home != nullptr && home[0] != '\0') {
        int n = snprintf(cfg_path, sizeof(cfg_path), "%s/.gitconfig", home);
        if (n > 0 && (size_t)n < sizeof(cfg_path)) {
            if (find_excludesfile_in_gitconfig(cfg_path, excl_raw, sizeof(excl_raw))) {
                has_excl = true;
            }
        }
    }

    if (has_excl) {
        if (excl_raw[0] == '~' && (excl_raw[1] == '/' || excl_raw[1] == '\0') &&
            home != nullptr && home[0] != '\0') {
            int n = snprintf(excl_path, sizeof(excl_path), "%s%s", home, excl_raw + 1);
            if (n > 0 && (size_t)n < sizeof(excl_path)) {
                (void)load_ruleset_path(&ctx->arena, excl_path, &ctx->global_gitignore, false,
                                        ctx->ignore_file_ci);
                return;
            }
        } else {
            (void)load_ruleset_path(&ctx->arena, excl_raw, &ctx->global_gitignore, false,
                                    ctx->ignore_file_ci);
            return;
        }
    }

    if (xdg != nullptr && xdg[0] != '\0') {
        int n = snprintf(excl_path, sizeof(excl_path), "%s/git/ignore", xdg);
        if (n > 0 && (size_t)n < sizeof(excl_path)) {
            if (load_ruleset_path(&ctx->arena, excl_path, &ctx->global_gitignore, false,
                                  ctx->ignore_file_ci)) {
                return;
            }
        }
    }
    if (home != nullptr && home[0] != '\0') {
        int n = snprintf(excl_path, sizeof(excl_path), "%s/.config/git/ignore", home);
        if (n > 0 && (size_t)n < sizeof(excl_path)) {
            if (load_ruleset_path(&ctx->arena, excl_path, &ctx->global_gitignore, false,
                                  ctx->ignore_file_ci)) {
                return;
            }
        }
        n = snprintf(excl_path, sizeof(excl_path), "%s/.gitignore_global", home);
        if (n > 0 && (size_t)n < sizeof(excl_path)) {
            (void)load_ruleset_path(&ctx->arena, excl_path, &ctx->global_gitignore, false,
                                    ctx->ignore_file_ci);
        }
    }
}

// ============================================================================
// Type filter compilation (-t / -T) into O(1) hash tables + fallback globs
// ============================================================================

static void type_filter_count_entry(const crg_type_entry_t *e, uint32_t *n_ext, uint32_t *n_exact,
                                    uint32_t *n_misc, bool *match_all) {
    for (size_t j = 0; j < e->glob_count; ++j) {
        const char *g = e->globs[j];
        size_t glen = strlen(g);
        if (glen == 1 && g[0] == '*') {
            *match_all = true;
            return;
        }
        if (glen >= 3 && g[0] == '*' && g[1] == '.' && !has_unescaped_glob_meta(g + 2, glen - 2) &&
            memchr(g + 2, '.', glen - 2) == nullptr && memchr(g + 2, '/', glen - 2) == nullptr) {
            (*n_ext)++;
        } else if (!has_unescaped_glob_meta(g, glen) && memchr(g, '/', glen) == nullptr) {
            (*n_exact)++;
        } else {
            (*n_misc)++;
        }
    }
}

static void type_filter_add_entry(crg_arena_t *arena, const crg_type_entry_t *e,
                                  crg_type_filter_t *out, uint32_t n_misc, uint32_t *gi) {
    for (size_t j = 0; j < e->glob_count; ++j) {
        const char *g = e->globs[j];
        size_t glen = strlen(g);
        if (glen >= 3 && g[0] == '*' && g[1] == '.' && !has_unescaped_glob_meta(g + 2, glen - 2) &&
            memchr(g + 2, '.', glen - 2) == nullptr && memchr(g + 2, '/', glen - 2) == nullptr) {
            char *ext_dup = crg_arena_strndup(arena, g + 2, glen - 2);
            if (ext_dup != nullptr) {
                ht_insert(&out->ext_ht, ext_dup, (uint32_t)(glen - 2), 0, false, false);
            }
        } else if (!has_unescaped_glob_meta(g, glen) && memchr(g, '/', glen) == nullptr) {
            char *name_dup = crg_arena_strndup(arena, g, glen);
            if (name_dup != nullptr) {
                ht_insert(&out->exact_ht, name_dup, (uint32_t)glen, 0, false, false);
            }
        } else if (out->globs != nullptr && out->glob_lens != nullptr && *gi < n_misc) {
            char *gdup = crg_arena_strndup(arena, g, glen);
            if (gdup != nullptr) {
                out->globs[*gi] = gdup;
                out->glob_lens[*gi] = (uint32_t)glen;
                (*gi)++;
            }
        }
    }
}

static void compile_type_filter(crg_arena_t *arena, crg_type_table_t *tt, char *const *names,
                                size_t name_count, bool show_errors, crg_type_filter_t *out) {
    *out = (crg_type_filter_t){0};
    if (names == nullptr || name_count == 0) {
        return;
    }
    out->active = true;

    // Count globs across requested types ("all" expands to every defined type in tt)
    uint32_t n_ext = 0;
    uint32_t n_exact = 0;
    uint32_t n_misc = 0;
    bool match_all = false;
    for (size_t i = 0; i < name_count; ++i) {
        if (names[i] == nullptr) {
            continue;
        }
        if (strcmp(names[i], "all") == 0) {
            for (size_t k = 0; k < tt->count; ++k) {
                type_filter_count_entry(&tt->entries[k], &n_ext, &n_exact, &n_misc, &match_all);
                if (match_all) {
                    out->match_all = true;
                    return;
                }
            }
            continue;
        }
        crg_type_entry_t *e = type_table_find(tt, names[i], strlen(names[i]));
        if (e == nullptr) {
            if (show_errors) {
                fprintf(stderr, "crg: unrecognized file type: %s\n", names[i]);
            }
            continue;
        }
        type_filter_count_entry(e, &n_ext, &n_exact, &n_misc, &match_all);
        if (match_all) {
            out->match_all = true;
            return;
        }
    }
    if (n_ext == 0 && n_exact == 0 && n_misc == 0) {
        return;
    }

    (void)ht_init(arena, &out->ext_ht, n_ext);
    (void)ht_init(arena, &out->exact_ht, n_exact);
    if (n_misc > 0) {
        out->globs = (const char **)crg_arena_alloc_aligned(
            arena, (size_t)n_misc * sizeof(const char *), 8);
        out->glob_lens =
            (uint32_t *)crg_arena_alloc_aligned(arena, (size_t)n_misc * sizeof(uint32_t), 4);
    }

    uint32_t gi = 0;
    for (size_t i = 0; i < name_count; ++i) {
        if (names[i] == nullptr) {
            continue;
        }
        if (strcmp(names[i], "all") == 0) {
            for (size_t k = 0; k < tt->count; ++k) {
                type_filter_add_entry(arena, &tt->entries[k], out, n_misc, &gi);
            }
            continue;
        }
        crg_type_entry_t *e = type_table_find(tt, names[i], strlen(names[i]));
        if (e == nullptr) {
            continue;
        }
        type_filter_add_entry(arena, e, out, n_misc, &gi);
    }
    out->glob_count = gi;
}

static bool type_filter_matches(const crg_type_filter_t *tf, const char *name, size_t name_len,
                                uint64_t name_hash, const char *ext, size_t ext_len,
                                uint64_t ext_hash) {
    if (tf->match_all) {
        return true;
    }
    int32_t dummy_idx = 0;
    bool dummy_neg = false;
    if (tf->ext_ht.slots != nullptr && ext_len > 0) {
        if (ht_lookup(&tf->ext_ht, ext, (uint32_t)ext_len, ext_hash, false, &dummy_idx,
                      &dummy_neg)) {
            return true;
        }
    }
    if (tf->exact_ht.slots != nullptr) {
        if (ht_lookup(&tf->exact_ht, name, (uint32_t)name_len, name_hash, false, &dummy_idx,
                      &dummy_neg)) {
            return true;
        }
    }
    for (uint32_t i = 0; i < tf->glob_count; ++i) {
        if (crg_glob_match_impl(tf->globs[i], tf->glob_lens[i], name, name_len, false, false)) {
            return true;
        }
    }
    return false;
}

// ============================================================================
// Frame lifecycle & ancestor initialization
// ============================================================================

void crg_ignore_frame_retain(crg_ignore_frame_t *f) {
    if (f != nullptr) {
        atomic_fetch_add_explicit(&f->refcount, 1, memory_order_relaxed);
    }
}

void crg_ignore_frame_release(crg_ignore_frame_t *f) {
    while (f != nullptr) {
        if (atomic_fetch_sub_explicit(&f->refcount, 1, memory_order_acq_rel) != 1) {
            return;
        }
        crg_ignore_frame_t *parent = f->parent;
        crg_arena_destroy(&f->arena);
        free(f);
        f = parent;
    }
}

static crg_ignore_frame_t *alloc_frame(crg_ignore_frame_t *parent, bool in_git, bool is_git_root) {
    crg_ignore_frame_t *f = nullptr;
    if (posix_memalign((void **)&f, CRG_CACHE_LINE, sizeof(crg_ignore_frame_t)) != 0 ||
        f == nullptr) {
        return nullptr;
    }
    memset(f, 0, sizeof(crg_ignore_frame_t));
    atomic_init(&f->refcount, 1);
    crg_arena_init(&f->arena, 4096);
    f->parent = parent;
    if (parent != nullptr) {
        crg_ignore_frame_retain(parent);
        f->cwd_prefix = parent->cwd_prefix;
        f->cwd_prefix_len = parent->cwd_prefix_len;
    }
    f->in_git = in_git;
    f->is_git_root = is_git_root;
    return f;
}

static void frame_finalize_links(crg_ignore_frame_t *f) {
    const crg_ignore_frame_t *p = f->parent;
    if (f->rgignore.has_any) {
        f->top_rgignore = f;
        f->prev_rgignore = p ? p->top_rgignore : nullptr;
    } else {
        f->top_rgignore = p ? p->top_rgignore : nullptr;
    }

    if (f->ignore.has_any) {
        f->top_ignore = f;
        f->prev_ignore = p ? p->top_ignore : nullptr;
    } else {
        f->top_ignore = p ? p->top_ignore : nullptr;
    }

    if (f->is_git_root) {
        f->top_gitignore = f->gitignore.has_any ? f : nullptr;
        f->prev_gitignore = nullptr;
        f->top_git_exclude = f->git_exclude.has_any ? f : nullptr;
        f->prev_git_exclude = nullptr;
    } else {
        if (f->gitignore.has_any) {
            f->top_gitignore = f;
            f->prev_gitignore = p ? p->top_gitignore : nullptr;
        } else {
            f->top_gitignore = p ? p->top_gitignore : nullptr;
        }

        if (f->git_exclude.has_any) {
            f->top_git_exclude = f;
            f->prev_git_exclude = p ? p->top_git_exclude : nullptr;
        } else {
            f->top_git_exclude = p ? p->top_git_exclude : nullptr;
        }
    }

    bool own_neg = f->rgignore.has_negation || f->ignore.has_negation ||
                   f->gitignore.has_negation || f->git_exclude.has_negation;
    bool own_anchored = f->rgignore.has_anchored || f->ignore.has_anchored ||
                        f->gitignore.has_anchored || f->git_exclude.has_anchored;
    if (f->is_git_root) {
        bool anc_neg = false;
        bool anc_anchored = false;
        for (const crg_ignore_frame_t *it = f->top_rgignore;
             it != nullptr && !(anc_neg && anc_anchored); it = it->prev_rgignore) {
            anc_neg = anc_neg || it->rgignore.has_negation;
            anc_anchored = anc_anchored || it->rgignore.has_anchored;
        }
        for (const crg_ignore_frame_t *it = f->top_ignore;
             it != nullptr && !(anc_neg && anc_anchored); it = it->prev_ignore) {
            anc_neg = anc_neg || it->ignore.has_negation;
            anc_anchored = anc_anchored || it->ignore.has_anchored;
        }
        f->has_negation = own_neg || anc_neg;
        f->chain_has_anchored = own_anchored || anc_anchored;
    } else {
        f->has_negation = own_neg || (p != nullptr && p->has_negation);
        f->chain_has_anchored = own_anchored || (p != nullptr && p->chain_has_anchored);
    }
}

static bool dir_has_git_entry(const char *dir_path) {
    char buf[PATH_MAX];
    int n = snprintf(buf, sizeof(buf), "%s/.git",
                     (dir_path[0] == '/' && dir_path[1] == '\0') ? "" : dir_path);
    if (n <= 0 || (size_t)n >= sizeof(buf)) {
        return false;
    }
    struct stat st;
    return lstat(buf, &st) == 0 && (S_ISDIR(st.st_mode) || S_ISREG(st.st_mode));
}

static void compute_cwd_relation(crg_ignore_ctx_t *ctx) {
    if (ctx->cwd_len == 0 || ctx->root_abs_len == 0) {
        return;
    }
    const char *root = ctx->root_abs;
    size_t rlen = ctx->root_abs_len;
    const char *cwd = ctx->cwd;
    size_t clen = ctx->cwd_len;

    if (rlen == clen && memcmp(root, cwd, rlen) == 0) {
        return;
    }

    // Case 1: root_abs is strictly under cwd -> prepend relative path from cwd to root_abs
    if (rlen > clen && memcmp(root, cwd, clen) == 0 && (clen == 1 || root[clen] == '/')) {
        size_t off = (clen == 1) ? 1 : (clen + 1);
        size_t plen = rlen - off;
        if (plen > 0) {
            char *p = (char *)crg_arena_alloc_aligned(&ctx->arena, plen + 2, 1);
            if (p != nullptr) {
                memcpy(p, root + off, plen);
                p[plen] = '/';
                p[plen + 1] = '\0';
                ctx->cwd_prefix = p;
                ctx->cwd_prefix_len = (uint32_t)(plen + 1);
            }
        }
        return;
    }

    // Case 2: cwd is strictly under root_abs -> strip relative path from root_abs to cwd
    if (clen > rlen && memcmp(cwd, root, rlen) == 0 && (rlen == 1 || cwd[rlen] == '/')) {
        size_t off = (rlen == 1) ? 1 : (rlen + 1);
        size_t slen = clen - off;
        if (slen > 0) {
            char *p = (char *)crg_arena_alloc_aligned(&ctx->arena, slen + 2, 1);
            if (p != nullptr) {
                memcpy(p, cwd + off, slen);
                p[slen] = '/';
                p[slen + 1] = '\0';
                ctx->cwd_strip_prefix = p;
                ctx->cwd_strip_prefix_len = (uint32_t)(slen + 1);
            }
        }
        return;
    }

    // Case 3: disjoint trees
    ctx->cwd_disjoint = true;
}

static bool resolve_root_abs(const char *root_dir, const char *cwd, size_t cwd_len, char *out,
                             size_t out_cap, size_t *out_len) {
    *out_len = 0;
    if (root_dir == nullptr || root_dir[0] == '\0') {
        return false;
    }
    char resolved[PATH_MAX];
    if (realpath(root_dir, resolved) != nullptr) {
        size_t len = strlen(resolved);
        while (len > 1 && resolved[len - 1] == '/') {
            resolved[--len] = '\0';
        }
        if (len < out_cap) {
            memcpy(out, resolved, len + 1);
            *out_len = len;
            return true;
        }
    }
    if (root_dir[0] == '/') {
        size_t len = strlen(root_dir);
        if (len >= out_cap) {
            return false;
        }
        memcpy(out, root_dir, len + 1);
        while (len > 1 && out[len - 1] == '/') {
            out[--len] = '\0';
        }
        *out_len = len;
        return true;
    }
    if (cwd_len == 0) {
        return false;
    }
    if (strcmp(root_dir, ".") == 0) {
        if (cwd_len >= out_cap) {
            return false;
        }
        memcpy(out, cwd, cwd_len + 1);
        *out_len = cwd_len;
        return true;
    }
    int n = snprintf(out, out_cap, "%s/%s", (cwd_len == 1 && cwd[0] == '/') ? "" : cwd, root_dir);
    if (n <= 0 || (size_t)n >= out_cap) {
        return false;
    }
    size_t len = (size_t)n;
    while (len > 1 && out[len - 1] == '/') {
        out[--len] = '\0';
    }
    *out_len = len;
    return true;
}

static crg_ignore_frame_t *init_root_frame(crg_ignore_ctx_t *ctx, bool root_in_git_repo) {
    if (ctx->root_abs_len == 0) {
        if (root_in_git_repo) {
            crg_ignore_frame_t *f = alloc_frame(nullptr, true, false);
            if (f != nullptr) {
                frame_finalize_links(f);
            }
            return f;
        }
        return nullptr;
    }

    const char *norm_root = ctx->root_abs;
    size_t rlen = ctx->root_abs_len;

    if (ctx->no_ignore) {
        return nullptr;
    }

    size_t dir_lens[CRG_IGNORE_MAX_PARENTS];
    size_t num_dirs = 0;
    size_t cur_len = rlen;
    while (num_dirs < CRG_IGNORE_MAX_PARENTS) {
        dir_lens[num_dirs++] = cur_len;
        if (cur_len <= 1) {
            break;
        }
        size_t slash = cur_len - 1;
        while (slash > 0 && norm_root[slash] != '/') {
            slash--;
        }
        cur_len = (slash == 0) ? 1 : slash;
    }

    int git_root_idx = -1;
    char tmp_dir[PATH_MAX];
    for (size_t i = 0; i < num_dirs; ++i) {
        memcpy(tmp_dir, norm_root, dir_lens[i]);
        tmp_dir[dir_lens[i]] = '\0';
        if (dir_has_git_entry(tmp_dir)) {
            git_root_idx = (int)i;
            break;
        }
    }

    bool in_git = (git_root_idx >= 0) || root_in_git_repo;

    crg_ignore_frame_t *chain = nullptr;
    size_t start_i = ctx->no_ignore_parent ? 0 : (num_dirs - 1);

    if (ctx->no_ignore_parent && git_root_idx > 0 && !ctx->no_ignore_vcs &&
        !ctx->no_ignore_exclude) {
        size_t gi = (size_t)git_root_idx;
        memcpy(tmp_dir, norm_root, dir_lens[gi]);
        tmp_dir[dir_lens[gi]] = '\0';
        int dfd = open(tmp_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dfd >= 0) {
            crg_ignore_frame_t *gf = alloc_frame(nullptr, true, true);
            if (gf != nullptr) {
                if (load_git_exclude_at(&gf->arena, dfd, &gf->git_exclude, ctx->show_errors,
                                        tmp_dir, ctx->ignore_file_ci)) {
                    size_t pref_off = (dir_lens[gi] == 1) ? 1 : (dir_lens[gi] + 1);
                    size_t pref_len = rlen - pref_off;
                    char *pref = (char *)crg_arena_alloc_aligned(&gf->arena, pref_len + 2, 1);
                    if (pref != nullptr) {
                        memcpy(pref, norm_root + pref_off, pref_len);
                        pref[pref_len] = '/';
                        pref[pref_len + 1] = '\0';
                        gf->prefix_from_owner = pref;
                        gf->prefix_len = (uint32_t)(pref_len + 1);
                    }
                    frame_finalize_links(gf);
                    chain = gf;
                } else {
                    crg_ignore_frame_release(gf);
                }
            }
            close(dfd);
        }
    }

    for (size_t rev = start_i + 1; rev > 0; --rev) {
        size_t i = rev - 1;
        bool is_root_dir = (i == 0);
        bool is_git_here = (git_root_idx == (int)i);
        bool inside_git_here =
            (git_root_idx >= 0 && (int)i <= git_root_idx) || (is_root_dir && root_in_git_repo);

        memcpy(tmp_dir, norm_root, dir_lens[i]);
        tmp_dir[dir_lens[i]] = '\0';
        int dfd = open(tmp_dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dfd < 0) {
            continue;
        }

        crg_ignore_frame_t *f = alloc_frame(chain, inside_git_here, is_git_here);
        if (f == nullptr) {
            close(dfd);
            continue;
        }

        bool any_loaded = false;
        if (!ctx->no_ignore_dot) {
            if (load_ruleset_at(&f->arena, dfd, ".rgignore", &f->rgignore, ctx->show_errors,
                                tmp_dir, ctx->ignore_file_ci)) {
                any_loaded = true;
            }
            if (load_ruleset_at(&f->arena, dfd, ".ignore", &f->ignore, ctx->show_errors, tmp_dir,
                                ctx->ignore_file_ci)) {
                any_loaded = true;
            }
        }
        if (!ctx->no_ignore_vcs && (inside_git_here || (!in_git && !ctx->require_git))) {
            if (load_ruleset_at(&f->arena, dfd, ".gitignore", &f->gitignore, ctx->show_errors,
                                tmp_dir, ctx->ignore_file_ci)) {
                any_loaded = true;
            }
        }
        if (is_git_here && !ctx->no_ignore_vcs && !ctx->no_ignore_exclude) {
            if (load_git_exclude_at(&f->arena, dfd, &f->git_exclude, ctx->show_errors, tmp_dir,
                                    ctx->ignore_file_ci)) {
                any_loaded = true;
            }
        }
        close(dfd);

        bool keep = any_loaded || (is_root_dir && in_git && (chain == nullptr || !chain->in_git));
        if (!keep) {
            crg_ignore_frame_release(f);
            continue;
        }

        if (i > 0) {
            size_t pref_off = (dir_lens[i] == 1) ? 1 : (dir_lens[i] + 1);
            size_t pref_len = rlen - pref_off;
            char *pref = (char *)crg_arena_alloc_aligned(&f->arena, pref_len + 2, 1);
            if (pref != nullptr) {
                memcpy(pref, norm_root + pref_off, pref_len);
                pref[pref_len] = '/';
                pref[pref_len + 1] = '\0';
                f->prefix_from_owner = pref;
                f->prefix_len = (uint32_t)(pref_len + 1);
            }
        }

        frame_finalize_links(f);
        if (chain != nullptr) {
            crg_ignore_frame_release(chain);
        }
        chain = f;
    }

    return chain;
}

static void compile_cli_globs(crg_ignore_ctx_t *ctx, const crg_config_t *cfg) {
    if (cfg == nullptr || cfg->glob_count == 0) {
        return;
    }
    ctx->cli_globs = (crg_cli_glob_t *)crg_arena_alloc_aligned(
        &ctx->arena, cfg->glob_count * sizeof(crg_cli_glob_t), 8);
    if (ctx->cli_globs == nullptr) {
        return;
    }

    size_t count = 0;
    for (size_t i = 0; i < cfg->glob_count; ++i) {
        const char *raw = cfg->globs[i].pattern;
        if (raw == nullptr || raw[0] == '\0') {
            continue;
        }
        size_t raw_len = strlen(raw);
        bool negated = false;
        if (raw[0] == '!') {
            negated = true;
            raw++;
            raw_len--;
            if (raw_len == 0) {
                continue;
            }
        }
        bool dir_only = false;
        if (raw_len > 0 && raw[raw_len - 1] == '/') {
            dir_only = true;
            while (raw_len > 0 && raw[raw_len - 1] == '/') {
                raw_len--;
            }
            if (raw_len == 0) {
                continue;
            }
        }
        bool anchored = false;
        if (raw[0] == '/') {
            anchored = true;
            while (raw_len > 0 && raw[0] == '/') {
                raw++;
                raw_len--;
            }
            if (raw_len == 0) {
                continue;
            }
        } else if (raw_len >= 3 && raw[0] == '*' && raw[1] == '*' && raw[2] == '/') {
            const char *after = raw + 3;
            size_t after_len = raw_len - 3;
            while (after_len >= 3 && after[0] == '*' && after[1] == '*' && after[2] == '/') {
                after += 3;
                after_len -= 3;
            }
            if (after_len == 0) {
                continue;
            }
            if (memchr(after, '/', after_len) == nullptr) {
                raw = after;
                raw_len = after_len;
                anchored = false;
            } else {
                anchored = true;
            }
        } else if (memchr(raw, '/', raw_len) != nullptr) {
            anchored = true;
        }

        char *pdup = crg_arena_strndup(&ctx->arena, raw, raw_len);
        if (pdup == nullptr) {
            continue;
        }
        ctx->cli_globs[count++] = (crg_cli_glob_t){
            .pat = pdup,
            .pat_len = (uint32_t)raw_len,
            .negated = negated,
            .dir_only = dir_only,
            .anchored = anchored,
            .ci = cfg->globs[i].case_insensitive || cfg->glob_case_insensitive,
        };
        if (anchored) {
            ctx->has_anchored_global = true;
        }
        if (!negated) {
            ctx->has_positive_cli_glob = true;
        }
    }
    ctx->cli_glob_count = count;
}

crg_ignore_ctx_t *crg_ignore_ctx_new(const crg_config_t *cfg, const char *root_dir,
                                     bool root_in_git_repo) {
    crg_ignore_ctx_t *ctx = (crg_ignore_ctx_t *)calloc(1, sizeof(crg_ignore_ctx_t));
    if (ctx == nullptr) {
        return nullptr;
    }
    crg_arena_init(&ctx->arena, 16384);

    if (getcwd(ctx->cwd, sizeof(ctx->cwd)) != nullptr) {
        char cwd_real[PATH_MAX];
        if (realpath(ctx->cwd, cwd_real) != nullptr) {
            snprintf(ctx->cwd, sizeof(ctx->cwd), "%s", cwd_real);
        }
        size_t clen = strlen(ctx->cwd);
        while (clen > 1 && ctx->cwd[clen - 1] == '/') {
            ctx->cwd[--clen] = '\0';
        }
        ctx->cwd_len = clen;
    }

    (void)resolve_root_abs(root_dir, ctx->cwd, ctx->cwd_len, ctx->root_abs, sizeof(ctx->root_abs),
                           &ctx->root_abs_len);
    compute_cwd_relation(ctx);
    ctx->ignore_file_ci = crg_cli_ignore_file_ci();

    if (cfg != nullptr) {
        ctx->no_ignore = cfg->no_ignore;
        ctx->no_ignore_dot = cfg->no_ignore_dot;
        ctx->no_ignore_vcs = cfg->no_ignore_vcs;
        ctx->no_ignore_global = cfg->no_ignore_global;
        ctx->no_ignore_exclude = cfg->no_ignore_exclude;
        ctx->no_ignore_files = cfg->no_ignore_files;
        ctx->no_ignore_parent = cfg->no_ignore_parent;
        ctx->require_git = !cfg->no_require_git;
        ctx->show_errors = cfg->show_errors;

        // Tier 1: -g / --iglob
        compile_cli_globs(ctx, cfg);

        // Tier 7: --ignore-file
        if (!ctx->no_ignore_files && cfg->ignore_file_count > 0) {
            ctx->ignore_files = (crg_ruleset_t *)crg_arena_alloc_aligned(
                &ctx->arena, cfg->ignore_file_count * sizeof(crg_ruleset_t), 8);
            if (ctx->ignore_files != nullptr) {
                size_t loaded = 0;
                for (size_t i = 0; i < cfg->ignore_file_count; ++i) {
                    if (cfg->ignore_files[i] != nullptr) {
                        crg_ruleset_t tmp = {0};
                        if (load_ruleset_path(&ctx->arena, cfg->ignore_files[i], &tmp,
                                              ctx->show_errors, ctx->ignore_file_ci)) {
                            if (tmp.has_anchored) {
                                ctx->has_anchored_global = true;
                            }
                            if (tmp.has_negation) {
                                ctx->has_ignore_file_negation = true;
                            }
                            ctx->ignore_files[loaded++] = tmp;
                        }
                    }
                }
                ctx->num_ignore_files = loaded;
            }
        }

        // Tier 6: Global gitignore
        if (!ctx->no_ignore && !ctx->no_ignore_vcs && !ctx->no_ignore_global) {
            load_global_gitignore(ctx);
            if (ctx->global_gitignore.has_anchored) {
                ctx->has_anchored_global = true;
            }
        }

        // File-type filters (-t / -T)
        if (cfg->type_count > 0 || cfg->type_not_count > 0) {
            crg_type_table_t tt = {0};
            if (type_table_build(&tt, cfg)) {
                compile_type_filter(&ctx->arena, &tt, cfg->types, cfg->type_count,
                                    ctx->show_errors, &ctx->type_inc);
                compile_type_filter(&ctx->arena, &tt, cfg->types_not, cfg->type_not_count,
                                    ctx->show_errors, &ctx->type_exc);
                type_table_destroy(&tt);
            }
        }
    } else {
        ctx->require_git = true;
    }

    ctx->ignore_disabled =
        ctx->no_ignore && (ctx->cli_glob_count == 0) && (ctx->num_ignore_files == 0);

    if (!ctx->ignore_disabled || root_in_git_repo) {
        ctx->root_frame = init_root_frame(ctx, root_in_git_repo);
    }

    return ctx;
}

void crg_ignore_ctx_destroy(crg_ignore_ctx_t *ictx) {
    if (ictx == nullptr) {
        return;
    }
    crg_ignore_frame_release(ictx->root_frame);
    ictx->root_frame = nullptr;
    crg_arena_destroy(&ictx->arena);
    free(ictx);
}

crg_ignore_frame_t *crg_ignore_root_frame(crg_ignore_ctx_t *ictx) {
    return (ictx != nullptr) ? ictx->root_frame : nullptr;
}

static void close_if_valid(int fd) {
    if (fd >= 0) {
        close(fd);
    }
}

crg_ignore_frame_t *crg_ignore_push_dir(crg_ignore_ctx_t *ictx, crg_ignore_frame_t *parent,
                                        const char *dir_rel, size_t dir_rel_len, int rgignore_fd,
                                        int ignore_fd, int gitignore_fd, bool enters_git_repo) {
    if (CRG_UNLIKELY(ictx == nullptr || ictx->no_ignore)) {
        close_if_valid(rgignore_fd);
        close_if_valid(ignore_fd);
        close_if_valid(gitignore_fd);
        return parent;
    }

    if (rgignore_fd < 0 && ignore_fd < 0 && gitignore_fd < 0 && !enters_git_repo) {
        return parent;
    }

    bool parent_in_git = (parent != nullptr) ? parent->in_git : false;
    bool now_in_git = parent_in_git || enters_git_repo;
    bool want_rgignore = (rgignore_fd >= 0) && !ictx->no_ignore_dot;
    bool want_ignore = (ignore_fd >= 0) && !ictx->no_ignore_dot;
    bool want_gitignore =
        (gitignore_fd >= 0) && !ictx->no_ignore_vcs && (now_in_git || !ictx->require_git);
    bool want_git_exclude = enters_git_repo && !ictx->no_ignore_vcs && !ictx->no_ignore_exclude;

    if (!(want_rgignore || want_ignore || want_gitignore || want_git_exclude || enters_git_repo)) {
        close_if_valid(rgignore_fd);
        close_if_valid(ignore_fd);
        close_if_valid(gitignore_fd);
        return parent;
    }

    crg_ignore_frame_t *f = alloc_frame(parent, now_in_git, enters_git_repo);
    if (CRG_UNLIKELY(f == nullptr)) {
        close_if_valid(rgignore_fd);
        close_if_valid(ignore_fd);
        close_if_valid(gitignore_fd);
        return parent;
    }

    bool any_loaded = false;
    if (want_rgignore &&
        load_ruleset_fd(&f->arena, rgignore_fd, &f->rgignore, ictx->ignore_file_ci)) {
        any_loaded = true;
    }
    close_if_valid(rgignore_fd);

    if (want_ignore && load_ruleset_fd(&f->arena, ignore_fd, &f->ignore, ictx->ignore_file_ci)) {
        any_loaded = true;
    }
    close_if_valid(ignore_fd);

    if (want_gitignore &&
        load_ruleset_fd(&f->arena, gitignore_fd, &f->gitignore, ictx->ignore_file_ci)) {
        any_loaded = true;
    }
    close_if_valid(gitignore_fd);

    if (want_git_exclude && ictx->root_abs_len > 0) {
        char dir_full[PATH_MAX];
        int n = 0;
        if (dir_rel != nullptr && dir_rel_len > 0) {
            n = snprintf(dir_full, sizeof(dir_full), "%s/%.*s",
                         (ictx->root_abs_len == 1 && ictx->root_abs[0] == '/') ? ""
                                                                                : ictx->root_abs,
                         (int)dir_rel_len, dir_rel);
        } else {
            n = snprintf(dir_full, sizeof(dir_full), "%s", ictx->root_abs);
        }
        if (n > 0 && (size_t)n < sizeof(dir_full)) {
            int dfd = open(dir_full, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
            if (dfd >= 0) {
                if (load_git_exclude_at(&f->arena, dfd, &f->git_exclude, ictx->show_errors,
                                        dir_full, ictx->ignore_file_ci)) {
                    any_loaded = true;
                }
                close(dfd);
            }
        }
    }

    if (!any_loaded && !enters_git_repo) {
        crg_ignore_frame_release(f);
        return parent;
    }

    if (dir_rel != nullptr && dir_rel_len > 0) {
        f->dir_rel = crg_arena_strndup(&f->arena, dir_rel, dir_rel_len);
        f->dir_rel_len = (f->dir_rel != nullptr) ? (uint32_t)dir_rel_len : 0;
    }

    frame_finalize_links(f);
    return f;
}

bool crg_ignore_needs_rel_path(const crg_ignore_ctx_t *ictx, const crg_ignore_frame_t *frame) {
    if (CRG_UNLIKELY(ictx == nullptr)) {
        return false;
    }
    return ictx->has_anchored_global ||
           (!ictx->no_ignore && frame != nullptr && frame->chain_has_anchored);
}

// ============================================================================
// Hot-path evaluation (7-tier ignore + -g/--iglob + -t/-T)
// ============================================================================

typedef struct {
    const char *rel_path;
    size_t rel_len;
    const char *name;
    size_t name_len;
    uint64_t name_hash;
    const char *ext;
    size_t ext_len;
    uint64_t ext_hash;
    bool ext_checked;
    bool is_dir;
} crg_eval_item_t;

static void ensure_ext_computed(crg_eval_item_t *item) {
    if (item->ext_checked) {
        return;
    }
    item->ext_checked = true;
    const char *dot = crg_simd_memrchr(item->name, '.', item->name_len);
    if (dot != nullptr) {
        const char *ext = dot + 1;
        size_t elen = (size_t)((item->name + item->name_len) - ext);
        if (elen > 0) {
            item->ext = ext;
            item->ext_len = elen;
            item->ext_hash = ht_hash(ext, elen);
        }
    }
}

static bool find_substr_ci(const char *hay, size_t hlen, const char *needle, size_t nlen) {
    if (nlen == 0) {
        return true;
    }
    if (nlen > hlen) {
        return false;
    }
    for (size_t i = 0; i <= hlen - nlen; ++i) {
        if (crg_simd_eq_ci(hay + i, needle, nlen)) {
            return true;
        }
    }
    return false;
}

static crg_ign_decision_t eval_ruleset(const crg_ruleset_t *rs, crg_eval_item_t *item,
                                       const char *owner_rel, size_t owner_rel_len, bool ci) {
    if (!rs->has_any) {
        return CRG_IGN_UNMATCHED;
    }

    int32_t best_idx = -1;
    bool best_neg = false;

    if (rs->exact_ht.slots != nullptr) {
        int32_t idx = -1;
        bool neg = false;
        bool hit = ci ? ht_lookup_ci(&rs->exact_ht, item->name, (uint32_t)item->name_len,
                                     ht_hash_ci(item->name, item->name_len), item->is_dir, &idx,
                                     &neg)
                      : ht_lookup(&rs->exact_ht, item->name, (uint32_t)item->name_len,
                                  item->name_hash, item->is_dir, &idx, &neg);
        if (hit && idx > best_idx) {
            best_idx = idx;
            best_neg = neg;
        }
    }

    if (rs->ext_ht.slots != nullptr) {
        ensure_ext_computed(item);
        if (item->ext_len > 0) {
            int32_t idx = -1;
            bool neg = false;
            bool hit = ci ? ht_lookup_ci(&rs->ext_ht, item->ext, (uint32_t)item->ext_len,
                                         ht_hash_ci(item->ext, item->ext_len), item->is_dir, &idx,
                                         &neg)
                          : ht_lookup(&rs->ext_ht, item->ext, (uint32_t)item->ext_len,
                                      item->ext_hash, item->is_dir, &idx, &neg);
            if (hit && idx > best_idx) {
                best_idx = idx;
                best_neg = neg;
            }
        }
    }

    const crg_misc_rule_t *misc = rs->misc;
    for (uint32_t i = rs->num_misc; i > 0; --i) {
        const crg_misc_rule_t *r = &misc[i - 1];
        if (r->rule_idx <= best_idx) {
            break;
        }
        if (r->dir_only && !item->is_dir) {
            continue;
        }
        bool matched = false;
        switch (r->kind) {
        case RULE_PREFIX_NAME:
            matched = (item->name_len >= r->pat_len) &&
                      (ci ? crg_simd_eq_ci(item->name, r->pat, r->pat_len)
                          : (memcmp(item->name, r->pat, r->pat_len) == 0));
            break;
        case RULE_SUFFIX_NAME:
            matched = (item->name_len >= r->pat_len) &&
                      (ci ? crg_simd_eq_ci(item->name + (item->name_len - r->pat_len), r->pat,
                                           r->pat_len)
                          : (memcmp(item->name + (item->name_len - r->pat_len), r->pat,
                                    r->pat_len) == 0));
            break;
        case RULE_CONTAINS_NAME:
            matched = ci ? find_substr_ci(item->name, item->name_len, r->pat, r->pat_len)
                         : (crg_simd_find_exact(item->name, item->name_len, r->pat, r->pat_len) !=
                            nullptr);
            break;
        case RULE_GLOB_NAME:
            matched =
                crg_glob_match_impl(r->pat, r->pat_len, item->name, item->name_len, ci, false);
            break;
        case RULE_EXACT_PATH:
            matched = (owner_rel != nullptr && owner_rel_len == r->pat_len) &&
                      (ci ? crg_simd_eq_ci(owner_rel, r->pat, r->pat_len)
                          : (memcmp(owner_rel, r->pat, r->pat_len) == 0));
            break;
        case RULE_GLOB_PATH:
            matched = (owner_rel != nullptr &&
                       gitignore_path_glob_match(r->pat, r->pat_len, owner_rel, owner_rel_len, ci));
            break;
        default:
            break;
        }
        if (matched) {
            best_idx = r->rule_idx;
            best_neg = r->negated;
            break;
        }
    }

    if (best_idx < 0) {
        return CRG_IGN_UNMATCHED;
    }
    return best_neg ? CRG_IGN_WHITELISTED : CRG_IGN_IGNORED;
}

static crg_ign_decision_t eval_frame_ruleset(const crg_ignore_frame_t *f, const crg_ruleset_t *rs,
                                             crg_eval_item_t *item, bool ci) {
    if (!rs->has_any) {
        return CRG_IGN_UNMATCHED;
    }
    if (!rs->has_anchored) {
        return eval_ruleset(rs, item, nullptr, 0, ci);
    }

    if (f->prefix_len > 0) {
        size_t total = (size_t)f->prefix_len + item->rel_len;
        char stack_buf[4096];
        if (total < sizeof(stack_buf)) {
            memcpy(stack_buf, f->prefix_from_owner, f->prefix_len);
            if (item->rel_len > 0) {
                memcpy(stack_buf + f->prefix_len, item->rel_path, item->rel_len);
            }
            stack_buf[total] = '\0';
            return eval_ruleset(rs, item, stack_buf, total, ci);
        }
        char *heap_buf = (char *)malloc(total + 1);
        if (heap_buf == nullptr) {
            return eval_ruleset(rs, item, nullptr, 0, ci);
        }
        memcpy(heap_buf, f->prefix_from_owner, f->prefix_len);
        if (item->rel_len > 0) {
            memcpy(heap_buf + f->prefix_len, item->rel_path, item->rel_len);
        }
        heap_buf[total] = '\0';
        crg_ign_decision_t res = eval_ruleset(rs, item, heap_buf, total, ci);
        free(heap_buf);
        return res;
    }

    if (f->dir_rel_len > 0) {
        if (item->rel_len > f->dir_rel_len && item->rel_path[f->dir_rel_len] == '/' &&
            memcmp(item->rel_path, f->dir_rel, f->dir_rel_len) == 0) {
            return eval_ruleset(rs, item, item->rel_path + f->dir_rel_len + 1,
                                item->rel_len - f->dir_rel_len - 1, ci);
        }
        return eval_ruleset(rs, item, nullptr, 0, ci);
    }

    return eval_ruleset(rs, item, item->rel_path, item->rel_len, ci);
}

static crg_ign_decision_t eval_cwd_ruleset(const crg_ignore_ctx_t *ictx, const crg_ruleset_t *rs,
                                           crg_eval_item_t *item) {
    if (!rs->has_any) {
        return CRG_IGN_UNMATCHED;
    }
    bool ci = ictx->ignore_file_ci;
    if (!rs->has_anchored) {
        return eval_ruleset(rs, item, nullptr, 0, ci);
    }
    if (ictx->cwd_prefix_len > 0) {
        size_t total = (size_t)ictx->cwd_prefix_len + item->rel_len;
        char stack_buf[4096];
        if (total < sizeof(stack_buf)) {
            memcpy(stack_buf, ictx->cwd_prefix, ictx->cwd_prefix_len);
            if (item->rel_len > 0) {
                memcpy(stack_buf + ictx->cwd_prefix_len, item->rel_path, item->rel_len);
            }
            stack_buf[total] = '\0';
            return eval_ruleset(rs, item, stack_buf, total, ci);
        }
        char *heap_buf = (char *)malloc(total + 1);
        if (heap_buf == nullptr) {
            return eval_ruleset(rs, item, item->rel_path, item->rel_len, ci);
        }
        memcpy(heap_buf, ictx->cwd_prefix, ictx->cwd_prefix_len);
        if (item->rel_len > 0) {
            memcpy(heap_buf + ictx->cwd_prefix_len, item->rel_path, item->rel_len);
        }
        heap_buf[total] = '\0';
        crg_ign_decision_t res = eval_ruleset(rs, item, heap_buf, total, ci);
        free(heap_buf);
        return res;
    }
    if (ictx->cwd_strip_prefix_len > 0) {
        if (item->rel_len > ictx->cwd_strip_prefix_len &&
            memcmp(item->rel_path, ictx->cwd_strip_prefix, ictx->cwd_strip_prefix_len) == 0) {
            return eval_ruleset(rs, item, item->rel_path + ictx->cwd_strip_prefix_len,
                                item->rel_len - ictx->cwd_strip_prefix_len, ci);
        }
        return eval_ruleset(rs, item, nullptr, 0, ci);
    }
    if (ictx->cwd_disjoint) {
        return eval_ruleset(rs, item, nullptr, 0, ci);
    }
    return eval_ruleset(rs, item, item->rel_path, item->rel_len, ci);
}

static bool cli_glob_matches_entry(const crg_cli_glob_t *g, const char *rel_path, size_t rel_len,
                                   const char *name, size_t name_len, bool is_dir) {
    if (g->dir_only) {
        if (is_dir) {
            if (g->anchored) {
                return rel_path != nullptr &&
                       gitignore_path_glob_match(g->pat, g->pat_len, rel_path, rel_len, g->ci);
            }
            return crg_glob_match_impl(g->pat, g->pat_len, name, name_len, g->ci, false);
        }
        // For files under a positive/negative dir-only glob (e.g., -g 'src/' matching 'src/a.c'),
        // check ancestor directory prefixes in rel_path.
        if (rel_path == nullptr || rel_len == 0) {
            return false;
        }
        if (g->anchored) {
            for (size_t i = 0; i < rel_len; ++i) {
                if (rel_path[i] == '/') {
                    if (gitignore_path_glob_match(g->pat, g->pat_len, rel_path, i, g->ci)) {
                        return true;
                    }
                }
            }
            return false;
        }
        size_t seg_start = 0;
        for (size_t i = 0; i < rel_len; ++i) {
            if (rel_path[i] == '/') {
                if (crg_glob_match_impl(g->pat, g->pat_len, rel_path + seg_start, i - seg_start,
                                        g->ci, false)) {
                    return true;
                }
                seg_start = i + 1;
            }
        }
        return false;
    }

    if (g->anchored) {
        return rel_path != nullptr &&
               gitignore_path_glob_match(g->pat, g->pat_len, rel_path, rel_len, g->ci);
    }
    return crg_glob_match_impl(g->pat, g->pat_len, name, name_len, g->ci, false);
}

// Evaluate Tier 1 (-g / --iglob): last matching rule wins.
static crg_ign_decision_t eval_cli_globs(const crg_ignore_ctx_t *ictx, const char *rel_path,
                                         size_t rel_len, const char *name, size_t name_len,
                                         bool is_dir) {
    for (size_t i = ictx->cli_glob_count; i > 0; --i) {
        const crg_cli_glob_t *g = &ictx->cli_globs[i - 1];
        if (cli_glob_matches_entry(g, rel_path, rel_len, name, name_len, is_dir)) {
            return g->negated ? CRG_IGN_IGNORED : CRG_IGN_WHITELISTED;
        }
    }
    return CRG_IGN_UNMATCHED;
}

bool crg_ignore_can_whitelist(const crg_ignore_ctx_t *ictx, const crg_ignore_frame_t *frame) {
    if (CRG_UNLIKELY(ictx == nullptr || ictx->ignore_disabled)) {
        return false;
    }
    if (ictx->has_positive_cli_glob || ictx->has_ignore_file_negation) {
        return true;
    }
    if (!ictx->no_ignore) {
        if (frame != nullptr && frame->has_negation) {
            return true;
        }
        if (!ictx->no_ignore_vcs && !ictx->no_ignore_global &&
            ictx->global_gitignore.has_negation) {
            return true;
        }
    }
    return false;
}

crg_ign_decision_t crg_ignore_eval(const crg_ignore_ctx_t *ictx, const crg_ignore_frame_t *frame,
                                   const char *rel_path, size_t rel_len, const char *name,
                                   size_t name_len, bool is_dir) {
    if (CRG_UNLIKELY(ictx == nullptr || ictx->ignore_disabled)) {
        return CRG_IGN_UNMATCHED;
    }

    // Tier 1: -g / --iglob (HIGHEST precedence; positive globs override ignore files!)
    if (ictx->cli_glob_count > 0) {
        crg_ign_decision_t d = eval_cli_globs(ictx, rel_path, rel_len, name, name_len, is_dir);
        if (d != CRG_IGN_UNMATCHED) {
            return d;
        }
    }

    crg_eval_item_t item = {
        .rel_path = rel_path,
        .rel_len = rel_len,
        .name = name,
        .name_len = name_len,
        .name_hash = ht_hash(name, name_len),
        .ext = nullptr,
        .ext_len = 0,
        .ext_hash = 0,
        .ext_checked = false,
        .is_dir = is_dir,
    };

    bool ci = ictx->ignore_file_ci;

    if (!ictx->no_ignore && frame != nullptr) {
        if (!ictx->no_ignore_dot) {
            // Tier 2: Per-dir .rgignore (deepest wins)
            for (const crg_ignore_frame_t *f = frame->top_rgignore; f != nullptr;
                 f = f->prev_rgignore) {
                crg_ign_decision_t r = eval_frame_ruleset(f, &f->rgignore, &item, ci);
                if (r != CRG_IGN_UNMATCHED) {
                    return r;
                }
            }

            // Tier 3: Per-dir .ignore (deepest wins)
            for (const crg_ignore_frame_t *f = frame->top_ignore; f != nullptr;
                 f = f->prev_ignore) {
                crg_ign_decision_t r = eval_frame_ruleset(f, &f->ignore, &item, ci);
                if (r != CRG_IGN_UNMATCHED) {
                    return r;
                }
            }
        }

        // Tier 4: Per-dir .gitignore (deepest wins; active inside git repo or !require_git)
        if (!ictx->no_ignore_vcs && (frame->in_git || !ictx->require_git)) {
            for (const crg_ignore_frame_t *f = frame->top_gitignore; f != nullptr;
                 f = f->prev_gitignore) {
                crg_ign_decision_t r = eval_frame_ruleset(f, &f->gitignore, &item, ci);
                if (r != CRG_IGN_UNMATCHED) {
                    return r;
                }
            }
        }

        // Tier 5: .git/info/exclude
        if (!ictx->no_ignore_vcs && !ictx->no_ignore_exclude && frame->in_git) {
            for (const crg_ignore_frame_t *f = frame->top_git_exclude; f != nullptr;
                 f = f->prev_git_exclude) {
                crg_ign_decision_t r = eval_frame_ruleset(f, &f->git_exclude, &item, ci);
                if (r != CRG_IGN_UNMATCHED) {
                    return r;
                }
            }
        }
    }

    // Tier 6: Global gitignore
    if (!ictx->no_ignore && !ictx->no_ignore_vcs && !ictx->no_ignore_global &&
        ictx->global_gitignore.has_any) {
        bool in_git = (frame != nullptr && frame->in_git);
        if (in_git || !ictx->require_git) {
            crg_ign_decision_t r = eval_cwd_ruleset(ictx, &ictx->global_gitignore, &item);
            if (r != CRG_IGN_UNMATCHED) {
                return r;
            }
        }
    }

    // Tier 7: --ignore-file (later overrides earlier)
    for (size_t i = ictx->num_ignore_files; i > 0; --i) {
        crg_ign_decision_t r = eval_cwd_ruleset(ictx, &ictx->ignore_files[i - 1], &item);
        if (r != CRG_IGN_UNMATCHED) {
            return r;
        }
    }

    return CRG_IGN_UNMATCHED;
}

bool crg_ignore_is_ignored(const crg_ignore_ctx_t *ictx, const crg_ignore_frame_t *frame,
                           const char *rel_path, size_t rel_len, const char *name, size_t name_len,
                           bool is_dir) {
    return crg_ignore_eval(ictx, frame, rel_path, rel_len, name, name_len, is_dir) ==
           CRG_IGN_IGNORED;
}

bool crg_ignore_file_allowed(const crg_ignore_ctx_t *ictx, const char *rel_path, size_t rel_len,
                             const char *name, size_t name_len) {
    if (CRG_LIKELY(ictx == nullptr)) {
        return true;
    }

    // 1. Check -g / --iglob filter
    if (ictx->cli_glob_count > 0) {
        crg_ign_decision_t d = eval_cli_globs(ictx, rel_path, rel_len, name, name_len, false);
        if (d == CRG_IGN_IGNORED) {
            return false;
        }
        if (d == CRG_IGN_UNMATCHED && ictx->has_positive_cli_glob) {
            return false;
        }
    }

    // 2. Check -t / -T file-type filters
    if (ictx->type_inc.active || ictx->type_exc.active) {
        uint64_t name_hash = ht_hash(name, name_len);
        const char *ext = nullptr;
        size_t ext_len = 0;
        uint64_t ext_hash = 0;
        const char *dot = crg_simd_memrchr(name, '.', name_len);
        if (dot != nullptr) {
            ext = dot + 1;
            ext_len = (size_t)((name + name_len) - ext);
            if (ext_len > 0) {
                ext_hash = ht_hash(ext, ext_len);
            }
        }

        if (ictx->type_inc.active &&
            !type_filter_matches(&ictx->type_inc, name, name_len, name_hash, ext, ext_len,
                                 ext_hash)) {
            return false;
        }
        if (ictx->type_exc.active &&
            type_filter_matches(&ictx->type_exc, name, name_len, name_hash, ext, ext_len,
                                ext_hash)) {
            return false;
        }
    }

    return true;
}
