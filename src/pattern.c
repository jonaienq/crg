#include "pattern.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(CRG_HAVE_PCRE2)
#include <pcre2.h>
#endif

#if !defined(CRG_HAVE_PCRE2) || defined(CRG_PCRE2_DLOPEN)
#include <regex.h>
#endif

/* ============================================================================
 * Lazy dlopen PCRE2 JIT loader (zero-dylib startup for literal/Teddy paths)
 * ============================================================================ */
#if defined(CRG_HAVE_PCRE2) && defined(CRG_PCRE2_DLOPEN)
#include <dlfcn.h>

typedef struct {
    bool loaded;
    pcre2_code *(*compile)(PCRE2_SPTR, PCRE2_SIZE, uint32_t, int *, PCRE2_SIZE *,
                           pcre2_compile_context *);
    pcre2_compile_context *(*compile_context_create)(pcre2_general_context *);
    void (*compile_context_free)(pcre2_compile_context *);
    int (*set_newline)(pcre2_compile_context *, uint32_t);
    void (*code_free)(pcre2_code *);
    int (*get_error_message)(int, PCRE2_UCHAR *, PCRE2_SIZE);
    int (*jit_compile)(pcre2_code *, uint32_t);
    int (*jit_match)(const pcre2_code *, PCRE2_SPTR, PCRE2_SIZE, PCRE2_SIZE, uint32_t,
                     pcre2_match_data *, pcre2_match_context *);
    int (*match)(const pcre2_code *, PCRE2_SPTR, PCRE2_SIZE, PCRE2_SIZE, uint32_t,
                 pcre2_match_data *, pcre2_match_context *);
    pcre2_match_data *(*match_data_create)(uint32_t, pcre2_general_context *);
    pcre2_match_data *(*match_data_create_from_pattern)(const pcre2_code *,
                                                        pcre2_general_context *);
    void (*match_data_free)(pcre2_match_data *);
    pcre2_match_context *(*match_context_create)(pcre2_general_context *);
    void (*match_context_free)(pcre2_match_context *);
    pcre2_jit_stack *(*jit_stack_create)(size_t, size_t, pcre2_general_context *);
    void (*jit_stack_free)(pcre2_jit_stack *);
    void (*jit_stack_assign)(pcre2_match_context *, pcre2_jit_callback, void *);
    PCRE2_SIZE *(*get_ovector_pointer)(pcre2_match_data *);
    uint32_t (*get_ovector_count)(pcre2_match_data *);
    int (*substring_number_from_name)(const pcre2_code *, PCRE2_SPTR);
} crg_pcre2_api_t;

static crg_pcre2_api_t g_pcre2 = {0};
static pthread_once_t g_pcre2_once = PTHREAD_ONCE_INIT;

static bool pcre2_bind_sym(void *handle, const char *name, void *fn_slot, size_t fn_size) {
    void *sym = dlsym(handle, name);
    if (sym == nullptr || fn_size != sizeof(void *)) {
        return false;
    }
    memcpy(fn_slot, &sym, sizeof(void *));
    return true;
}

static bool pcre2_load_from_handle(void *handle, crg_pcre2_api_t *api) {
#define CRG_LOAD_PCRE2(field, sym_name)                                                         \
    do {                                                                                        \
        if (!pcre2_bind_sym(handle, (sym_name), &api->field, sizeof(api->field))) {             \
            return false;                                                                       \
        }                                                                                       \
    } while (0)

    CRG_LOAD_PCRE2(compile, "pcre2_compile_8");
    CRG_LOAD_PCRE2(compile_context_create, "pcre2_compile_context_create_8");
    CRG_LOAD_PCRE2(compile_context_free, "pcre2_compile_context_free_8");
    CRG_LOAD_PCRE2(set_newline, "pcre2_set_newline_8");
    CRG_LOAD_PCRE2(code_free, "pcre2_code_free_8");
    CRG_LOAD_PCRE2(get_error_message, "pcre2_get_error_message_8");
    CRG_LOAD_PCRE2(jit_compile, "pcre2_jit_compile_8");
    CRG_LOAD_PCRE2(jit_match, "pcre2_jit_match_8");
    CRG_LOAD_PCRE2(match, "pcre2_match_8");
    CRG_LOAD_PCRE2(match_data_create, "pcre2_match_data_create_8");
    CRG_LOAD_PCRE2(match_data_create_from_pattern, "pcre2_match_data_create_from_pattern_8");
    CRG_LOAD_PCRE2(match_data_free, "pcre2_match_data_free_8");
    CRG_LOAD_PCRE2(match_context_create, "pcre2_match_context_create_8");
    CRG_LOAD_PCRE2(match_context_free, "pcre2_match_context_free_8");
    CRG_LOAD_PCRE2(jit_stack_create, "pcre2_jit_stack_create_8");
    CRG_LOAD_PCRE2(jit_stack_free, "pcre2_jit_stack_free_8");
    CRG_LOAD_PCRE2(jit_stack_assign, "pcre2_jit_stack_assign_8");
    CRG_LOAD_PCRE2(get_ovector_pointer, "pcre2_get_ovector_pointer_8");
    CRG_LOAD_PCRE2(get_ovector_count, "pcre2_get_ovector_count_8");
    CRG_LOAD_PCRE2(substring_number_from_name, "pcre2_substring_number_from_name_8");

#undef CRG_LOAD_PCRE2
    api->loaded = true;
    return true;
}

static void pcre2_load_once(void) {
    static const char *const candidates[] = {
#if defined(CRG_PCRE2_LIB_PATH)
        CRG_PCRE2_LIB_PATH,
#endif
#if defined(__APPLE__)
        "libpcre2-8.0.dylib",
        "libpcre2-8.dylib",
        "/opt/homebrew/opt/pcre2/lib/libpcre2-8.0.dylib",
        "/usr/local/opt/pcre2/lib/libpcre2-8.0.dylib",
#else
        "libpcre2-8.so.0",
        "libpcre2-8.so",
#endif
    };

    for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]); ++i) {
        if (candidates[i] == nullptr || candidates[i][0] == '\0') {
            continue;
        }
        void *handle = dlopen(candidates[i], RTLD_LAZY | RTLD_LOCAL);
        if (handle == nullptr) {
            continue;
        }
        crg_pcre2_api_t tmp = {0};
        if (pcre2_load_from_handle(handle, &tmp)) {
            g_pcre2 = tmp;
            return;
        }
        // Intentionally do not call dlclose (JIT/TSan/ASan cleanliness).
    }
}

static bool crg_pcre2_ensure_loaded(void) {
    pthread_once(&g_pcre2_once, pcre2_load_once);
    return g_pcre2.loaded;
}

#define pcre2_fn_compile g_pcre2.compile
#define pcre2_fn_compile_context_create g_pcre2.compile_context_create
#define pcre2_fn_compile_context_free g_pcre2.compile_context_free
#define pcre2_fn_set_newline g_pcre2.set_newline
#define pcre2_fn_code_free g_pcre2.code_free
#define pcre2_fn_get_error_message g_pcre2.get_error_message
#define pcre2_fn_jit_compile g_pcre2.jit_compile
#define pcre2_fn_jit_match g_pcre2.jit_match
#define pcre2_fn_match g_pcre2.match
#define pcre2_fn_match_data_create g_pcre2.match_data_create
#define pcre2_fn_match_data_create_from_pattern g_pcre2.match_data_create_from_pattern
#define pcre2_fn_match_data_free g_pcre2.match_data_free
#define pcre2_fn_match_context_create g_pcre2.match_context_create
#define pcre2_fn_match_context_free g_pcre2.match_context_free
#define pcre2_fn_jit_stack_create g_pcre2.jit_stack_create
#define pcre2_fn_jit_stack_free g_pcre2.jit_stack_free
#define pcre2_fn_jit_stack_assign g_pcre2.jit_stack_assign
#define pcre2_fn_get_ovector_pointer g_pcre2.get_ovector_pointer
#define pcre2_fn_get_ovector_count g_pcre2.get_ovector_count
#define pcre2_fn_substring_number_from_name g_pcre2.substring_number_from_name

#elif defined(CRG_HAVE_PCRE2)

static bool crg_pcre2_ensure_loaded(void) {
    return true;
}

#define pcre2_fn_compile pcre2_compile
#define pcre2_fn_compile_context_create pcre2_compile_context_create
#define pcre2_fn_compile_context_free pcre2_compile_context_free
#define pcre2_fn_set_newline pcre2_set_newline
#define pcre2_fn_code_free pcre2_code_free
#define pcre2_fn_get_error_message pcre2_get_error_message
#define pcre2_fn_jit_compile pcre2_jit_compile
#define pcre2_fn_jit_match pcre2_jit_match
#define pcre2_fn_match pcre2_match
#define pcre2_fn_match_data_create pcre2_match_data_create
#define pcre2_fn_match_data_create_from_pattern pcre2_match_data_create_from_pattern
#define pcre2_fn_match_data_free pcre2_match_data_free
#define pcre2_fn_match_context_create pcre2_match_context_create
#define pcre2_fn_match_context_free pcre2_match_context_free
#define pcre2_fn_jit_stack_create pcre2_jit_stack_create
#define pcre2_fn_jit_stack_free pcre2_jit_stack_free
#define pcre2_fn_jit_stack_assign pcre2_jit_stack_assign
#define pcre2_fn_get_ovector_pointer pcre2_get_ovector_pointer
#define pcre2_fn_get_ovector_count pcre2_get_ovector_count
#define pcre2_fn_substring_number_from_name pcre2_substring_number_from_name

#endif

/* ============================================================================
 * Compact Aho-Corasick DFA (used for >64 pure literals)
 * ============================================================================ */
typedef struct {
    uint32_t next[256];
    uint32_t out_link;
    uint32_t match_len;
} crg_aho_state_t;

typedef struct {
    crg_aho_state_t *states;
    uint32_t state_count;
    size_t min_pat_len;
    size_t max_pat_len;
    bool case_insensitive;
} crg_aho_t;

static void aho_destroy(crg_aho_t *ac) {
    free(ac->states);
    memset(ac, 0, sizeof(*ac));
}

static bool aho_build(crg_aho_t *ac, const char *const *pats, const size_t *lens, size_t count,
                      bool ci) {
    memset(ac, 0, sizeof(*ac));
    ac->case_insensitive = ci;

    size_t max_states = 1;
    size_t min_len = SIZE_MAX;
    size_t max_len = 0;
    for (size_t i = 0; i < count; ++i) {
        if (ckd_add(&max_states, max_states, lens[i])) {
            return false;
        }
        if (lens[i] < min_len) {
            min_len = lens[i];
        }
        if (lens[i] > max_len) {
            max_len = lens[i];
        }
    }
    if (max_states > (size_t)UINT32_MAX) {
        return false;
    }

    crg_aho_state_t *states = (crg_aho_state_t *)calloc(max_states, sizeof(crg_aho_state_t));
    if (states == nullptr) {
        return false;
    }

    uint32_t state_count = 1;
    for (size_t i = 0; i < count; ++i) {
        uint32_t cur = 0;
        const unsigned char *s = (const unsigned char *)pats[i];
        size_t plen = lens[i];
        for (size_t k = 0; k < plen; ++k) {
            unsigned char c = ci ? crg_ascii_tolower(s[k]) : s[k];
            uint32_t nxt = states[cur].next[c];
            if (nxt == 0) {
                nxt = state_count++;
                states[cur].next[c] = nxt;
            }
            cur = nxt;
        }
        if (plen > states[cur].match_len) {
            states[cur].match_len = (uint32_t)plen;
        }
    }

    uint32_t *fail = (uint32_t *)calloc(state_count, sizeof(uint32_t));
    uint32_t *queue = (uint32_t *)malloc((size_t)state_count * sizeof(uint32_t));
    if (fail == nullptr || queue == nullptr) {
        free(fail);
        free(queue);
        free(states);
        return false;
    }

    uint32_t qhead = 0;
    uint32_t qtail = 0;
    for (unsigned c = 0; c < 256; ++c) {
        uint32_t s = states[0].next[c];
        if (s != 0) {
            fail[s] = 0;
            queue[qtail++] = s;
        }
    }

    while (qhead < qtail) {
        uint32_t u = queue[qhead++];
        uint32_t f = fail[u];
        states[u].out_link = (states[f].match_len > 0) ? f : states[f].out_link;
        for (unsigned c = 0; c < 256; ++c) {
            uint32_t v = states[u].next[c];
            if (v != 0) {
                fail[v] = states[f].next[c];
                queue[qtail++] = v;
            } else {
                states[u].next[c] = states[f].next[c];
            }
        }
    }

    free(fail);
    free(queue);

    // Fold ASCII uppercase transitions directly into lowercase targets for zero-branch CI scan.
    if (ci) {
        for (uint32_t u = 0; u < state_count; ++u) {
            for (unsigned c = 'A'; c <= 'Z'; ++c) {
                states[u].next[c] = states[u].next[c + 32u];
            }
        }
    }

    ac->states = states;
    ac->state_count = state_count;
    ac->min_pat_len = (min_len == SIZE_MAX) ? 0 : min_len;
    ac->max_pat_len = max_len;
    return true;
}

/* ============================================================================
 * 64-Bit Glushkov / Shift-And Bit-Parallel NFA (Zero-dlopen ASCII fast path)
 * ============================================================================ */
constexpr size_t CRG_GLUSHKOV_MAX_POS = 63;

typedef struct {
    alignas(64) uint64_t char_mask[256]; // bit k set iff byte c matches symbol position k
    uint64_t follow[64];                 // bit j set iff position j can follow position k
    uint64_t first_pos;                  // bitmask of valid initial positions
    uint64_t last_pos;                   // bitmask of valid accepting positions
    uint64_t shift_next_mask;            // positions k where follow[k] includes k + 1
    uint64_t shift_self_mask;            // positions k where follow[k] includes k
    uint8_t num_pos;                     // 1..63
    size_t min_len;                      // exact minimum match length (>= 1)
    bool is_shift_and;                   // true iff follow[k] is a subset of {k, k+1} for all k
    bool anchor_start;                   // leading '^' or -x
    bool anchor_end;                     // trailing '$' or -x
    bool anchor_wb_start;                // leading '\b'
    bool anchor_wb_end;                  // trailing '\b'
    bool word_regexp;                    // -w: !left_word && !right_word
    bool has_captures;                   // pattern contains capturing '(...)'
    bool has_dot;                        // pattern contains '.' (CRLF '\r' sensitivity)
} crg_glushkov_t;

typedef enum : uint8_t {
    CRG_PF_NONE = 0,
    CRG_PF_LIT = 1,
    CRG_PF_TEDDY = 2,
    CRG_PF_CLASS_LIT = 3,
} crg_prefilter_kind_t;

/* ============================================================================
 * Pattern & Scratch Structures
 * ============================================================================ */
struct crg_pat_scratch {
#if defined(CRG_HAVE_PCRE2)
    pcre2_match_data *match_data;
    pcre2_match_context *mctx;
    pcre2_jit_stack *jit_stack;
#endif
    const char *ascii_cache_buf;
    size_t ascii_cache_len;
    bool ascii_cache_is_ascii;
    uint8_t dummy;
};

struct crg_pattern {
    crg_pat_kind_t kind;
    crg_prefilter_kind_t prefilter_kind;
    size_t min_match_len;
    bool case_insensitive;
    bool word_regexp;
    bool line_regexp;
    bool multiline;
    bool multiline_dotall;
    bool crlf;
    bool opt_no_unicode;
    bool opt_null_data;
    bool may_match_nul;
    bool never_matches;
    bool has_glushkov;

    // Owned literal storage (for CRG_PAT_LITERAL, CRG_PAT_TEDDY, CRG_PAT_REGEX_PREFILTER)
    char **owned_lits;
    size_t *owned_lens;
    size_t owned_count;

    // Single-literal finder (CRG_PAT_LITERAL or single-literal CRG_PAT_REGEX_PREFILTER)
    crg_lit_finder_t lit_finder;

    // Multi-literal SIMD Teddy (CRG_PAT_TEDDY or multi-literal CRG_PAT_REGEX_PREFILTER)
    crg_teddy_t teddy;

    // 2-byte SIMD character-class + literal transition prefilter (CRG_PF_CLASS_LIT)
    crg_class_lit_t class_lit;

    // >64-literal Aho-Corasick DFA (CRG_PAT_AHO)
    crg_aho_t aho;

    // Zero-dlopen 64-bit Glushkov / Shift-And bit-parallel NFA (allocated only when active)
    crg_glushkov_t *glushkov;

    // Saved single-pattern source for lazy PCRE2 compilation when Glushkov is primary
    char *lazy_pat_src;
    _Atomic uint8_t lazy_re_init;
    pthread_mutex_t lazy_re_mu;

    // Compiled regex backend (CRG_PAT_REGEX or CRG_PAT_REGEX_PREFILTER)
#if defined(CRG_HAVE_PCRE2)
    pcre2_code *re;
    pcre2_code *re_ascii; // ASCII-fast PCRE2 (no UTF/UCP) when subject is pure ASCII
    bool jit_ok;
    bool jit_ascii_ok;
    bool re_utf;
    bool re_match_invalid_utf;

    // Lazy CRLF twin (PCRE2_NEWLINE_ANYCRLF) for --crlf when not compiled with opts->crlf
    char *combined_src;
    size_t combined_len;
    uint32_t pcre2_copts;
    pcre2_code *re_crlf;
    bool jit_crlf_ok;
    _Atomic uint8_t crlf_init;
    pthread_mutex_t crlf_mu;
#endif
#if !defined(CRG_HAVE_PCRE2) || defined(CRG_PCRE2_DLOPEN)
    regex_t posix_re;
    bool posix_compiled;
#endif
};

/* ============================================================================
 * Boundary & Character Helpers
 * ============================================================================ */
CRG_INLINE bool check_boundaries(const char *buf, size_t len, size_t start, size_t end,
                                 bool word_regexp, bool line_regexp) {
    if (word_regexp) {
        if (start > 0 && crg_is_word_byte((unsigned char)buf[start - 1])) {
            return false;
        }
        if (end < len && crg_is_word_byte((unsigned char)buf[end])) {
            return false;
        }
    }
    if (line_regexp) {
        if (start > 0 && buf[start - 1] != '\n') {
            return false;
        }
        if (end < len && buf[end] != '\n') {
            if (!(buf[end] == '\r' && (end + 1 == len || buf[end + 1] == '\n'))) {
                return false;
            }
        }
    }
    return true;
}

static bool bytes_has_non_ascii(const char *s, size_t len) {
    const unsigned char *p = (const unsigned char *)s;
    size_t i = 0;
    uint64_t acc64 = 0;
    while (i + 8 <= len) {
        uint64_t w = 0;
        memcpy(&w, p + i, sizeof(w));
        acc64 |= w;
        i += 8;
    }
    if ((acc64 & 0x8080808080808080ULL) != 0) {
        return true;
    }
    unsigned char acc = 0;
    while (i < len) {
        acc |= p[i++];
    }
    return (acc & 0x80u) != 0;
}

// Byte frequency table (English prose + source code heuristic, lower = rarer)
static const uint8_t k_pat_byte_freq[256] = {
    10,  2,   2,   2,   2,   2,   2,   2,   2,   220, 245, 2,   2,   190, 2,   2,
    2,   2,   2,   2,   2,   2,   2,   2,   2,   2,   2,   2,   2,   2,   2,   2,
    255, 115, 160, 120, 90,  85,  125, 145, 175, 175, 150, 130, 180, 175, 185, 180,
    165, 160, 150, 145, 140, 140, 135, 135, 135, 135, 165, 170, 145, 170, 150, 100,
    80,  160, 115, 145, 135, 165, 125, 120, 130, 155, 70,  95,  140, 135, 150, 155,
    130, 65,  145, 155, 165, 130, 100, 115, 85,  110, 60,  135, 120, 135, 75,  195,
    85,  235, 145, 190, 195, 250, 170, 160, 210, 230, 95,  125, 200, 175, 228, 232,
    168, 85,  220, 225, 240, 185, 135, 155, 110, 150, 80,  155, 115, 155, 70,  5,
    15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,
    15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,
    15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,
    15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,
    20,  20,  20,  20,  20,  20,  20,  20,  20,  20,  20,  20,  20,  20,  20,  20,
    20,  20,  20,  20,  20,  20,  20,  20,  20,  20,  20,  20,  20,  20,  20,  20,
    20,  20,  20,  20,  20,  20,  20,  20,  20,  20,  20,  20,  20,  20,  20,  20,
    15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  15,  10,
};

static uint8_t lit_min_byte_freq(const char *s, size_t len, bool ci) {
    uint8_t best = 255;
    for (size_t i = 0; i < len; ++i) {
        uint8_t b = (uint8_t)s[i];
        if (ci) {
            b = crg_ascii_tolower(b);
        }
        uint8_t r = k_pat_byte_freq[b];
        if (r < best) {
            best = r;
        }
    }
    return best;
}

static bool is_good_single_byte_prefilter(uint8_t b, bool ci) {
    if (ci) {
        b = crg_ascii_tolower(b);
    }
    if (b == ' ' || b == '\t' || b == '\r' || b == '\n') {
        return false;
    }
    // Reject common lowercase vowels and ultra-high-frequency ASCII letters
    if (b == 'a' || b == 'e' || b == 'i' || b == 'o' || b == 'u' || b == 't' || b == 'n' ||
        b == 's' || b == 'r' || b == 'h' || b == 'l') {
        return false;
    }
    // Accept punctuation ('-', ':', '=', '@', '/', '_', '.', '(', '{', '[', '#', '$', '%', etc.),
    // digits, uppercase letters (when !ci), rare consonants, and non-ASCII bytes.
    return k_pat_byte_freq[b] <= 195;
}

static bool is_regex_meta(char c) {
    switch (c) {
    case '.':
    case '^':
    case '$':
    case '*':
    case '+':
    case '?':
    case '(':
    case ')':
    case '[':
    case ']':
    case '{':
    case '}':
    case '|':
    case '\\':
        return true;
    default:
        return false;
    }
}

static bool is_escaped_literal_char(char c) {
    switch (c) {
    case '.':
    case '-':
    case '_':
    case '+':
    case '*':
    case '?':
    case '^':
    case '$':
    case '(':
    case ')':
    case '[':
    case ']':
    case '{':
    case '}':
    case '|':
    case '\\':
    case '/':
    case ':':
    case ';':
    case ',':
    case '!':
    case '@':
    case '#':
    case '%':
    case '&':
    case '=':
    case '<':
    case '>':
    case '~':
    case '`':
    case '"':
    case '\'':
    case ' ':
        return true;
    default:
        return false;
    }
}

static char *dup_lower_or_exact(const char *s, size_t len, bool lower) {
    char *out = (char *)malloc(len + 1);
    if (out == nullptr) {
        return nullptr;
    }
    if (lower) {
        for (size_t i = 0; i < len; ++i) {
            out[i] = (char)crg_ascii_tolower((unsigned char)s[i]);
        }
    } else if (len > 0) {
        memcpy(out, s, len);
    }
    out[len] = '\0';
    return out;
}

/* ============================================================================
 * Smart-case Uppercase Detection (ignores regex escapes & inline flags)
 * ============================================================================ */
static bool codepoint_is_upper(uint32_t cp) {
    if (cp >= 'A' && cp <= 'Z') {
        return true;
    }
    if (cp >= 0xC0u && cp <= 0xDEu && cp != 0xD7u) {
        return true;
    }
    return false;
}

static int hex_val(char c) {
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

static bool scan_hex_escape(const char *pat, size_t len, size_t *pos, size_t fixed_digits,
                            uint32_t *out_cp) {
    size_t i = *pos;
    if (i < len && pat[i] == '{') {
        i++;
        uint32_t v = 0;
        bool any = false;
        while (i < len && pat[i] != '}') {
            int d = hex_val(pat[i]);
            if (d < 0) {
                return false;
            }
            v = (v << 4) | (uint32_t)d;
            any = true;
            i++;
        }
        if (any && i < len && pat[i] == '}') {
            *pos = i + 1;
            *out_cp = v;
            return true;
        }
        return false;
    }
    if (i + fixed_digits <= len) {
        uint32_t v = 0;
        for (size_t k = 0; k < fixed_digits; ++k) {
            int d = hex_val(pat[i + k]);
            if (d < 0) {
                return false;
            }
            v = (v << 4) | (uint32_t)d;
        }
        *pos = i + fixed_digits;
        *out_cp = v;
        return true;
    }
    return false;
}

static bool scan_regex_escape_upper(const char *pat, size_t len, size_t *pos) {
    size_t i = *pos + 1;
    if (i >= len) {
        *pos = len;
        return false;
    }
    char c = pat[i++];
    if (c == 'x' || c == 'u' || c == 'U') {
        size_t digits = (c == 'x') ? 2u : (c == 'u' ? 4u : 8u);
        uint32_t cp = 0;
        if (scan_hex_escape(pat, len, &i, digits, &cp)) {
            *pos = i;
            return codepoint_is_upper(cp);
        }
        *pos = i;
        return false;
    }
    if (c == 'p' || c == 'P') {
        if (i < len && pat[i] == '{') {
            i++;
            while (i < len && pat[i] != '}') {
                i++;
            }
            if (i < len) {
                i++;
            }
        } else if (i < len) {
            i++;
        }
        *pos = i;
        return false;
    }
    if (c == 'Q') {
        while (i < len) {
            if (pat[i] == '\\' && i + 1 < len && pat[i + 1] == 'E') {
                i += 2;
                break;
            }
            unsigned char b = (unsigned char)pat[i];
            if (b >= 'A' && b <= 'Z') {
                *pos = i + 1;
                return true;
            }
            i++;
        }
        *pos = i;
        return false;
    }
    // Regex escapes (\D, \S, \W, \B, \A, \Z, \K, \G, \N, \R, \X, \H, \V, etc.) are NOT literals.
    *pos = i;
    return false;
}

static bool regex_has_literal_upper(const char *pat, size_t len) {
    size_t i = 0;
    while (i < len) {
        unsigned char c = (unsigned char)pat[i];
        if (c == '\\') {
            if (scan_regex_escape_upper(pat, len, &i)) {
                return true;
            }
            continue;
        }
        if (c == '[') {
            i++;
            if (i < len && pat[i] == '^') {
                i++;
            }
            bool first = true;
            while (i < len) {
                if (pat[i] == ']' && !first) {
                    i++;
                    break;
                }
                first = false;
                if (pat[i] == '\\') {
                    if (scan_regex_escape_upper(pat, len, &i)) {
                        return true;
                    }
                    continue;
                }
                if (pat[i] == '[' && i + 1 < len && pat[i + 1] == ':') {
                    i += 2;
                    while (i + 1 < len && !(pat[i] == ':' && pat[i + 1] == ']')) {
                        i++;
                    }
                    if (i + 1 < len) {
                        i += 2;
                    }
                    continue;
                }
                unsigned char b = (unsigned char)pat[i];
                if (b >= 'A' && b <= 'Z') {
                    return true;
                }
                i++;
            }
            continue;
        }
        if (c == '(' && i + 1 < len && pat[i + 1] == '?') {
            i += 2;
            if (i < len && pat[i] == '#') {
                while (i < len && pat[i] != ')') {
                    i++;
                }
                if (i < len) {
                    i++;
                }
                continue;
            }
            if (i < len && pat[i] == 'P' && i + 1 < len && pat[i + 1] == '<') {
                i += 2;
                while (i < len && pat[i] != '>') {
                    i++;
                }
                if (i < len) {
                    i++;
                }
                continue;
            }
            if (i < len && pat[i] == '<' && i + 1 < len && pat[i + 1] != '=' &&
                pat[i + 1] != '!') {
                i++;
                while (i < len && pat[i] != '>') {
                    i++;
                }
                if (i < len) {
                    i++;
                }
                continue;
            }
            while (i < len) {
                char f = pat[i];
                if (f == 'i' || f == 'm' || f == 's' || f == 'u' || f == 'U' || f == 'x' ||
                    f == 'R' || f == '-' || f == '=' || f == '!' || f == '<') {
                    i++;
                    continue;
                }
                if (f == ':' || f == ')') {
                    i++;
                }
                break;
            }
            continue;
        }
        if (c >= 'A' && c <= 'Z') {
            return true;
        }
        i++;
    }
    return false;
}

static bool compute_case_insensitive(const crg_pattern_opts_t *opts) {
    if (opts->case_mode == CRG_CASE_INSENSITIVE) {
        return true;
    }
    if (opts->case_mode == CRG_CASE_SENSITIVE) {
        return false;
    }
    // CRG_CASE_SMART
    for (size_t i = 0; i < opts->pattern_count; ++i) {
        const char *pat = opts->patterns[i];
        size_t len = strlen(pat);
        if (opts->fixed_strings) {
            if (crg_ascii_has_upper(pat, len)) {
                return false;
            }
        } else {
            if (regex_has_literal_upper(pat, len)) {
                return false;
            }
        }
    }
    return true;
}

/* ============================================================================
 * Pure Literal & Mandatory Literal Extraction (sound prefilter analysis)
 * ============================================================================ */
typedef struct {
    char **items;
    size_t *lens;
    size_t count;
    size_t cap;
} lit_vec_t;

static void lit_vec_free(lit_vec_t *v) {
    for (size_t i = 0; i < v->count; ++i) {
        free(v->items[i]);
    }
    free(v->items);
    free(v->lens);
    memset(v, 0, sizeof(*v));
}

static bool lit_vec_push(lit_vec_t *v, char *owned_str, size_t len) {
    if (v->count == v->cap) {
        size_t ncap = (v->cap == 0) ? 8 : (v->cap * 2);
        char **ni = (char **)realloc(v->items, ncap * sizeof(char *));
        if (ni == nullptr) {
            free(owned_str);
            return false;
        }
        v->items = ni;
        size_t *nl = (size_t *)realloc(v->lens, ncap * sizeof(size_t));
        if (nl == nullptr) {
            free(owned_str);
            return false;
        }
        v->lens = nl;
        v->cap = ncap;
    }
    v->items[v->count] = owned_str;
    v->lens[v->count] = len;
    v->count++;
    return true;
}

static void lit_vec_dedup(lit_vec_t *v) {
    size_t write = 0;
    for (size_t i = 0; i < v->count; ++i) {
        bool dup = false;
        for (size_t j = 0; j < write; ++j) {
            if (v->lens[j] == v->lens[i] && memcmp(v->items[j], v->items[i], v->lens[i]) == 0) {
                dup = true;
                break;
            }
        }
        if (dup) {
            free(v->items[i]);
        } else {
            v->items[write] = v->items[i];
            v->lens[write] = v->lens[i];
            write++;
        }
    }
    v->count = write;
}

// Unescape a pure-literal regex slice (e.g., `foo\.rs` -> `foo.rs`).
// Returns false if any regex metacharacter or non-literal escape is present.
static bool unescape_pure_literal(const char *src, size_t len, char *out, size_t *out_len) {
    size_t n = 0;
    for (size_t i = 0; i < len; ++i) {
        char c = src[i];
        if (c == '\\') {
            if (i + 1 >= len) {
                return false;
            }
            char next = src[i + 1];
            if (!is_escaped_literal_char(next)) {
                return false;
            }
            out[n++] = next;
            i++;
        } else if (is_regex_meta(c)) {
            return false;
        } else {
            out[n++] = c;
        }
    }
    out[n] = '\0';
    *out_len = n;
    return true;
}

// Try parsing a regex as a pure literal or pure top-level alternation of non-empty literals
// (e.g., `foo`, `foo\.bar`, `foo|bar|baz`). Appends lowercased (if ci) literals to `out`.
static bool try_extract_pure_literals_regex(const char *pat, size_t len, bool ci, lit_vec_t *out) {
    if (len == 0) {
        return false;
    }
    char *tmp = (char *)malloc(len + 1);
    if (tmp == nullptr) {
        return false;
    }

    size_t seg_start = 0;
    for (size_t i = 0; i <= len; ++i) {
        bool is_split = false;
        if (i == len) {
            is_split = true;
        } else if (pat[i] == '\\') {
            i++;
            if (i >= len) {
                free(tmp);
                return false;
            }
            continue;
        } else if (pat[i] == '|') {
            is_split = true;
        }

        if (is_split) {
            size_t seg_len = i - seg_start;
            size_t lit_len = 0;
            if (seg_len == 0 || !unescape_pure_literal(pat + seg_start, seg_len, tmp, &lit_len) ||
                lit_len == 0) {
                free(tmp);
                return false;
            }
            if (ci && bytes_has_non_ascii(tmp, lit_len)) {
                free(tmp);
                return false;
            }
            char *copy = dup_lower_or_exact(tmp, lit_len, ci);
            if (copy == nullptr || !lit_vec_push(out, copy, lit_len)) {
                free(tmp);
                return false;
            }
            seg_start = i + 1;
        }
    }

    free(tmp);
    return true;
}

// Check if a regex contains inline flags like (?i) or (?-i) that may alter case sensitivity.
static bool regex_has_inline_case_flag(const char *pat, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        if (pat[i] == '\\') {
            i++;
            continue;
        }
        if (pat[i] == '[') {
            i++;
            if (i < len && pat[i] == '^') {
                i++;
            }
            bool first = true;
            while (i < len) {
                if (pat[i] == '\\') {
                    i += 2;
                    first = false;
                    continue;
                }
                if (pat[i] == ']' && !first) {
                    break;
                }
                first = false;
                i++;
            }
            continue;
        }
        if (pat[i] == '(' && i + 1 < len && pat[i + 1] == '?') {
            size_t j = i + 2;
            while (j < len && pat[j] != ':' && pat[j] != ')') {
                char f = pat[j];
                if (f == 'i') {
                    return true;
                }
                if (f == 'm' || f == 's' || f == 'u' || f == 'U' || f == 'x' || f == '-') {
                    j++;
                    continue;
                }
                break;
            }
        }
    }
    return false;
}

// Skip a character class starting at pat[*pos] == '['. Returns false if unclosed.
static bool skip_char_class(const char *pat, size_t len, size_t *pos) {
    size_t i = *pos + 1;
    if (i < len && pat[i] == '^') {
        i++;
    }
    bool first = true;
    while (i < len) {
        if (pat[i] == ']' && !first) {
            *pos = i + 1;
            return true;
        }
        first = false;
        if (pat[i] == '\\') {
            i += (i + 1 < len) ? 2u : 1u;
            continue;
        }
        if (pat[i] == '[' && i + 1 < len && pat[i + 1] == ':') {
            i += 2;
            while (i + 1 < len && !(pat[i] == ':' && pat[i + 1] == ']')) {
                i++;
            }
            if (i + 1 < len) {
                i += 2;
            }
            continue;
        }
        i++;
    }
    return false;
}

// Parse an optional quantifier at pat[*pos].
// Sets *min_rep (0 if optional, 1 if '+', m if '{m,...}'), *is_exact_one if no repetition >1.
// Advances *pos past the quantifier (and optional lazy/possessive '?' or '+').
static bool parse_quantifier(const char *pat, size_t len, size_t *pos, size_t *min_rep,
                             bool *has_quant) {
    size_t i = *pos;
    *min_rep = 1;
    *has_quant = false;
    if (i >= len) {
        return true;
    }
    char c = pat[i];
    if (c == '*' || c == '?') {
        *min_rep = 0;
        *has_quant = true;
        i++;
        if (i < len && (pat[i] == '?' || pat[i] == '+')) {
            i++;
        }
        *pos = i;
        return true;
    }
    if (c == '+') {
        *min_rep = 1;
        *has_quant = true;
        i++;
        if (i < len && (pat[i] == '?' || pat[i] == '+')) {
            i++;
        }
        *pos = i;
        return true;
    }
    if (c == '{') {
        size_t j = i + 1;
        size_t m = 0;
        bool has_digits = false;
        while (j < len && pat[j] >= '0' && pat[j] <= '9') {
            if (m < 1000000) {
                m = m * 10 + (size_t)(pat[j] - '0');
            }
            has_digits = true;
            j++;
        }
        if (!has_digits) {
            return true; // literal '{', not quantifier
        }
        if (j < len && pat[j] == ',') {
            j++;
            while (j < len && pat[j] >= '0' && pat[j] <= '9') {
                j++;
            }
        }
        if (j < len && pat[j] == '}') {
            j++;
            if (j < len && (pat[j] == '?' || pat[j] == '+')) {
                j++;
            }
            *min_rep = m;
            *has_quant = true;
            *pos = j;
            return true;
        }
    }
    return true;
}

// Find matching ')' for '(' at pat[open_pos]. Sets *has_top_alt if any '|' appears at inner depth 0.
static bool find_matching_paren(const char *pat, size_t len, size_t open_pos, size_t *out_close,
                                bool *out_has_top_alt) {
    int depth = 1;
    bool has_alt = false;
    size_t i = open_pos + 1;
    while (i < len) {
        char c = pat[i];
        if (c == '\\') {
            i += (i + 1 < len) ? 2u : 1u;
            continue;
        }
        if (c == '[') {
            if (!skip_char_class(pat, len, &i)) {
                return false;
            }
            continue;
        }
        if (c == '(') {
            depth++;
            i++;
            continue;
        }
        if (c == ')') {
            depth--;
            if (depth == 0) {
                *out_close = i;
                *out_has_top_alt = has_alt;
                return true;
            }
            i++;
            continue;
        }
        if (c == '|' && depth == 1) {
            has_alt = true;
        }
        i++;
    }
    return false;
}

// Soundly extract the longest (tie-broken by rarest byte) mandatory literal substring
// from a single alternation-free branch.
// Never extracts across optional quantifiers, lookarounds, or alternation boundaries.
static bool extract_mandatory_lit_branch(const char *pat, size_t len, int depth, bool ci,
                                         char *best_buf, size_t *best_len) {
    *best_len = 0;
    if (depth > 8 || len == 0) {
        return true;
    }

    char *cur = (char *)malloc(len + 1);
    if (cur == nullptr) {
        return false;
    }
    size_t cur_len = 0;
    uint8_t best_freq = 255;

#define FLUSH_CUR()                                                                             \
    do {                                                                                        \
        if (cur_len > 0) {                                                                      \
            uint8_t cf = lit_min_byte_freq(cur, cur_len, ci);                                   \
            if (cur_len > *best_len || (cur_len == *best_len && cf < best_freq)) {              \
                memcpy(best_buf, cur, cur_len);                                                 \
                *best_len = cur_len;                                                            \
                best_freq = cf;                                                                 \
            }                                                                                   \
        }                                                                                       \
        cur_len = 0;                                                                            \
    } while (0)

    size_t i = 0;
    while (i < len) {
        char c = pat[i];
        if (c == '|') {
            // Unexpected alternation inside branch -> bail safely
            FLUSH_CUR();
            free(cur);
            *best_len = 0;
            return true;
        }
        if (c == '^' || c == '$') {
            FLUSH_CUR();
            i++;
            continue;
        }
        if (c == '.') {
            FLUSH_CUR();
            i++;
            size_t min_rep = 0;
            bool has_q = false;
            parse_quantifier(pat, len, &i, &min_rep, &has_q);
            continue;
        }
        if (c == '[') {
            FLUSH_CUR();
            if (!skip_char_class(pat, len, &i)) {
                free(cur);
                *best_len = 0;
                return false;
            }
            size_t min_rep = 0;
            bool has_q = false;
            parse_quantifier(pat, len, &i, &min_rep, &has_q);
            continue;
        }
        if (c == '(') {
            FLUSH_CUR();
            size_t close_pos = 0;
            bool has_alt = false;
            if (!find_matching_paren(pat, len, i, &close_pos, &has_alt)) {
                free(cur);
                *best_len = 0;
                return false;
            }
            size_t after = close_pos + 1;
            size_t min_rep = 1;
            bool has_q = false;
            parse_quantifier(pat, len, &after, &min_rep, &has_q);

            // Inspect group prefix: only recurse into normal (...) or non-capturing (?:...)
            // when the group is mandatory (min_rep >= 1) and has no internal '|'.
            bool is_lookaround_or_special = false;
            size_t inner_start = i + 1;
            if (inner_start < close_pos && pat[inner_start] == '?') {
                if (inner_start + 1 < close_pos && pat[inner_start + 1] == ':') {
                    inner_start += 2;
                } else {
                    is_lookaround_or_special = true;
                }
            }

            if (!is_lookaround_or_special && !has_alt && min_rep >= 1 && inner_start < close_pos) {
                size_t inner_len = close_pos - inner_start;
                char *sub_buf = (char *)malloc(inner_len + 1);
                if (sub_buf != nullptr) {
                    size_t sub_len = 0;
                    if (extract_mandatory_lit_branch(pat + inner_start, inner_len, depth + 1, ci,
                                                     sub_buf, &sub_len) &&
                        sub_len > 0) {
                        uint8_t sf = lit_min_byte_freq(sub_buf, sub_len, ci);
                        if (sub_len > *best_len || (sub_len == *best_len && sf < best_freq)) {
                            memcpy(best_buf, sub_buf, sub_len);
                            *best_len = sub_len;
                            best_freq = sf;
                        }
                    }
                    free(sub_buf);
                }
            }
            i = after;
            continue;
        }
        if (c == '\\') {
            if (i + 1 >= len) {
                FLUSH_CUR();
                break;
            }
            char next = pat[i + 1];
            // Handle \Q...\E literal quote
            if (next == 'Q') {
                i += 2;
                while (i < len) {
                    if (pat[i] == '\\' && i + 1 < len && pat[i + 1] == 'E') {
                        i += 2;
                        break;
                    }
                    if (pat[i] == '\n') {
                        FLUSH_CUR();
                    } else {
                        cur[cur_len++] = pat[i];
                    }
                    i++;
                }
                continue;
            }
            bool is_lit = false;
            char lit_ch = 0;
            if (is_escaped_literal_char(next)) {
                is_lit = true;
                lit_ch = next;
            } else if (next == 't') {
                is_lit = true;
                lit_ch = '\t';
            } else if (next == 'r') {
                is_lit = true;
                lit_ch = '\r';
            }
            if (is_lit) {
                size_t after = i + 2;
                size_t min_rep = 1;
                bool has_q = false;
                parse_quantifier(pat, len, &after, &min_rep, &has_q);
                if (min_rep == 0) {
                    FLUSH_CUR();
                } else if (has_q) {
                    cur[cur_len++] = lit_ch;
                    FLUSH_CUR();
                } else {
                    cur[cur_len++] = lit_ch;
                }
                i = after;
            } else {
                FLUSH_CUR();
                i += 2;
                if ((next == 'p' || next == 'P') && i < len && pat[i] == '{') {
                    while (i < len && pat[i] != '}') {
                        i++;
                    }
                    if (i < len) {
                        i++;
                    }
                } else if (next == 'x' || next == 'u' || next == 'U') {
                    uint32_t dummy_cp = 0;
                    size_t digits = (next == 'x') ? 2u : (next == 'u' ? 4u : 8u);
                    scan_hex_escape(pat, len, &i, digits, &dummy_cp);
                }
                size_t min_rep = 0;
                bool has_q = false;
                parse_quantifier(pat, len, &i, &min_rep, &has_q);
            }
            continue;
        }
        if (c == '*' || c == '+' || c == '?' || c == ')' || c == ']' || c == '{' || c == '}') {
            FLUSH_CUR();
            i++;
            continue;
        }
        // Ordinary literal byte (skip '\n' so prefilter stays strictly single-line)
        if (c == '\n') {
            FLUSH_CUR();
            i++;
            continue;
        }
        size_t after = i + 1;
        size_t min_rep = 1;
        bool has_q = false;
        parse_quantifier(pat, len, &after, &min_rep, &has_q);
        if (min_rep == 0) {
            FLUSH_CUR();
        } else if (has_q) {
            cur[cur_len++] = c;
            FLUSH_CUR();
        } else {
            cur[cur_len++] = c;
        }
        i = after;
    }

    FLUSH_CUR();
#undef FLUSH_CUR
    free(cur);
    return true;
}

// Extract mandatory prefilter literals across all patterns' top-level '|' branches.
// Succeeds ONLY if every top-level branch of every pattern yields a non-empty mandatory literal
// (and total branches <= CRG_TEDDY_MAX_PATTERNS).
static bool extract_prefilter_literals(const crg_pattern_opts_t *opts, bool ci, lit_vec_t *out) {
    if (opts->multiline) {
        return false;
    }
    for (size_t p_idx = 0; p_idx < opts->pattern_count; ++p_idx) {
        const char *pat = opts->patterns[p_idx];
        size_t len = strlen(pat);
        if (len == 0) {
            return false;
        }
        if (opts->fixed_strings) {
            if (memchr(pat, '\n', len) != nullptr || (ci && bytes_has_non_ascii(pat, len))) {
                return false;
            }
            char *copy = dup_lower_or_exact(pat, len, ci);
            if (copy == nullptr || !lit_vec_push(out, copy, len)) {
                return false;
            }
            if (out->count > CRG_TEDDY_MAX_PATTERNS) {
                return false;
            }
            continue;
        }

        if (regex_has_inline_case_flag(pat, len)) {
            return false;
        }
        if (ci && bytes_has_non_ascii(pat, len)) {
            return false;
        }

        // Split on top-level '|' (respecting escapes, char classes, and nested parens)
        int depth = 0;
        size_t seg_start = 0;
        char *best_buf = (char *)malloc(len + 1);
        if (best_buf == nullptr) {
            return false;
        }

        for (size_t i = 0; i <= len; ++i) {
            bool is_split = false;
            if (i == len) {
                is_split = true;
            } else if (pat[i] == '\\') {
                i++;
                if (i >= len) {
                    free(best_buf);
                    return false;
                }
                continue;
            } else if (pat[i] == '[') {
                if (!skip_char_class(pat, len, &i)) {
                    free(best_buf);
                    return false;
                }
                i--; // loop will increment
                continue;
            } else if (pat[i] == '(') {
                depth++;
                continue;
            } else if (pat[i] == ')') {
                depth--;
                if (depth < 0) {
                    free(best_buf);
                    return false;
                }
                continue;
            } else if (pat[i] == '|' && depth == 0) {
                is_split = true;
            }

            if (is_split) {
                size_t seg_len = i - seg_start;
                size_t lit_len = 0;
                if (seg_len == 0 ||
                    !extract_mandatory_lit_branch(pat + seg_start, seg_len, 0, ci, best_buf,
                                                  &lit_len) ||
                    lit_len == 0) {
                    free(best_buf);
                    return false;
                }
                if (lit_len == 1 && !is_good_single_byte_prefilter((uint8_t)best_buf[0], ci)) {
                    free(best_buf);
                    return false;
                }
                if (ci && bytes_has_non_ascii(best_buf, lit_len)) {
                    free(best_buf);
                    return false;
                }
                char *copy = dup_lower_or_exact(best_buf, lit_len, ci);
                if (copy == nullptr || !lit_vec_push(out, copy, lit_len)) {
                    free(best_buf);
                    return false;
                }
                if (out->count > CRG_TEDDY_MAX_PATTERNS) {
                    free(best_buf);
                    return false;
                }
                seg_start = i + 1;
            }
        }
        free(best_buf);
    }

    lit_vec_dedup(out);
    return out->count > 0 && out->count <= CRG_TEDDY_MAX_PATTERNS;
}

/* ============================================================================
 * 2-Byte Character-Class + Literal Transition Prefilter Extraction
 * ============================================================================ */
typedef struct {
    uint64_t lo; // ASCII 0..63
    uint64_t hi; // ASCII 64..127
} ascii_set_t;

CRG_INLINE void ascii_set_add(ascii_set_t *s, uint8_t c) {
    if (c < 64u) {
        s->lo |= (1ULL << c);
    } else if (c < 128u) {
        s->hi |= (1ULL << (c - 64u));
    }
}

CRG_INLINE bool ascii_set_has(ascii_set_t s, uint8_t c) {
    if (c < 64u) {
        return (s.lo & (1ULL << c)) != 0;
    }
    if (c < 128u) {
        return (s.hi & (1ULL << (c - 64u))) != 0;
    }
    return false;
}

CRG_INLINE void ascii_set_fold_ci(ascii_set_t *s) {
    uint64_t upper = (s->hi >> ('A' - 64)) & ((1ULL << 26) - 1ULL);
    uint64_t lower = (s->hi >> ('a' - 64)) & ((1ULL << 26) - 1ULL);
    uint64_t both = upper | lower;
    s->hi |= (both << ('A' - 64)) | (both << ('a' - 64));
}

CRG_INLINE unsigned ascii_set_count(ascii_set_t s) {
    return (unsigned)__builtin_popcountll(s.lo) + (unsigned)__builtin_popcountll(s.hi);
}

static ascii_set_t ascii_set_digit(void) {
    ascii_set_t s = {0, 0};
    for (uint8_t c = '0'; c <= '9'; ++c) {
        ascii_set_add(&s, c);
    }
    return s;
}

static ascii_set_t ascii_set_space(bool include_nl) {
    ascii_set_t s = {0, 0};
    ascii_set_add(&s, ' ');
    ascii_set_add(&s, '\t');
    ascii_set_add(&s, '\v');
    ascii_set_add(&s, '\f');
    ascii_set_add(&s, '\r');
    if (include_nl) {
        ascii_set_add(&s, '\n');
    }
    return s;
}

static ascii_set_t ascii_set_word(void) {
    ascii_set_t s = ascii_set_digit();
    for (uint8_t c = 'A'; c <= 'Z'; ++c) {
        ascii_set_add(&s, c);
    }
    for (uint8_t c = 'a'; c <= 'z'; ++c) {
        ascii_set_add(&s, c);
    }
    ascii_set_add(&s, '_');
    return s;
}

// Parse an ASCII bracket character class `[...]` starting at pat[*pos] == '['.
// Returns false on negated/POSIX/Unicode/non-ASCII or syntax error (unless allow_negated is true).
static bool parse_ascii_bracket_class(const char *pat, size_t len, size_t *pos, bool ci,
                                      bool allow_negated, bool exclude_nl, ascii_set_t *out_set,
                                      bool *out_has_escape_class) {
    size_t i = *pos;
    if (i >= len || pat[i] != '[') {
        return false;
    }
    i++;
    bool negated = false;
    if (i < len && pat[i] == '^') {
        if (!allow_negated) {
            return false;
        }
        negated = true;
        i++;
    }

    ascii_set_t s = {0, 0};
    bool has_esc_cls = false;
    bool first = true;

    while (i < len) {
        if (pat[i] == ']' && !first) {
            i++;
            if (ci) {
                ascii_set_fold_ci(&s);
            }
            if (negated) {
                s.lo = ~s.lo;
                s.hi = ~s.hi;
            }
            if (exclude_nl) {
                s.lo &= ~(1ULL << (unsigned)'\n');
            }
            if ((s.lo | s.hi) == 0) {
                return false;
            }
            *pos = i;
            *out_set = s;
            if (out_has_escape_class != nullptr) {
                *out_has_escape_class = has_esc_cls;
            }
            return true;
        }
        first = false;

        // Reject POSIX classes [[:...]] and Rust nested classes / intersections &&
        if (pat[i] == '[' && i + 1 < len && (pat[i + 1] == ':' || pat[i + 1] == '.' || pat[i + 1] == '=')) {
            return false;
        }
        if (pat[i] == '&' && i + 1 < len && pat[i + 1] == '&') {
            return false;
        }

        bool is_single = false;
        uint8_t ch = 0;

        if (pat[i] == '\\') {
            if (i + 1 >= len) {
                return false;
            }
            char next = pat[i + 1];
            i += 2;
            if (next == 'd') {
                ascii_set_t d = ascii_set_digit();
                s.lo |= d.lo;
                s.hi |= d.hi;
                has_esc_cls = true;
                continue;
            } else if (next == 'w') {
                ascii_set_t w = ascii_set_word();
                s.lo |= w.lo;
                s.hi |= w.hi;
                has_esc_cls = true;
                continue;
            } else if (next == 's') {
                ascii_set_t sp = ascii_set_space(!exclude_nl);
                s.lo |= sp.lo;
                s.hi |= sp.hi;
                has_esc_cls = true;
                continue;
            } else if (next == 't') {
                is_single = true;
                ch = (uint8_t)'\t';
            } else if (next == 'r') {
                is_single = true;
                ch = (uint8_t)'\r';
            } else if (is_escaped_literal_char(next)) {
                is_single = true;
                ch = (uint8_t)next;
            } else {
                return false;
            }
        } else {
            unsigned char b = (unsigned char)pat[i++];
            if (b >= 0x80u || b == '\n') {
                return false;
            }
            is_single = true;
            ch = (uint8_t)b;
        }

        if (is_single && i + 1 < len && pat[i] == '-' && pat[i + 1] != ']') {
            i++; // consume '-'
            uint8_t end_ch = 0;
            if (pat[i] == '\\') {
                if (i + 1 >= len) {
                    return false;
                }
                char next = pat[i + 1];
                i += 2;
                if (next == 't') {
                    end_ch = (uint8_t)'\t';
                } else if (next == 'r') {
                    end_ch = (uint8_t)'\r';
                } else if (is_escaped_literal_char(next)) {
                    end_ch = (uint8_t)next;
                } else {
                    return false;
                }
            } else {
                unsigned char b = (unsigned char)pat[i++];
                if (b >= 0x80u || b == '\n') {
                    return false;
                }
                end_ch = (uint8_t)b;
            }
            if (end_ch < ch) {
                return false;
            }
            for (unsigned c = ch; c <= end_ch; ++c) {
                ascii_set_add(&s, (uint8_t)c);
            }
        } else if (is_single) {
            ascii_set_add(&s, ch);
        }
    }
    return false;
}

static void init_class_lit_from_ascii_set(crg_class_lit_t *cl, ascii_set_t set, uint8_t lit,
                                          bool lit_is_second, bool ci, bool allow_non_ascii) {
    ascii_set_t s_dig = ascii_set_digit();
    ascii_set_t s_sp = ascii_set_space(true);
    ascii_set_t s_sp_no_nl = ascii_set_space(false);
    ascii_set_t s_word = ascii_set_word();
    ascii_set_t s_upper = {0, ((1ULL << 26) - 1ULL) << ('A' - 64)};
    ascii_set_t s_lower = {0, ((1ULL << 26) - 1ULL) << ('a' - 64)};
    ascii_set_t s_alpha = {0, s_upper.hi | s_lower.hi};

    if (set.lo == s_dig.lo && set.hi == s_dig.hi) {
        crg_class_lit_init(cl, CRG_CC_DIGIT, lit, lit_is_second, ci, allow_non_ascii);
        return;
    }
    if ((set.lo == s_sp.lo && set.hi == s_sp.hi) ||
        (set.lo == s_sp_no_nl.lo && set.hi == s_sp_no_nl.hi)) {
        crg_class_lit_init(cl, CRG_CC_SPACE, lit, lit_is_second, ci, allow_non_ascii);
        return;
    }
    if (set.lo == s_word.lo && set.hi == s_word.hi) {
        crg_class_lit_init(cl, CRG_CC_WORD, lit, lit_is_second, ci, allow_non_ascii);
        return;
    }
    if (set.lo == s_alpha.lo && set.hi == s_alpha.hi) {
        crg_class_lit_init(cl, CRG_CC_ALPHA, lit, lit_is_second, ci, allow_non_ascii);
        return;
    }
    if (set.lo == s_upper.lo && set.hi == s_upper.hi) {
        crg_class_lit_init(cl, CRG_CC_UPPER, lit, lit_is_second, ci, allow_non_ascii);
        return;
    }
    if (set.lo == s_lower.lo && set.hi == s_lower.hi) {
        crg_class_lit_init(cl, CRG_CC_LOWER, lit, lit_is_second, ci, allow_non_ascii);
        return;
    }

    // Check if contiguous range [lo_b .. hi_b]
    unsigned min_b = 128;
    unsigned max_b = 0;
    unsigned cnt = 0;
    for (unsigned c = 0; c < 128; ++c) {
        if (ascii_set_has(set, (uint8_t)c)) {
            if (c < min_b) {
                min_b = c;
            }
            if (c > max_b) {
                max_b = c;
            }
            cnt++;
        }
    }
    if (cnt > 0 && cnt == (max_b - min_b + 1u)) {
        crg_class_lit_init_range(cl, (uint8_t)min_b, (uint8_t)max_b, lit, lit_is_second, ci,
                                 allow_non_ascii);
        return;
    }

    uint8_t bitmap[16] = {0};
    for (unsigned c = 0; c < 128; ++c) {
        if (ascii_set_has(set, (uint8_t)c)) {
            bitmap[c >> 3] |= (uint8_t)(1u << (c & 7u));
        }
    }
    crg_class_lit_init_ascii_set(cl, bitmap, lit, lit_is_second, ci, allow_non_ascii);
}

static bool is_good_class_lit_candidate(ascii_set_t set, uint8_t lit, bool ci) {
    uint8_t lb = ci ? crg_ascii_tolower(lit) : lit;
    if (lb == ' ' || lb == '\t' || lb == '\r' || lb == '\n') {
        return false;
    }
    unsigned sz = ascii_set_count(set);
    if (sz == 0 || sz > 64) {
        return false;
    }
    if (is_good_single_byte_prefilter(lb, ci)) {
        return true;
    }
    // Even for common letters, pairing with a tight class (<= 16 bytes, e.g. digits) is selective
    return sz <= 16;
}

static bool has_top_level_alternation(const char *pat, size_t len) {
    int depth = 0;
    for (size_t i = 0; i < len; ++i) {
        if (pat[i] == '\\') {
            i++;
            continue;
        }
        if (pat[i] == '[') {
            if (!skip_char_class(pat, len, &i)) {
                return true;
            }
            i--;
            continue;
        }
        if (pat[i] == '(') {
            depth++;
        } else if (pat[i] == ')') {
            depth--;
            if (depth < 0) {
                return true;
            }
        } else if (pat[i] == '|' && depth == 0) {
            return true;
        }
    }
    return depth != 0;
}

static bool extract_prefilter_class_lit(const crg_pattern_opts_t *opts, bool ci,
                                        crg_class_lit_t *out_cl) {
    if (opts->multiline || opts->fixed_strings || opts->pattern_count != 1) {
        return false;
    }
    const char *pat = opts->patterns[0];
    size_t len = strlen(pat);
    if (len < 2 || regex_has_inline_case_flag(pat, len) || has_top_level_alternation(pat, len)) {
        return false;
    }
    if (ci && bytes_has_non_ascii(pat, len)) {
        return false;
    }

    enum : uint8_t { PREV_NONE = 0, PREV_LIT = 1, PREV_CLASS = 2 };
    uint8_t prev_kind = PREV_NONE;
    uint8_t prev_lit = 0;
    ascii_set_t prev_set = {0, 0};
    bool prev_allow_non_ascii = false;

    bool have_best = false;
    uint32_t best_score = UINT32_MAX;
    crg_class_lit_t best_cl = {0};

    size_t i = 0;
    while (i < len) {
        char c = pat[i];
        if (c == '^' || c == '$') {
            prev_kind = PREV_NONE;
            i++;
            continue;
        }
        if (c == '.') {
            prev_kind = PREV_NONE;
            i++;
            size_t mr = 0;
            bool hq = false;
            parse_quantifier(pat, len, &i, &mr, &hq);
            continue;
        }
        if (c == '(') {
            prev_kind = PREV_NONE;
            size_t close_pos = 0;
            bool has_alt = false;
            if (!find_matching_paren(pat, len, i, &close_pos, &has_alt)) {
                return false;
            }
            i = close_pos + 1;
            size_t mr = 0;
            bool hq = false;
            parse_quantifier(pat, len, &i, &mr, &hq);
            continue;
        }
        if (c == '[') {
            size_t next_i = i;
            ascii_set_t cset = {0, 0};
            bool has_esc_cls = false;
            bool ok_cls = parse_ascii_bracket_class(pat, len, &next_i, ci, false, true, &cset,
                                                    &has_esc_cls);
            if (!ok_cls) {
                if (!skip_char_class(pat, len, &i)) {
                    return false;
                }
                size_t mr = 0;
                bool hq = false;
                parse_quantifier(pat, len, &i, &mr, &hq);
                prev_kind = PREV_NONE;
                continue;
            }
            i = next_i;
            size_t min_rep = 1;
            bool has_q = false;
            parse_quantifier(pat, len, &i, &min_rep, &has_q);
            if (min_rep == 0) {
                prev_kind = PREV_NONE;
                continue;
            }
            bool allow_na = has_esc_cls && !opts->no_unicode;
            if (prev_kind == PREV_LIT && is_good_class_lit_candidate(cset, prev_lit, ci)) {
                uint8_t lb = ci ? crg_ascii_tolower(prev_lit) : prev_lit;
                uint32_t score = (uint32_t)ascii_set_count(cset) * (uint32_t)k_pat_byte_freq[lb] + 5u;
                if (!have_best || score < best_score) {
                    have_best = true;
                    best_score = score;
                    init_class_lit_from_ascii_set(&best_cl, cset, prev_lit, false, ci, allow_na);
                }
            }
            prev_kind = PREV_CLASS;
            prev_set = cset;
            prev_allow_non_ascii = allow_na;
            continue;
        }
        if (c == '\\') {
            if (i + 1 >= len) {
                break;
            }
            char next = pat[i + 1];
            if (next == 'b' || next == 'B') {
                prev_kind = PREV_NONE;
                i += 2;
                continue;
            }
            if (next == 'd' || next == 's' || next == 'w') {
                ascii_set_t cset = (next == 'd') ? ascii_set_digit()
                                                 : (next == 's' ? ascii_set_space(true)
                                                                : ascii_set_word());
                i += 2;
                size_t min_rep = 1;
                bool has_q = false;
                parse_quantifier(pat, len, &i, &min_rep, &has_q);
                if (min_rep == 0) {
                    prev_kind = PREV_NONE;
                    continue;
                }
                bool allow_na = !opts->no_unicode;
                if (prev_kind == PREV_LIT && is_good_class_lit_candidate(cset, prev_lit, ci)) {
                    uint8_t lb = ci ? crg_ascii_tolower(prev_lit) : prev_lit;
                    uint32_t score =
                        (uint32_t)ascii_set_count(cset) * (uint32_t)k_pat_byte_freq[lb] + 5u;
                    if (!have_best || score < best_score) {
                        have_best = true;
                        best_score = score;
                        init_class_lit_from_ascii_set(&best_cl, cset, prev_lit, false, ci, allow_na);
                    }
                }
                prev_kind = PREV_CLASS;
                prev_set = cset;
                prev_allow_non_ascii = allow_na;
                continue;
            }
            bool is_lit = false;
            uint8_t lit_ch = 0;
            if (is_escaped_literal_char(next)) {
                is_lit = true;
                lit_ch = (uint8_t)next;
            } else if (next == 't') {
                is_lit = true;
                lit_ch = (uint8_t)'\t';
            } else if (next == 'r') {
                is_lit = true;
                lit_ch = (uint8_t)'\r';
            }
            if (is_lit) {
                i += 2;
                size_t min_rep = 1;
                bool has_q = false;
                parse_quantifier(pat, len, &i, &min_rep, &has_q);
                if (min_rep == 0) {
                    prev_kind = PREV_NONE;
                    continue;
                }
                if (prev_kind == PREV_CLASS && is_good_class_lit_candidate(prev_set, lit_ch, ci)) {
                    uint8_t lb = ci ? crg_ascii_tolower(lit_ch) : lit_ch;
                    uint32_t score =
                        (uint32_t)ascii_set_count(prev_set) * (uint32_t)k_pat_byte_freq[lb];
                    if (!have_best || score < best_score) {
                        have_best = true;
                        best_score = score;
                        init_class_lit_from_ascii_set(&best_cl, prev_set, lit_ch, true, ci,
                                                      prev_allow_non_ascii);
                    }
                }
                prev_kind = PREV_LIT;
                prev_lit = lit_ch;
                continue;
            }
            // Any other escape (\p, \x, \u, \K, etc.)
            prev_kind = PREV_NONE;
            i += 2;
            if ((next == 'p' || next == 'P') && i < len && pat[i] == '{') {
                while (i < len && pat[i] != '}') {
                    i++;
                }
                if (i < len) {
                    i++;
                }
            } else if (next == 'x' || next == 'u' || next == 'U') {
                uint32_t dummy_cp = 0;
                size_t digits = (next == 'x') ? 2u : (next == 'u' ? 4u : 8u);
                scan_hex_escape(pat, len, &i, digits, &dummy_cp);
            }
            size_t mr = 0;
            bool hq = false;
            parse_quantifier(pat, len, &i, &mr, &hq);
            continue;
        }
        if (c == '*' || c == '+' || c == '?' || c == ')' || c == ']' || c == '{' || c == '}' ||
            c == '\n') {
            prev_kind = PREV_NONE;
            i++;
            continue;
        }
        unsigned char b = (unsigned char)c;
        if (ci && b >= 0x80u) {
            return false;
        }
        i++;
        size_t min_rep = 1;
        bool has_q = false;
        parse_quantifier(pat, len, &i, &min_rep, &has_q);
        if (min_rep == 0) {
            prev_kind = PREV_NONE;
            continue;
        }
        if (prev_kind == PREV_CLASS && is_good_class_lit_candidate(prev_set, b, ci)) {
            uint8_t lb = ci ? crg_ascii_tolower(b) : b;
            uint32_t score = (uint32_t)ascii_set_count(prev_set) * (uint32_t)k_pat_byte_freq[lb];
            if (!have_best || score < best_score) {
                have_best = true;
                best_score = score;
                init_class_lit_from_ascii_set(&best_cl, prev_set, b, true, ci, prev_allow_non_ascii);
            }
        }
        prev_kind = PREV_LIT;
        prev_lit = b;
    }

    if (have_best) {
        *out_cl = best_cl;
        return true;
    }
    return false;
}

/* ============================================================================
 * 64-Bit Glushkov / Shift-And Bit-Parallel NFA Compiler & Matcher
 * ============================================================================ */
typedef struct {
    uint64_t first;
    uint64_t last;
    uint64_t all_pos;
    ascii_set_t first_chars;
    ascii_set_t body_chars;
    size_t min_len;
    size_t max_len; // SIZE_MAX if unbounded
    bool nullable;
} gl_frag_t;

typedef struct {
    const char *src;
    size_t len;
    size_t pos;
    bool ci;
    crg_glushkov_t *g;
    uint8_t num_pos;
    int depth;
} gl_parser_t;

static bool gl_add_pos(gl_parser_t *p, ascii_set_t set, gl_frag_t *out) {
    if (p->num_pos >= CRG_GLUSHKOV_MAX_POS) {
        return false;
    }
    // Single-line Glushkov never matches '\n'
    set.lo &= ~(1ULL << (unsigned)'\n');
    if ((set.lo | set.hi) == 0) {
        return false;
    }
    uint8_t k = p->num_pos++;
    uint64_t bit = 1ULL << k;
    for (unsigned c = 0; c < 64; ++c) {
        if ((set.lo & (1ULL << c)) != 0) {
            p->g->char_mask[c] |= bit;
        }
    }
    for (unsigned c = 0; c < 64; ++c) {
        if ((set.hi & (1ULL << c)) != 0) {
            p->g->char_mask[64u + c] |= bit;
        }
    }
    out->first = bit;
    out->last = bit;
    out->all_pos = bit;
    out->first_chars = set;
    out->body_chars = set;
    out->min_len = 1;
    out->max_len = 1;
    out->nullable = false;
    return true;
}

static gl_frag_t gl_concat_frags(gl_parser_t *p, gl_frag_t a, gl_frag_t b) {
    uint64_t m = a.last;
    while (m != 0) {
        unsigned bit = (unsigned)__builtin_ctzll(m);
        m &= m - 1ULL;
        p->g->follow[bit] |= b.first;
    }
    gl_frag_t r;
    r.first = a.first | (a.nullable ? b.first : 0ULL);
    r.last = b.last | (b.nullable ? a.last : 0ULL);
    r.all_pos = a.all_pos | b.all_pos;
    r.first_chars.lo = a.first_chars.lo | (a.nullable ? b.first_chars.lo : 0ULL);
    r.first_chars.hi = a.first_chars.hi | (a.nullable ? b.first_chars.hi : 0ULL);
    r.body_chars.lo = a.body_chars.lo | b.body_chars.lo;
    r.body_chars.hi = a.body_chars.hi | b.body_chars.hi;
    r.min_len = a.min_len + b.min_len;
    r.max_len = (a.max_len == SIZE_MAX || b.max_len == SIZE_MAX) ? SIZE_MAX : (a.max_len + b.max_len);
    r.nullable = a.nullable && b.nullable;
    return r;
}

static void gl_make_plus(gl_parser_t *p, gl_frag_t *f) {
    uint64_t m = f->last;
    while (m != 0) {
        unsigned bit = (unsigned)__builtin_ctzll(m);
        m &= m - 1ULL;
        p->g->follow[bit] |= f->first;
    }
    f->max_len = SIZE_MAX;
}

static void gl_make_opt(gl_frag_t *f) {
    f->nullable = true;
    f->min_len = 0;
}

static bool gl_parse_alt(gl_parser_t *p, bool end_anchored, gl_frag_t *out);

static bool gl_parse_atom(gl_parser_t *p, gl_frag_t *out) {
    if (p->pos >= p->len) {
        return false;
    }
    char c = p->src[p->pos];
    if (c == '(') {
        if (p->depth >= 16) {
            return false;
        }
        p->pos++;
        if (p->pos < p->len && p->src[p->pos] == '?') {
            if (p->pos + 1 < p->len && p->src[p->pos + 1] == ':') {
                p->pos += 2; // non-capturing group (?:...)
            } else {
                return false; // lookaround, inline flags, named capture, etc. -> PCRE2
            }
        } else {
            p->g->has_captures = true;
        }
        p->depth++;
        bool ok = gl_parse_alt(p, false, out);
        p->depth--;
        if (!ok || p->pos >= p->len || p->src[p->pos] != ')') {
            return false;
        }
        p->pos++;
        return true;
    }
    if (c == '[') {
        ascii_set_t set = {0, 0};
        if (!parse_ascii_bracket_class(p->src, p->len, &p->pos, p->ci, true, true, &set, nullptr)) {
            return false;
        }
        return gl_add_pos(p, set, out);
    }
    if (c == '.') {
        p->pos++;
        p->g->has_dot = true;
        ascii_set_t all = {UINT64_MAX & ~(1ULL << (unsigned)'\n'), UINT64_MAX};
        return gl_add_pos(p, all, out);
    }
    if (c == '\\') {
        if (p->pos + 1 >= p->len) {
            return false;
        }
        char next = p->src[p->pos + 1];
        p->pos += 2;
        ascii_set_t set = {0, 0};
        if (next == 'd') {
            set = ascii_set_digit();
        } else if (next == 'D') {
            ascii_set_t d = ascii_set_digit();
            set.lo = ~d.lo & ~(1ULL << (unsigned)'\n');
            set.hi = ~d.hi;
        } else if (next == 'w') {
            set = ascii_set_word();
        } else if (next == 'W') {
            ascii_set_t w = ascii_set_word();
            set.lo = ~w.lo & ~(1ULL << (unsigned)'\n');
            set.hi = ~w.hi;
        } else if (next == 's') {
            set = ascii_set_space(false);
        } else if (next == 'S') {
            ascii_set_t sp = ascii_set_space(true);
            set.lo = ~sp.lo & ~(1ULL << (unsigned)'\n');
            set.hi = ~sp.hi;
        } else if (next == 't') {
            ascii_set_add(&set, '\t');
        } else if (next == 'r') {
            ascii_set_add(&set, '\r');
        } else if (is_escaped_literal_char(next)) {
            ascii_set_add(&set, (uint8_t)next);
            if (p->ci) {
                ascii_set_fold_ci(&set);
            }
        } else {
            // Backreferences, \b inside group, \p, \x, \u, \K, etc. -> PCRE2
            return false;
        }
        return gl_add_pos(p, set, out);
    }
    if (c == '^' || c == '$' || c == '*' || c == '+' || c == '?' || c == '{' || c == '}' ||
        c == '|' || c == ')' || c == ']' || c == '\n') {
        return false;
    }
    unsigned char b = (unsigned char)c;
    if (b >= 0x80u || b == 0u) {
        return false;
    }
    p->pos++;
    ascii_set_t set = {0, 0};
    ascii_set_add(&set, b);
    if (p->ci) {
        ascii_set_fold_ci(&set);
    }
    return gl_add_pos(p, set, out);
}

static bool gl_parse_quantified(gl_parser_t *p, gl_frag_t *out) {
    size_t atom_start = p->pos;
    gl_frag_t base;
    if (!gl_parse_atom(p, &base)) {
        return false;
    }
    size_t atom_end = p->pos;

    if (p->pos >= p->len) {
        *out = base;
        return true;
    }

    char q = p->src[p->pos];
    if (q != '?' && q != '*' && q != '+' && q != '{') {
        *out = base;
        return true;
    }

    size_t min_rep = 1;
    size_t max_rep = 1;
    bool unbounded = false;

    if (q == '?') {
        min_rep = 0;
        max_rep = 1;
        p->pos++;
    } else if (q == '*') {
        min_rep = 0;
        unbounded = true;
        p->pos++;
    } else if (q == '+') {
        min_rep = 1;
        unbounded = true;
        p->pos++;
    } else {
        // Parse {n}, {n,}, {n,m}
        size_t j = p->pos + 1;
        size_t n = 0;
        bool has_n = false;
        while (j < p->len && p->src[j] >= '0' && p->src[j] <= '9') {
            n = n * 10u + (size_t)(p->src[j] - '0');
            if (n > CRG_GLUSHKOV_MAX_POS) {
                return false;
            }
            has_n = true;
            j++;
        }
        if (!has_n || j >= p->len) {
            return false;
        }
        if (p->src[j] == '}') {
            min_rep = n;
            max_rep = n;
            j++;
        } else if (p->src[j] == ',') {
            j++;
            if (j < p->len && p->src[j] == '}') {
                min_rep = n;
                unbounded = true;
                j++;
            } else {
                size_t m = 0;
                bool has_m = false;
                while (j < p->len && p->src[j] >= '0' && p->src[j] <= '9') {
                    m = m * 10u + (size_t)(p->src[j] - '0');
                    if (m > CRG_GLUSHKOV_MAX_POS) {
                        return false;
                    }
                    has_m = true;
                    j++;
                }
                if (!has_m || j >= p->len || p->src[j] != '}' || m < n) {
                    return false;
                }
                min_rep = n;
                max_rep = m;
                j++;
            }
        } else {
            return false;
        }
        p->pos = j;
    }

    // Reject lazy (*?, +?, ??, {n,m}?) and possessive (*+, ++, ?+, {n,m}+) quantifiers
    if (p->pos < p->len && (p->src[p->pos] == '?' || p->src[p->pos] == '+')) {
        return false;
    }

    // Reject {0} / {0,0} or quantified variable-length subexpressions (e.g. (a+b?)+)
    if (!unbounded && max_rep == 0) {
        return false;
    }
    if ((unbounded || min_rep != max_rep) && base.min_len != base.max_len) {
        return false;
    }

    size_t after_quant = p->pos;

    if (unbounded) {
        if (min_rep == 0) {
            gl_make_plus(p, &base);
            gl_make_opt(&base);
            *out = base;
            return true;
        }
        if (min_rep == 1) {
            gl_make_plus(p, &base);
            *out = base;
            return true;
        }
        // {n,} with n >= 2: (n - 1) mandatory copies followed by 1 copy with '+'
        gl_frag_t acc = base;
        for (size_t rep = 1; rep < min_rep; ++rep) {
            p->pos = atom_start;
            gl_frag_t copy;
            if (!gl_parse_atom(p, &copy) || p->pos != atom_end) {
                return false;
            }
            if (rep + 1 == min_rep) {
                gl_make_plus(p, &copy);
            }
            acc = gl_concat_frags(p, acc, copy);
        }
        p->pos = after_quant;
        *out = acc;
        return true;
    }

    // Bounded {min_rep, max_rep} with max_rep >= 1
    if (min_rep == 1 && max_rep == 1) {
        *out = base;
        return true;
    }
    if (min_rep == 0 && max_rep == 1) {
        gl_make_opt(&base);
        *out = base;
        return true;
    }

    // Collect copies: first copy is `base`, then (max_rep - 1) fresh clones
    gl_frag_t copies[CRG_GLUSHKOV_MAX_POS];
    copies[0] = base;
    for (size_t rep = 1; rep < max_rep; ++rep) {
        p->pos = atom_start;
        if (!gl_parse_atom(p, &copies[rep]) || p->pos != atom_end) {
            return false;
        }
    }
    p->pos = after_quant;

    // Build optional tail right-associatively: c_{min} (c_{min+1} (... )?)?
    // Keeps follow[k] strictly linear (pure Shift-And!).
    gl_frag_t acc;
    if (min_rep == max_rep) {
        acc = copies[0];
        for (size_t k = 1; k < max_rep; ++k) {
            acc = gl_concat_frags(p, acc, copies[k]);
        }
    } else {
        gl_frag_t tail = copies[max_rep - 1];
        gl_make_opt(&tail);
        for (size_t k = max_rep - 1; k > min_rep; --k) {
            tail = gl_concat_frags(p, copies[k - 1], tail);
            gl_make_opt(&tail);
        }
        if (min_rep == 0) {
            acc = tail;
        } else {
            acc = copies[0];
            for (size_t k = 1; k < min_rep; ++k) {
                acc = gl_concat_frags(p, acc, copies[k]);
            }
            acc = gl_concat_frags(p, acc, tail);
        }
    }

    *out = acc;
    return true;
}

static bool gl_parse_concat(gl_parser_t *p, bool end_anchored, gl_frag_t *out) {
    gl_frag_t items[CRG_GLUSHKOV_MAX_POS];
    size_t count = 0;

    while (p->pos < p->len && p->src[p->pos] != '|' && p->src[p->pos] != ')') {
        if (count >= CRG_GLUSHKOV_MAX_POS) {
            return false;
        }
        if (!gl_parse_quantified(p, &items[count])) {
            return false;
        }
        count++;
    }
    if (count == 0) {
        return false; // reject empty branches
    }

    // Verify greedy leftmost-first == longest-from-start equivalence right-to-left:
    // Every variable-length item must either be end-anchored, have a strictly fixed-length
    // suffix (including empty suffix at tail), or have body_chars disjoint from suffix first_chars.
    bool suf_fixed = true;
    ascii_set_t suf_first = {0, 0};
    for (size_t idx = count; idx > 0; --idx) {
        size_t i = idx - 1;
        if (items[i].min_len != items[i].max_len) {
            bool disjoint = ((items[i].body_chars.lo & suf_first.lo) == 0) &&
                            ((items[i].body_chars.hi & suf_first.hi) == 0);
            if (!end_anchored && !suf_fixed && !disjoint) {
                return false;
            }
        }
        suf_fixed = suf_fixed && (items[i].min_len == items[i].max_len);
        if (items[i].nullable) {
            suf_first.lo |= items[i].first_chars.lo;
            suf_first.hi |= items[i].first_chars.hi;
        } else {
            suf_first = items[i].first_chars;
        }
    }

    gl_frag_t acc = items[0];
    for (size_t i = 1; i < count; ++i) {
        acc = gl_concat_frags(p, acc, items[i]);
    }
    *out = acc;
    return true;
}

static bool gl_parse_alt(gl_parser_t *p, bool end_anchored, gl_frag_t *out) {
    gl_frag_t acc;
    if (!gl_parse_concat(p, end_anchored, &acc)) {
        return false;
    }

    while (p->pos < p->len && p->src[p->pos] == '|') {
        p->pos++;
        gl_frag_t rhs;
        if (!gl_parse_concat(p, end_anchored, &rhs)) {
            return false;
        }
        if (acc.nullable || rhs.nullable) {
            return false;
        }
        bool disjoint_first = ((acc.first_chars.lo & rhs.first_chars.lo) == 0) &&
                              ((acc.first_chars.hi & rhs.first_chars.hi) == 0);
        bool same_fixed_len = (acc.min_len == acc.max_len) && (rhs.min_len == rhs.max_len) &&
                              (acc.min_len == rhs.min_len);
        if (!disjoint_first && !same_fixed_len) {
            return false;
        }
        acc.first |= rhs.first;
        acc.last |= rhs.last;
        acc.all_pos |= rhs.all_pos;
        acc.first_chars.lo |= rhs.first_chars.lo;
        acc.first_chars.hi |= rhs.first_chars.hi;
        acc.body_chars.lo |= rhs.body_chars.lo;
        acc.body_chars.hi |= rhs.body_chars.hi;
        if (rhs.min_len < acc.min_len) {
            acc.min_len = rhs.min_len;
        }
        if (acc.max_len == SIZE_MAX || rhs.max_len == SIZE_MAX) {
            acc.max_len = SIZE_MAX;
        } else if (rhs.max_len > acc.max_len) {
            acc.max_len = rhs.max_len;
        }
    }

    *out = acc;
    return true;
}

static bool crg_glushkov_compile(const crg_pattern_opts_t *opts, bool ci, crg_glushkov_t *g) {
    if (opts->fixed_strings || opts->force_pcre2 || opts->multiline || opts->multiline_dotall ||
        opts->pattern_count != 1 || opts->patterns[0] == nullptr) {
        return false;
    }
    const char *pat = opts->patterns[0];
    size_t len = strlen(pat);
    if (len == 0 || bytes_has_non_ascii(pat, len) || regex_has_inline_case_flag(pat, len)) {
        return false;
    }

    memset(g, 0, sizeof(*g));
    if (opts->line_regexp) {
        g->anchor_start = true;
        g->anchor_end = true;
    } else if (opts->word_regexp) {
        g->word_regexp = true;
    }

    // Strip leading ^ / \b and trailing $ / \b ONLY when there is no top-level '|'
    size_t start = 0;
    size_t end = len;
    if (!has_top_level_alternation(pat, len)) {
        bool progress = true;
        while (progress && start < end) {
            progress = false;
            if (pat[start] == '^') {
                g->anchor_start = true;
                start++;
                progress = true;
            } else if (start + 1 < end && pat[start] == '\\' && pat[start + 1] == 'b') {
                g->anchor_wb_start = true;
                start += 2;
                progress = true;
            }
        }
        progress = true;
        while (progress && start < end) {
            progress = false;
            // Ensure '$' or '\b' at end is not itself escaped by an odd number of backslashes
            if (pat[end - 1] == '$') {
                size_t bs = 0;
                while (end - 1 - bs > start && pat[end - 2 - bs] == '\\') {
                    bs++;
                }
                if ((bs & 1u) == 0) {
                    g->anchor_end = true;
                    end--;
                    progress = true;
                }
            } else if (end >= start + 2 && pat[end - 2] == '\\' && pat[end - 1] == 'b') {
                size_t bs = 0;
                while (end - 2 - bs > start && pat[end - 3 - bs] == '\\') {
                    bs++;
                }
                if ((bs & 1u) == 0) {
                    g->anchor_wb_end = true;
                    end -= 2;
                    progress = true;
                }
            }
        }
    }

    if (start >= end) {
        return false;
    }

    gl_parser_t parser = {
        .src = pat + start,
        .len = end - start,
        .pos = 0,
        .ci = ci,
        .g = g,
        .num_pos = 0,
        .depth = 0,
    };

    gl_frag_t root;
    if (!gl_parse_alt(&parser, g->anchor_end, &root) || parser.pos != parser.len) {
        return false;
    }
    if (root.nullable || root.min_len == 0 || parser.num_pos == 0 ||
        parser.num_pos > CRG_GLUSHKOV_MAX_POS) {
        return false;
    }

    g->first_pos = root.first;
    g->last_pos = root.last;
    g->num_pos = parser.num_pos;
    g->min_len = root.min_len;
    g->char_mask['\n'] = 0ULL;

    // Detect pure Shift-And linear chain (follow[k] ⊆ {k, k+1} for all k)
    bool is_sa = true;
    uint64_t snext = 0;
    uint64_t sself = 0;
    for (uint8_t k = 0; k < g->num_pos; ++k) {
        uint64_t f = g->follow[k];
        uint64_t allowed = (1ULL << k) | ((k + 1u < g->num_pos) ? (1ULL << (k + 1u)) : 0ULL);
        if ((f & ~allowed) != 0) {
            is_sa = false;
            break;
        }
        if ((f & (1ULL << k)) != 0) {
            sself |= (1ULL << k);
        }
        if (k + 1u < g->num_pos && (f & (1ULL << (k + 1u))) != 0) {
            snext |= (1ULL << k);
        }
    }
    g->is_shift_and = is_sa;
    g->shift_next_mask = snext;
    g->shift_self_mask = sself;
    return true;
}

CRG_INLINE uint64_t glushkov_step(const crg_glushkov_t *g, uint64_t state) {
    if (CRG_LIKELY(g->is_shift_and)) {
        return ((state & g->shift_next_mask) << 1) | (state & g->shift_self_mask);
    }
    uint64_t next = 0;
    uint64_t s = state;
    while (s != 0) {
        unsigned bit = (unsigned)__builtin_ctzll(s);
        s &= s - 1ULL;
        next |= g->follow[bit];
    }
    return next;
}

CRG_INLINE bool glushkov_can_start(const crg_glushkov_t *g, const char *line, size_t line_len,
                                   size_t pos) {
    if (g->anchor_start && pos != 0) {
        return false;
    }
    if (g->word_regexp && pos > 0 && crg_is_word_byte((unsigned char)line[pos - 1])) {
        return false;
    }
    if (g->anchor_wb_start) {
        bool lw = (pos > 0) && crg_is_word_byte((unsigned char)line[pos - 1]);
        bool rw = (pos < line_len) && crg_is_word_byte((unsigned char)line[pos]);
        if (lw == rw) {
            return false;
        }
    }
    return true;
}

CRG_INLINE bool glushkov_can_end(const crg_glushkov_t *g, const char *line, size_t line_len,
                                 size_t pos) {
    if (g->anchor_end && pos != line_len) {
        return false;
    }
    if (g->word_regexp && pos < line_len && crg_is_word_byte((unsigned char)line[pos])) {
        return false;
    }
    if (g->anchor_wb_end) {
        bool lw = (pos > 0) && crg_is_word_byte((unsigned char)line[pos - 1]);
        bool rw = (pos < line_len) && crg_is_word_byte((unsigned char)line[pos]);
        if (lw == rw) {
            return false;
        }
    }
    return true;
}

// Run anchored Glushkov NFA starting strictly at `start` in [line, line + line_len).
// Returns longest valid match end, or SIZE_MAX if no match starts at `start`.
static inline size_t glushkov_match_anchored(const crg_glushkov_t *g, const char *line,
                                             size_t line_len, size_t start) {
    if (start + g->min_len > line_len || !glushkov_can_start(g, line, line_len, start)) {
        return SIZE_MAX;
    }
    const unsigned char *p = (const unsigned char *)line;
    uint64_t st = g->first_pos & g->char_mask[p[start]];
    if (st == 0) {
        return SIZE_MAX;
    }
    size_t best_end = SIZE_MAX;
    const uint64_t last_pos = g->last_pos;
    size_t pos = start;

    if (CRG_LIKELY(g->is_shift_and)) {
        const uint64_t snext = g->shift_next_mask;
        const uint64_t sself = g->shift_self_mask;
        for (;;) {
            if (CRG_UNLIKELY((st & last_pos) != 0) &&
                glushkov_can_end(g, line, line_len, pos + 1)) {
                best_end = pos + 1;
            }
            pos++;
            if (pos >= line_len) {
                break;
            }
            st = (((st & snext) << 1) | (st & sself)) & g->char_mask[p[pos]];
            if (st == 0) {
                break;
            }
        }
    } else {
        for (;;) {
            if (CRG_UNLIKELY((st & last_pos) != 0) &&
                glushkov_can_end(g, line, line_len, pos + 1)) {
                best_end = pos + 1;
            }
            pos++;
            if (pos >= line_len) {
                break;
            }
            st = glushkov_step(g, st) & g->char_mask[p[pos]];
            if (st == 0) {
                break;
            }
        }
    }
    return best_end;
}

// Exact leftmost-earliest + longest-end single-line Glushkov search on pure-ASCII line.
static bool glushkov_find_in_line(const crg_glushkov_t *g, const char *line, size_t line_len,
                                  size_t from, crg_match_span_t *out_span) {
    if (from + g->min_len > line_len) {
        return false;
    }
    if (g->anchor_start) {
        if (from > 0) {
            return false;
        }
        size_t end = glushkov_match_anchored(g, line, line_len, 0);
        if (end == SIZE_MAX) {
            return false;
        }
        out_span->start = 0;
        out_span->end = end;
        return true;
    }

    const unsigned char *p = (const unsigned char *)line;
    const uint64_t first_pos = g->first_pos;
    const uint64_t last_pos = g->last_pos;
    const bool has_start_cond = g->word_regexp || g->anchor_wb_start;
    const bool has_end_cond = g->anchor_end || g->word_regexp || g->anchor_wb_end;

    // Phase 1: Single-pass bit-parallel scan to detect whether any match exists and bound
    // earliest start via `first_alive`. False-positive lines exit here with zero backtracking!
    uint64_t st = 0;
    size_t first_alive = from;
    size_t accept_end = SIZE_MAX;

    if (CRG_LIKELY(g->is_shift_and)) {
        const uint64_t snext = g->shift_next_mask;
        const uint64_t sself = g->shift_self_mask;
        for (size_t pos = from; pos < line_len; ++pos) {
            if (st == 0) {
                first_alive = pos;
            }
            uint64_t inj = (!has_start_cond || glushkov_can_start(g, line, line_len, pos))
                               ? first_pos
                               : 0ULL;
            st = (((st & snext) << 1) | (st & sself) | inj) & g->char_mask[p[pos]];
            if (CRG_UNLIKELY((st & last_pos) != 0)) {
                if (!has_end_cond || glushkov_can_end(g, line, line_len, pos + 1)) {
                    accept_end = pos + 1;
                    break;
                }
            }
        }
    } else {
        for (size_t pos = from; pos < line_len; ++pos) {
            if (st == 0) {
                first_alive = pos;
            }
            uint64_t inj = (!has_start_cond || glushkov_can_start(g, line, line_len, pos))
                               ? first_pos
                               : 0ULL;
            st = (glushkov_step(g, st) | inj) & g->char_mask[p[pos]];
            if (CRG_UNLIKELY((st & last_pos) != 0)) {
                if (!has_end_cond || glushkov_can_end(g, line, line_len, pos + 1)) {
                    accept_end = pos + 1;
                    break;
                }
            }
        }
    }

    if (accept_end == SIZE_MAX) {
        return false;
    }

    // Phase 2: Find exact leftmost starting position s in [first_alive, accept_end)
    // and its exact longest valid match end.
    for (size_t s = first_alive; s < accept_end; ++s) {
        size_t e = glushkov_match_anchored(g, line, line_len, s);
        if (e != SIZE_MAX) {
            out_span->start = s;
            out_span->end = e;
            return true;
        }
    }
    return false;
}

// Multi-line buffer search for unprefiltered Glushkov patterns on pure-ASCII buffer.
static bool glushkov_find_in_buf(const crg_glushkov_t *g, const char *buf, size_t len, size_t from,
                                 bool crlf, crg_match_span_t *out_span) {
    if (from + g->min_len > len) {
        return false;
    }
    // Fast path: unanchored patterns never cross '\n' because char_mask['\n'] == 0
    // and '\n' is non-word (so \b / -w see identical boundaries).
    if (!g->anchor_start && !g->anchor_end) {
        return glushkov_find_in_line(g, buf, len, from, out_span);
    }

    // Anchored (^ and/or $): scan line-by-line via SIMD memchr('\n')
    size_t pos = from;
    if (g->anchor_start && pos > 0 && buf[pos - 1] != '\n') {
        const char *nl = crg_simd_memchr(buf + pos, '\n', len - pos);
        if (nl == nullptr) {
            return false;
        }
        pos = (size_t)(nl - buf) + 1;
    }

    while (pos < len) {
        const char *nl = crg_simd_memchr(buf + pos, '\n', len - pos);
        size_t line_end = (nl != nullptr) ? (size_t)(nl - buf) : len;
        size_t eff_end = line_end;
        if (crlf && eff_end > pos && buf[eff_end - 1] == '\r') {
            eff_end--;
        }
        crg_match_span_t lspan;
        if (glushkov_find_in_line(g, buf + pos, eff_end - pos, 0, &lspan)) {
            out_span->start = pos + lspan.start;
            out_span->end = pos + lspan.end;
            return true;
        }
        if (nl == nullptr) {
            break;
        }
        pos = line_end + 1;
    }
    return false;
}

// Check if pattern contains PCRE2 \K (match start reset), which can reduce reported match length.
static bool regex_has_reset_k(const char *pat, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        if (pat[i] == '\\') {
            if (i + 1 < len) {
                if (pat[i + 1] == 'K') {
                    return true;
                }
                if (pat[i + 1] == 'Q') {
                    i += 2;
                    while (i + 1 < len && !(pat[i] == '\\' && pat[i + 1] == 'E')) {
                        i++;
                    }
                    i++;
                    continue;
                }
                i++;
            }
        } else if (pat[i] == '[') {
            if (!skip_char_class(pat, len, &i)) {
                return true;
            }
            i--;
        }
    }
    return false;
}

static bool replacement_needs_subcaptures(const char *repl, size_t repl_len) {
    size_t i = 0;
    while (i < repl_len) {
        const char *dollar = crg_simd_memchr(repl + i, '$', repl_len - i);
        if (dollar == nullptr) {
            return false;
        }
        size_t dpos = (size_t)(dollar - repl);
        if (dpos + 1 >= repl_len) {
            return false;
        }
        unsigned char next = (unsigned char)repl[dpos + 1];
        if (next == '$' || next == '&') {
            i = dpos + 2;
            continue;
        }
        if (next == '{') {
            size_t close = dpos + 2;
            while (close < repl_len && repl[close] != '}') {
                close++;
            }
            if (close < repl_len && close > dpos + 2) {
                size_t nlen = close - (dpos + 2);
                const char *nm = repl + dpos + 2;
                if (!(nlen == 1 && (nm[0] == '&' || nm[0] == '0'))) {
                    return true;
                }
                i = close + 1;
                continue;
            }
            i = dpos + 1;
            continue;
        }
        if ((next >= 'a' && next <= 'z') || (next >= 'A' && next <= 'Z') ||
            (next >= '0' && next <= '9') || next == '_') {
            size_t end_id = dpos + 2;
            while (end_id < repl_len) {
                unsigned char ch = (unsigned char)repl[end_id];
                if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                    (ch >= '0' && ch <= '9') || ch == '_') {
                    end_id++;
                } else {
                    break;
                }
            }
            size_t nlen = end_id - (dpos + 1);
            if (!(nlen == 1 && repl[dpos + 1] == '0')) {
                return true;
            }
            i = end_id;
            continue;
        }
        i = dpos + 1;
    }
    return false;
}

/* ============================================================================
 * Combined Regex String Builder & Backend Compilation
 * ============================================================================ */
static bool strbuf_append(char **buf, size_t *len, size_t *cap, const char *s, size_t n) {
    size_t need = 0;
    if (ckd_add(&need, *len, n) || ckd_add(&need, need, 1)) {
        return false;
    }
    if (need > *cap) {
        size_t ncap = (*cap == 0) ? 256 : *cap;
        while (ncap < need) {
            if (ckd_mul(&ncap, ncap, 2)) {
                ncap = need;
                break;
            }
        }
        char *nb = (char *)realloc(*buf, ncap);
        if (nb == nullptr) {
            return false;
        }
        *buf = nb;
        *cap = ncap;
    }
    if (n > 0) {
        memcpy(*buf + *len, s, n);
    }
    *len += n;
    (*buf)[*len] = '\0';
    return true;
}

static bool append_escaped_fixed(char **buf, size_t *len, size_t *cap, const char *s, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        if (is_regex_meta(s[i])) {
            if (!strbuf_append(buf, len, cap, "\\", 1)) {
                return false;
            }
        }
        if (!strbuf_append(buf, len, cap, s + i, 1)) {
            return false;
        }
    }
    return true;
}

static bool regex_may_match_nul(const char *pat, size_t len) {
    size_t i = 0;
    while (i < len) {
        if (pat[i] != '\\') {
            i++;
            continue;
        }
        i++;
        if (i >= len) {
            break;
        }
        char c = pat[i++];
        if (c == '0') {
            // Check if \0 or \00 or \000 (all-zero octal)
            bool all_zero = true;
            for (size_t k = 0; k < 2 && i < len && pat[i] >= '0' && pat[i] <= '7'; ++k, ++i) {
                if (pat[i] != '0') {
                    all_zero = false;
                }
            }
            if (all_zero) {
                return true;
            }
            continue;
        }
        if (c == 'x' || c == 'u' || c == 'U') {
            size_t digits = (c == 'x') ? 2u : (c == 'u' ? 4u : 8u);
            uint32_t cp = 1;
            if (scan_hex_escape(pat, len, &i, digits, &cp) && cp == 0) {
                return true;
            }
            continue;
        }
        if (c == 'Q') {
            while (i < len) {
                if (pat[i] == '\\' && i + 1 < len && pat[i + 1] == 'E') {
                    i += 2;
                    break;
                }
                i++;
            }
        }
    }
    return false;
}

// Rewrite Rust regex inline unicode flags like `(?-u)` / `(?-u:...)` / `(?u)` for PCRE2 compat.
static bool append_rust_compat_regex(char **buf, size_t *len, size_t *cap, const char *pat,
                                     size_t plen, bool *out_disable_utf) {
    size_t i = 0;
    while (i < plen) {
        if (pat[i] == '\\') {
            size_t step = (i + 1 < plen) ? 2u : 1u;
            if (!strbuf_append(buf, len, cap, pat + i, step)) {
                return false;
            }
            i += step;
            continue;
        }
        if (pat[i] == '[') {
            size_t start = i;
            if (skip_char_class(pat, plen, &i)) {
                if (!strbuf_append(buf, len, cap, pat + start, i - start)) {
                    return false;
                }
                continue;
            }
            // Unclosed char class: copy rest verbatim and let PCRE2 report error
            return strbuf_append(buf, len, cap, pat + start, plen - start);
        }
        if (pat[i] == '(' && i + 1 < plen && pat[i + 1] == '?') {
            size_t j = i + 2;
            bool has_u = false;
            bool ok_flags = true;
            while (j < plen && pat[j] != ':' && pat[j] != ')') {
                char f = pat[j];
                if (f == 'u') {
                    has_u = true;
                    j++;
                } else if (f == 'i' || f == 'm' || f == 's' || f == 'U' || f == 'x' || f == '-') {
                    j++;
                } else {
                    ok_flags = false;
                    break;
                }
            }
            if (ok_flags && has_u && j < plen && (pat[j] == ':' || pat[j] == ')')) {
                char term = pat[j];
                char pos_flags[16];
                char neg_flags[16];
                size_t pn = 0;
                size_t nn = 0;
                bool in_neg = false;
                for (size_t k = i + 2; k < j; ++k) {
                    char f = pat[k];
                    if (f == '-') {
                        in_neg = true;
                    } else if (f == 'u') {
                        if (in_neg && out_disable_utf != nullptr) {
                            *out_disable_utf = true;
                        }
                    } else if (!in_neg) {
                        if (pn < sizeof(pos_flags)) {
                            pos_flags[pn++] = f;
                        }
                    } else {
                        if (nn < sizeof(neg_flags)) {
                            neg_flags[nn++] = f;
                        }
                    }
                }
                if (pn == 0 && nn == 0) {
                    if (term == ':') {
                        if (!strbuf_append(buf, len, cap, "(?:", 3)) {
                            return false;
                        }
                    }
                } else {
                    if (!strbuf_append(buf, len, cap, "(?", 2)) {
                        return false;
                    }
                    if (pn > 0 && !strbuf_append(buf, len, cap, pos_flags, pn)) {
                        return false;
                    }
                    if (nn > 0) {
                        if (!strbuf_append(buf, len, cap, "-", 1) ||
                            !strbuf_append(buf, len, cap, neg_flags, nn)) {
                            return false;
                        }
                    }
                    if (!strbuf_append(buf, len, cap, &term, 1)) {
                        return false;
                    }
                }
                i = j + 1;
                continue;
            }
        }
        if (!strbuf_append(buf, len, cap, pat + i, 1)) {
            return false;
        }
        i++;
    }
    return true;
}

static char *build_combined_regex(const crg_pattern_opts_t *opts, bool use_pcre2, size_t *out_len,
                                  bool *out_disable_utf) {
    char *buf = nullptr;
    size_t len = 0;
    size_t cap = 0;
    if (out_disable_utf != nullptr) {
        *out_disable_utf = false;
    }

    if (use_pcre2 && opts->line_regexp) {
        if (!strbuf_append(&buf, &len, &cap, "^(?:", 4)) {
            free(buf);
            return nullptr;
        }
    } else if (use_pcre2 && opts->word_regexp) {
        if (!strbuf_append(&buf, &len, &cap, "(?<!\\w)(?:", 10)) {
            free(buf);
            return nullptr;
        }
    }

    for (size_t i = 0; i < opts->pattern_count; ++i) {
        if (i > 0) {
            if (!strbuf_append(&buf, &len, &cap, "|", 1)) {
                free(buf);
                return nullptr;
            }
        }
        bool wrap = (opts->pattern_count > 1);
        if (wrap) {
            const char *open = use_pcre2 ? "(?:" : "(";
            if (!strbuf_append(&buf, &len, &cap, open, strlen(open))) {
                free(buf);
                return nullptr;
            }
        }
        const char *pat = opts->patterns[i];
        size_t plen = strlen(pat);
        if (opts->fixed_strings) {
            if (!append_escaped_fixed(&buf, &len, &cap, pat, plen)) {
                free(buf);
                return nullptr;
            }
        } else if (use_pcre2 && !opts->force_pcre2) {
            if (!append_rust_compat_regex(&buf, &len, &cap, pat, plen, out_disable_utf)) {
                free(buf);
                return nullptr;
            }
        } else {
            if (!strbuf_append(&buf, &len, &cap, pat, plen)) {
                free(buf);
                return nullptr;
            }
        }
        if (wrap) {
            if (!strbuf_append(&buf, &len, &cap, ")", 1)) {
                free(buf);
                return nullptr;
            }
        }
    }

    if (use_pcre2 && opts->line_regexp) {
        if (!strbuf_append(&buf, &len, &cap, ")$", 2)) {
            free(buf);
            return nullptr;
        }
    } else if (use_pcre2 && opts->word_regexp) {
        if (!strbuf_append(&buf, &len, &cap, ")(?!\\w)", 7)) {
            free(buf);
            return nullptr;
        }
    }

    if (buf == nullptr) {
        buf = (char *)calloc(1, 1);
        if (buf == nullptr) {
            return nullptr;
        }
    }
    *out_len = len;
    return buf;
}

#if defined(CRG_HAVE_PCRE2)
// Check if a PCRE2 pattern is safe to also compile in ASCII-fast mode (no PCRE2_UTF | PCRE2_UCP)
// for pure-ASCII subjects. Conservative: returns false for any non-ASCII byte or Unicode escape.
static bool pattern_can_use_ascii_fast_re(const char *pat, size_t len) {
    if (bytes_has_non_ascii(pat, len)) {
        return false;
    }
    for (size_t i = 0; i < len; ++i) {
        if (pat[i] == '\\' && i + 1 < len) {
            char next = pat[i + 1];
            if (next == 'p' || next == 'P' || next == 'X' || next == 'u' || next == 'U' ||
                next == 'x' || next == 'o' || next == 'N') {
                return false;
            }
            i++;
        } else if (pat[i] == '(' && i + 1 < len && pat[i + 1] == '*') {
            return false;
        }
    }
    return true;
}
#endif

static bool compile_regex_backend(crg_pattern_t *p, const crg_pattern_opts_t *opts, char *err_buf,
                                  size_t err_cap) {
    bool use_pcre2 = false;
#if defined(CRG_HAVE_PCRE2)
    use_pcre2 = crg_pcre2_ensure_loaded();
#endif
    if (opts->force_pcre2 && !use_pcre2) {
        if (err_buf != nullptr && err_cap > 0) {
            snprintf(err_buf, err_cap, "PCRE2 (-P) requested but libpcre2-8 is not available");
        }
        return false;
    }

    size_t combined_len = 0;
    bool disable_utf = false;
    char *combined = build_combined_regex(opts, use_pcre2, &combined_len, &disable_utf);
    if (combined == nullptr) {
        if (err_buf != nullptr && err_cap > 0) {
            snprintf(err_buf, err_cap, "out of memory building regex");
        }
        return false;
    }

#if defined(CRG_HAVE_PCRE2)
    if (use_pcre2) {
        uint32_t copts = PCRE2_MULTILINE;
        if (!opts->no_unicode && !disable_utf) {
            copts |= PCRE2_UTF | PCRE2_UCP;
#if defined(PCRE2_MATCH_INVALID_UTF)
            copts |= PCRE2_MATCH_INVALID_UTF;
            p->re_match_invalid_utf = true;
#endif
            p->re_utf = true;
        }
        if (p->case_insensitive) {
            copts |= PCRE2_CASELESS;
        }
        if (p->multiline_dotall) {
            copts |= PCRE2_DOTALL;
        }
        pcre2_compile_context *cctx = nullptr;
        if (opts->crlf) {
            cctx = pcre2_fn_compile_context_create(nullptr);
            if (cctx != nullptr) {
                (void)pcre2_fn_set_newline(cctx, PCRE2_NEWLINE_ANYCRLF);
            }
        }
        int errcode = 0;
        PCRE2_SIZE erroff = 0;
        p->re = pcre2_fn_compile((PCRE2_SPTR)combined, combined_len, copts, &errcode, &erroff,
                                 cctx);
        if (p->re == nullptr && p->re_utf && errcode <= PCRE2_ERROR_UTF8_ERR1 &&
            errcode >= PCRE2_ERROR_UTF8_ERR21) {
            // Retry without UTF/UCP for raw non-UTF-8 byte patterns
            copts &= ~(PCRE2_UTF | PCRE2_UCP);
#if defined(PCRE2_MATCH_INVALID_UTF)
            copts &= ~PCRE2_MATCH_INVALID_UTF;
#endif
            p->re_utf = false;
            p->re_match_invalid_utf = false;
            p->re = pcre2_fn_compile((PCRE2_SPTR)combined, combined_len, copts, &errcode, &erroff,
                                     cctx);
        }
        if (p->re == nullptr) {
            if (cctx != nullptr) {
                pcre2_fn_compile_context_free(cctx);
            }
            if (err_buf != nullptr && err_cap > 0) {
                PCRE2_UCHAR msg[128];
                pcre2_fn_get_error_message(errcode, msg, sizeof(msg));
                snprintf(err_buf, err_cap, "regex parse error at offset %zu: %s", (size_t)erroff,
                         (const char *)msg);
            }
            free(combined);
            return false;
        }
        p->jit_ok = (pcre2_fn_jit_compile(p->re, PCRE2_JIT_COMPLETE) == 0);

        // Compile ASCII-fast twin (no PCRE2_UTF / PCRE2_UCP) for pure-ASCII subjects:
        // 100% semantically identical on pure-ASCII input, 3-5x faster JIT on \b/\w/\d/\s!
        if (p->re_utf && pattern_can_use_ascii_fast_re(combined, combined_len)) {
            uint32_t aopts = PCRE2_MULTILINE;
            if (p->case_insensitive) {
                aopts |= PCRE2_CASELESS;
            }
            if (p->multiline_dotall) {
                aopts |= PCRE2_DOTALL;
            }
            int aerr = 0;
            PCRE2_SIZE aoff = 0;
            p->re_ascii = pcre2_fn_compile((PCRE2_SPTR)combined, combined_len, aopts, &aerr, &aoff,
                                           cctx);
            if (p->re_ascii != nullptr) {
                p->jit_ascii_ok = (pcre2_fn_jit_compile(p->re_ascii, PCRE2_JIT_COMPLETE) == 0);
            }
        }
        if (cctx != nullptr) {
            pcre2_fn_compile_context_free(cctx);
        }

        p->combined_src = combined;
        p->combined_len = combined_len;
        p->pcre2_copts = copts;
        return true;
    }
#endif

#if !defined(CRG_HAVE_PCRE2) || defined(CRG_PCRE2_DLOPEN)
    int rflags = REG_EXTENDED | REG_NEWLINE | (p->case_insensitive ? REG_ICASE : 0);
    int rc = regcomp(&p->posix_re, combined, rflags);
    free(combined);
    if (rc != 0) {
        if (err_buf != nullptr && err_cap > 0) {
            char msg[128];
            regerror(rc, &p->posix_re, msg, sizeof(msg));
            snprintf(err_buf, err_cap, "regex compile error: %s", msg);
        }
        return false;
    }
    p->posix_compiled = true;
    return true;
#else
    free(combined);
    return false;
#endif
}

// Lazily compile the PCRE2 / POSIX fallback backend when a Glushkov pattern encounters
// non-ASCII input, CRLF + '.', or --replace with subcapture references ($1..$N).
static bool ensure_lazy_regex_backend(const crg_pattern_t *p) {
    if (CRG_LIKELY(atomic_load_explicit(&p->lazy_re_init, memory_order_acquire) != 0)) {
#if defined(CRG_HAVE_PCRE2)
        if (p->re != nullptr) {
            return true;
        }
#endif
#if !defined(CRG_HAVE_PCRE2) || defined(CRG_PCRE2_DLOPEN)
        return p->posix_compiled;
#else
        return false;
#endif
    }

    crg_pattern_t *mp = (crg_pattern_t *)p;
    pthread_mutex_lock(&mp->lazy_re_mu);
    if (atomic_load_explicit(&mp->lazy_re_init, memory_order_relaxed) == 0) {
        if (mp->lazy_pat_src != nullptr) {
            const char *pats[1] = {mp->lazy_pat_src};
            crg_pattern_opts_t opts = {
                .patterns = pats,
                .pattern_count = 1,
                .case_mode = mp->case_insensitive ? CRG_CASE_INSENSITIVE : CRG_CASE_SENSITIVE,
                .fixed_strings = false,
                .word_regexp = mp->word_regexp,
                .line_regexp = mp->line_regexp,
                .multiline = mp->multiline,
                .multiline_dotall = mp->multiline_dotall,
                .force_pcre2 = false,
                .no_unicode = mp->opt_no_unicode,
                .crlf = mp->crlf,
                .null_data = mp->opt_null_data,
            };
            char err_ignore[128];
            (void)compile_regex_backend(mp, &opts, err_ignore, sizeof(err_ignore));
        }
        atomic_store_explicit(&mp->lazy_re_init, 1, memory_order_release);
    }
    pthread_mutex_unlock(&mp->lazy_re_mu);

#if defined(CRG_HAVE_PCRE2)
    if (p->re != nullptr) {
        return true;
    }
#endif
#if !defined(CRG_HAVE_PCRE2) || defined(CRG_PCRE2_DLOPEN)
    return p->posix_compiled;
#else
    return false;
#endif
}

/* ============================================================================
 * Public Lifecycle & Query API
 * ============================================================================ */
crg_pattern_t *crg_pattern_compile(const crg_pattern_opts_t *opts, char *err_buf, size_t err_cap) {
    if (opts == nullptr) {
        if (err_buf != nullptr && err_cap > 0) {
            snprintf(err_buf, err_cap, "null pattern options");
        }
        return nullptr;
    }

    crg_pattern_t *p = (crg_pattern_t *)calloc(1, sizeof(crg_pattern_t));
    if (p == nullptr) {
        if (err_buf != nullptr && err_cap > 0) {
            snprintf(err_buf, err_cap, "out of memory");
        }
        return nullptr;
    }

    p->word_regexp = opts->word_regexp;
    p->line_regexp = opts->line_regexp;
    p->multiline = opts->multiline;
    p->multiline_dotall = opts->multiline_dotall;
    p->crlf = opts->crlf;
    p->opt_no_unicode = opts->no_unicode;
    p->opt_null_data = opts->null_data;
    p->case_insensitive = compute_case_insensitive(opts);
    pthread_mutex_init(&p->lazy_re_mu, nullptr);
    atomic_init(&p->lazy_re_init, 0);
#if defined(CRG_HAVE_PCRE2)
    pthread_mutex_init(&p->crlf_mu, nullptr);
    atomic_init(&p->crlf_init, 0);
#endif

    if (!opts->fixed_strings && !opts->force_pcre2) {
        for (size_t i = 0; i < opts->pattern_count; ++i) {
            if (opts->patterns[i] != nullptr &&
                regex_may_match_nul(opts->patterns[i], strlen(opts->patterns[i]))) {
                p->may_match_nul = true;
                break;
            }
        }
    }

    // 1. Empty pattern set (e.g. -f empty-file) -> matches NOTHING
    if (opts->pattern_count == 0) {
        p->kind = CRG_PAT_LITERAL;
        p->never_matches = true;
        p->min_match_len = 0;
        return p;
    }

    // 2. Any empty pattern without -w/-x/-P -> CRG_PAT_ALL
    bool any_empty = false;
    for (size_t i = 0; i < opts->pattern_count; ++i) {
        if (opts->patterns[i] == nullptr || opts->patterns[i][0] == '\0') {
            any_empty = true;
            break;
        }
    }
    if (any_empty && !opts->word_regexp && !opts->line_regexp && !opts->force_pcre2) {
        p->kind = CRG_PAT_ALL;
        p->min_match_len = 0;
        return p;
    }

    // 3. Try pure-literal compilation (CRG_PAT_LITERAL / CRG_PAT_TEDDY / CRG_PAT_AHO)
    if (!opts->force_pcre2 && !any_empty) {
        lit_vec_t lits = {0};
        bool all_pure_lit = true;

        for (size_t i = 0; i < opts->pattern_count; ++i) {
            const char *pat = opts->patterns[i];
            size_t plen = strlen(pat);
            if (opts->fixed_strings) {
                if (p->case_insensitive && bytes_has_non_ascii(pat, plen)) {
                    all_pure_lit = false;
                    break;
                }
                // In single-line mode, a literal containing '\n' can never match any single line
                if (!p->multiline && memchr(pat, '\n', plen) != nullptr) {
                    continue;
                }
                char *copy = dup_lower_or_exact(pat, plen, p->case_insensitive);
                if (copy == nullptr || !lit_vec_push(&lits, copy, plen)) {
                    all_pure_lit = false;
                    break;
                }
            } else {
                if (!try_extract_pure_literals_regex(pat, plen, p->case_insensitive, &lits)) {
                    all_pure_lit = false;
                    break;
                }
            }
        }

        if (all_pure_lit) {
            lit_vec_dedup(&lits);

            // Filter out literals with '\n' when !multiline
            if (!p->multiline) {
                size_t w = 0;
                for (size_t i = 0; i < lits.count; ++i) {
                    if (memchr(lits.items[i], '\n', lits.lens[i]) != nullptr) {
                        free(lits.items[i]);
                    } else {
                        lits.items[w] = lits.items[i];
                        lits.lens[w] = lits.lens[i];
                        w++;
                    }
                }
                lits.count = w;
            }

            if (lits.count == 0) {
                // Every fixed literal contained '\n' in single-line mode -> can never match
                lit_vec_free(&lits);
                p->kind = CRG_PAT_LITERAL;
                p->never_matches = true;
                p->min_match_len = 0;
                return p;
            }

            if (lits.count == 1) {
                p->kind = CRG_PAT_LITERAL;
                p->owned_lits = lits.items;
                p->owned_lens = lits.lens;
                p->owned_count = 1;
                crg_lit_finder_init(&p->lit_finder, p->owned_lits[0], p->owned_lens[0],
                                    p->case_insensitive);
                p->min_match_len = p->lit_finder.len;
                return p;
            }

            if (lits.count <= CRG_TEDDY_MAX_PATTERNS) {
                if (crg_teddy_init(&p->teddy, (const char *const *)lits.items, lits.lens,
                                   lits.count, p->case_insensitive)) {
                    p->kind = CRG_PAT_TEDDY;
                    p->owned_lits = lits.items;
                    p->owned_lens = lits.lens;
                    p->owned_count = lits.count;
                    p->min_match_len = p->teddy.min_len;
                    return p;
                }
            }

            if (aho_build(&p->aho, (const char *const *)lits.items, lits.lens, lits.count,
                          p->case_insensitive)) {
                lit_vec_free(&lits);
                p->kind = CRG_PAT_AHO;
                p->min_match_len = p->aho.min_pat_len;
                return p;
            }
        }
        lit_vec_free(&lits);
    }

    // 4. Try zero-dlopen 64-bit Glushkov / Shift-And Bit-Parallel NFA fast path!
    // Only activates when AST parser proves 100% exact equivalence with ripgrep semantics.
    // PCRE2 compilation is deferred lazily until a non-ASCII line or $1..$N capture is needed.
    if (!any_empty) {
        crg_glushkov_t tmp_gl;
        if (crg_glushkov_compile(opts, p->case_insensitive, &tmp_gl)) {
            crg_glushkov_t *gl = (crg_glushkov_t *)malloc(sizeof(crg_glushkov_t));
            size_t slen = strlen(opts->patterns[0]);
            char *saved = (char *)malloc(slen + 1);
            if (gl != nullptr && saved != nullptr) {
                *gl = tmp_gl;
                memcpy(saved, opts->patterns[0], slen + 1);
                p->glushkov = gl;
                p->lazy_pat_src = saved;
                p->has_glushkov = true;
                p->min_match_len = gl->min_len;
#if defined(CRG_HAVE_PCRE2)
                p->re_utf = !opts->no_unicode;
#endif
            } else {
                free(gl);
                free(saved);
            }
        }
    }

    // 4b. General regex compilation (PCRE2 JIT or POSIX fallback) when Glushkov didn't handle it
    if (!p->has_glushkov) {
        if (!compile_regex_backend(p, opts, err_buf, err_cap)) {
            crg_pattern_destroy(p);
            return nullptr;
        }
        atomic_store_explicit(&p->lazy_re_init, 1, memory_order_relaxed);
    }

    bool has_reset_k = false;
    if (!opts->fixed_strings) {
        for (size_t i = 0; i < opts->pattern_count; ++i) {
            if (opts->patterns[i] != nullptr &&
                regex_has_reset_k(opts->patterns[i], strlen(opts->patterns[i]))) {
                has_reset_k = true;
                break;
            }
        }
    }

    // 5. Try mandatory prefilter extraction -> CRG_PAT_REGEX_PREFILTER
    // Priority:
    //   a) Single literal of length >= 2 (highest selectivity: 1/65536+)
    //   b) Multi-literal Teddy (2..64 branches)
    //   c) 2-byte SIMD character-class + literal transition (beats 1-byte literal 10-40x!)
    //   d) Rare 1-byte literal fallback
    lit_vec_t pf_lits = {0};
    bool has_pf_lits = !any_empty && extract_prefilter_literals(opts, p->case_insensitive, &pf_lits);

    if (has_pf_lits && pf_lits.count == 1 && pf_lits.lens[0] >= 2) {
        p->kind = CRG_PAT_REGEX_PREFILTER;
        p->prefilter_kind = CRG_PF_LIT;
        p->owned_lits = pf_lits.items;
        p->owned_lens = pf_lits.lens;
        p->owned_count = 1;
        crg_lit_finder_init(&p->lit_finder, p->owned_lits[0], p->owned_lens[0],
                            p->case_insensitive);
        if (!p->has_glushkov && !has_reset_k) {
            p->min_match_len = p->lit_finder.len;
        }
        return p;
    }

    if (has_pf_lits && pf_lits.count >= 2 && pf_lits.count <= CRG_TEDDY_MAX_PATTERNS &&
        crg_teddy_init(&p->teddy, (const char *const *)pf_lits.items, pf_lits.lens, pf_lits.count,
                       p->case_insensitive)) {
        p->kind = CRG_PAT_REGEX_PREFILTER;
        p->prefilter_kind = CRG_PF_TEDDY;
        p->owned_lits = pf_lits.items;
        p->owned_lens = pf_lits.lens;
        p->owned_count = pf_lits.count;
        if (!p->has_glushkov && !has_reset_k) {
            p->min_match_len = p->teddy.min_len;
        }
        return p;
    }

    if (!any_empty && extract_prefilter_class_lit(opts, p->case_insensitive, &p->class_lit)) {
        lit_vec_free(&pf_lits);
        p->kind = CRG_PAT_REGEX_PREFILTER;
        p->prefilter_kind = CRG_PF_CLASS_LIT;
        if (!p->has_glushkov && !has_reset_k) {
            p->min_match_len = 2;
        }
        return p;
    }

    if (has_pf_lits && pf_lits.count == 1) {
        p->kind = CRG_PAT_REGEX_PREFILTER;
        p->prefilter_kind = CRG_PF_LIT;
        p->owned_lits = pf_lits.items;
        p->owned_lens = pf_lits.lens;
        p->owned_count = 1;
        crg_lit_finder_init(&p->lit_finder, p->owned_lits[0], p->owned_lens[0],
                            p->case_insensitive);
        if (!p->has_glushkov && !has_reset_k) {
            p->min_match_len = p->lit_finder.len;
        }
        return p;
    }

    lit_vec_free(&pf_lits);

    p->kind = CRG_PAT_REGEX;
    p->prefilter_kind = CRG_PF_NONE;
    return p;
}

void crg_pattern_destroy(crg_pattern_t *p) {
    if (p == nullptr) {
        return;
    }
    for (size_t i = 0; i < p->owned_count; ++i) {
        free(p->owned_lits[i]);
    }
    free(p->owned_lits);
    free(p->owned_lens);
    aho_destroy(&p->aho);
    free(p->glushkov);
    free(p->lazy_pat_src);
    pthread_mutex_destroy(&p->lazy_re_mu);
#if defined(CRG_HAVE_PCRE2)
    if (p->re != nullptr) {
        pcre2_fn_code_free(p->re);
    }
    if (p->re_ascii != nullptr) {
        pcre2_fn_code_free(p->re_ascii);
    }
    if (p->re_crlf != nullptr) {
        pcre2_fn_code_free(p->re_crlf);
    }
    free(p->combined_src);
    pthread_mutex_destroy(&p->crlf_mu);
#endif
#if !defined(CRG_HAVE_PCRE2) || defined(CRG_PCRE2_DLOPEN)
    if (p->posix_compiled) {
        regfree(&p->posix_re);
    }
#endif
    free(p);
}

crg_pat_kind_t crg_pattern_kind(const crg_pattern_t *p) {
    return p->kind;
}

size_t crg_pattern_min_len(const crg_pattern_t *p) {
    if (p == nullptr || p->never_matches) {
        return 0;
    }
    return p->min_match_len;
}

bool crg_pattern_uses_glushkov(const crg_pattern_t *p) {
    return p != nullptr && p->has_glushkov;
}

bool crg_pattern_uses_class_lit(const crg_pattern_t *p) {
    return p != nullptr && p->kind == CRG_PAT_REGEX_PREFILTER &&
           p->prefilter_kind == CRG_PF_CLASS_LIT;
}

bool crg_pattern_is_multiline(const crg_pattern_t *p) {
    return p->multiline;
}

bool crg_pattern_has_word_or_line(const crg_pattern_t *p) {
    return p->word_regexp || p->line_regexp;
}

bool crg_pattern_may_match_nul(const crg_pattern_t *p) {
    return p != nullptr && p->may_match_nul;
}

bool crg_pattern_never_matches(const crg_pattern_t *p) {
    return p != nullptr && p->never_matches;
}

crg_pat_scratch_t *crg_pat_scratch_new(const crg_pattern_t *p) {
    crg_pat_scratch_t *s = (crg_pat_scratch_t *)calloc(1, sizeof(crg_pat_scratch_t));
    if (s == nullptr) {
        return nullptr;
    }
#if defined(CRG_HAVE_PCRE2)
    if (p != nullptr && p->re != nullptr) {
        s->match_data = pcre2_fn_match_data_create_from_pattern(p->re, nullptr);
        if (s->match_data == nullptr) {
            s->match_data = pcre2_fn_match_data_create(32, nullptr);
        }
        if (s->match_data == nullptr) {
            free(s);
            return nullptr;
        }
        s->mctx = pcre2_fn_match_context_create(nullptr);
        if (p->jit_ok) {
            s->jit_stack = pcre2_fn_jit_stack_create(32 * 1024, 512 * 1024, nullptr);
            if (s->mctx != nullptr && s->jit_stack != nullptr) {
                pcre2_fn_jit_stack_assign(s->mctx, nullptr, s->jit_stack);
            }
        }
    }
#else
    (void)p;
#endif
    return s;
}

void crg_pat_scratch_free(crg_pat_scratch_t *s) {
    if (s == nullptr) {
        return;
    }
#if defined(CRG_HAVE_PCRE2)
    if (s->match_data != nullptr) {
        pcre2_fn_match_data_free(s->match_data);
    }
    if (s->mctx != nullptr) {
        pcre2_fn_match_context_free(s->mctx);
    }
    if (s->jit_stack != nullptr) {
        pcre2_fn_jit_stack_free(s->jit_stack);
    }
#endif
    free(s);
}

/* ============================================================================
 * Internal Matching Engines
 * ============================================================================ */
static bool lit_find_bounded(const crg_pattern_t *p, const char *buf, size_t len, size_t from,
                             crg_match_span_t *out_span) {
    if (p->never_matches) {
        return false;
    }
    const size_t nlen = p->lit_finder.len;
    if (nlen == 0 || from + nlen > len) {
        return false;
    }
    size_t pos = from;
    while (pos + nlen <= len) {
        const char *hit = crg_simd_find_lit(&p->lit_finder, buf + pos, len - pos);
        if (hit == nullptr) {
            return false;
        }
        size_t s = (size_t)(hit - buf);
        size_t e = s + nlen;
        if ((!p->word_regexp && !p->line_regexp) ||
            check_boundaries(buf, len, s, e, p->word_regexp, p->line_regexp)) {
            out_span->start = s;
            out_span->end = e;
            return true;
        }
        pos = s + 1;
    }
    return false;
}

// When -w or -x is enabled and Teddy's longest match at `pos` fails boundary checks,
// verify whether any shorter pattern in Teddy matches at `pos` with valid boundaries.
static bool teddy_check_alt_at_pos(const crg_pattern_t *p, const char *buf, size_t len, size_t pos,
                                   crg_match_span_t *out_span) {
    const crg_teddy_t *t = &p->teddy;
    const size_t rem = len - pos;
    bool found = false;
    size_t best_len = 0;
    for (size_t i = 0; i < t->count; ++i) {
        size_t plen = t->pat_lens[i];
        if (plen > rem || (found && plen <= best_len)) {
            continue;
        }
        if (!check_boundaries(buf, len, pos, pos + plen, p->word_regexp, p->line_regexp)) {
            continue;
        }
        bool eq = t->case_insensitive ? crg_simd_eq_ci(buf + pos, t->pats[i], plen)
                                      : (memcmp(buf + pos, t->pats[i], plen) == 0);
        if (eq) {
            found = true;
            best_len = plen;
        }
    }
    if (found) {
        out_span->start = pos;
        out_span->end = pos + best_len;
        return true;
    }
    return false;
}

static bool teddy_find_bounded(const crg_pattern_t *p, const char *buf, size_t len, size_t from,
                               crg_match_span_t *out_span) {
    if (from + p->teddy.min_len > len) {
        return false;
    }
    size_t pos = from;
    while (pos + p->teddy.min_len <= len) {
        size_t ts = 0;
        size_t te = 0;
        if (!crg_teddy_find(&p->teddy, buf + pos, len - pos, &ts, &te)) {
            return false;
        }
        size_t s = pos + ts;
        size_t e = pos + te;
        if ((!p->word_regexp && !p->line_regexp) ||
            check_boundaries(buf, len, s, e, p->word_regexp, p->line_regexp)) {
            out_span->start = s;
            out_span->end = e;
            return true;
        }
        if (teddy_check_alt_at_pos(p, buf, len, s, out_span)) {
            return true;
        }
        pos = s + 1;
    }
    return false;
}

static bool aho_find_bounded(const crg_pattern_t *p, const char *buf, size_t len, size_t from,
                             bool single_line, crg_match_span_t *out_span) {
    const crg_aho_t *ac = &p->aho;
    if (from >= len || ac->state_count == 0) {
        return false;
    }
    const crg_aho_state_t *states = ac->states;
    const unsigned char *bytes = (const unsigned char *)buf;
    uint32_t st = 0;
    bool found = false;
    size_t best_start = SIZE_MAX;
    size_t best_end = 0;

    for (size_t i = from; i < len; ++i) {
        unsigned char c = bytes[i];
        if (single_line && c == '\n') {
            if (found) {
                out_span->start = best_start;
                out_span->end = best_end;
                return true;
            }
            st = 0;
            continue;
        }
        st = states[st].next[c];
        uint32_t out = (states[st].match_len > 0) ? st : states[st].out_link;
        if (CRG_UNLIKELY(out != 0)) {
            size_t end = i + 1;
            while (out != 0) {
                size_t mlen = states[out].match_len;
                size_t start = end - mlen;
                if (start >= from &&
                    check_boundaries(buf, len, start, end, p->word_regexp, p->line_regexp)) {
                    if (!found || start < best_start || (start == best_start && end > best_end)) {
                        found = true;
                        best_start = start;
                        best_end = end;
                    }
                }
                out = states[out].out_link;
            }
        }
        if (CRG_UNLIKELY(found && i + 1 >= best_start + ac->max_pat_len)) {
            out_span->start = best_start;
            out_span->end = best_end;
            return true;
        }
    }
    if (found) {
        out_span->start = best_start;
        out_span->end = best_end;
        return true;
    }
    return false;
}

constexpr size_t CRG_MAX_CAPTURES = 128;

#if defined(CRG_HAVE_PCRE2)
static pcre2_code *get_crlf_re(const crg_pattern_t *p, bool *out_jit_ok) {
    if (p->crlf) {
        *out_jit_ok = p->jit_ok;
        return p->re;
    }
    if (CRG_LIKELY(atomic_load_explicit(&p->crlf_init, memory_order_acquire) != 0)) {
        *out_jit_ok = p->jit_crlf_ok;
        return (p->re_crlf != nullptr) ? p->re_crlf : p->re;
    }
    crg_pattern_t *mp = (crg_pattern_t *)p;
    pthread_mutex_lock(&mp->crlf_mu);
    if (atomic_load_explicit(&mp->crlf_init, memory_order_relaxed) == 0) {
        if (mp->combined_src != nullptr) {
            pcre2_compile_context *cctx = pcre2_fn_compile_context_create(nullptr);
            if (cctx != nullptr) {
                (void)pcre2_fn_set_newline(cctx, PCRE2_NEWLINE_ANYCRLF);
                int errcode = 0;
                PCRE2_SIZE erroff = 0;
                mp->re_crlf = pcre2_fn_compile((PCRE2_SPTR)mp->combined_src, mp->combined_len,
                                               mp->pcre2_copts, &errcode, &erroff, cctx);
                if (mp->re_crlf != nullptr) {
                    mp->jit_crlf_ok =
                        (pcre2_fn_jit_compile(mp->re_crlf, PCRE2_JIT_COMPLETE) == 0);
                }
                pcre2_fn_compile_context_free(cctx);
            }
        }
        atomic_store_explicit(&mp->crlf_init, 1, memory_order_release);
    }
    pthread_mutex_unlock(&mp->crlf_mu);
    *out_jit_ok = p->jit_crlf_ok;
    return (p->re_crlf != nullptr) ? p->re_crlf : p->re;
}
#endif

static inline bool scratch_is_ascii_buf(crg_pat_scratch_t *sc, const char *buf, size_t len) {
    if (len <= 256 || sc == nullptr) {
        return !bytes_has_non_ascii(buf, len);
    }
    if (sc->ascii_cache_buf == buf && sc->ascii_cache_len == len) {
        return sc->ascii_cache_is_ascii;
    }
    bool is_ascii = !bytes_has_non_ascii(buf, len);
    sc->ascii_cache_buf = buf;
    sc->ascii_cache_len = len;
    sc->ascii_cache_is_ascii = is_ascii;
    return is_ascii;
}

static inline bool prefilter_scan_buf(const crg_pattern_t *p, const char *buf, size_t len,
                                      size_t scan, size_t *out_hit_off) {
    switch (p->prefilter_kind) {
    case CRG_PF_TEDDY: {
        size_t ts = 0;
        size_t te = 0;
        if (!crg_teddy_find(&p->teddy, buf + scan, len - scan, &ts, &te)) {
            return false;
        }
        *out_hit_off = scan + ts;
        return true;
    }
    case CRG_PF_CLASS_LIT: {
        const char *hit = crg_simd_find_class_lit(&p->class_lit, buf + scan, len - scan);
        if (hit == nullptr) {
            return false;
        }
        *out_hit_off = (size_t)(hit - buf);
        return true;
    }
    case CRG_PF_LIT: {
        const char *hit = crg_simd_find_lit(&p->lit_finder, buf + scan, len - scan);
        if (hit == nullptr) {
            return false;
        }
        *out_hit_off = (size_t)(hit - buf);
        return true;
    }
    case CRG_PF_NONE:
        return false;
    }
    return false;
}

// Run compiled regex backend once on [subject, subject + slen) starting at `startoffset`.
// If `out_gstarts` != nullptr, fills up to CRG_MAX_CAPTURES capture group spans (SIZE_MAX if unset).
static bool regex_exec_once(const crg_pattern_t *p, crg_pat_scratch_t *scratch,
                            const char *subject, size_t slen, size_t startoffset, bool crlf,
                            bool notempty_atstart, crg_match_span_t *out_span, size_t *out_gstarts,
                            size_t *out_gends, size_t *out_ngroups) {
    if (startoffset > slen) {
        return false;
    }

    if (p->has_glushkov && atomic_load_explicit(&p->lazy_re_init, memory_order_acquire) == 0) {
        if (!ensure_lazy_regex_backend(p)) {
            return false;
        }
    }

#if defined(CRG_HAVE_PCRE2)
    if (CRG_LIKELY(p->re != nullptr)) {
        crg_pat_scratch_t *tmp_scratch = nullptr;
        crg_pat_scratch_t *sc = scratch;
        if (CRG_UNLIKELY(sc != nullptr && sc->match_data == nullptr)) {
            // Lazily populate worker scratch after lazy PCRE2 init (zero per-line allocs)
            sc->match_data = pcre2_fn_match_data_create_from_pattern(p->re, nullptr);
            if (sc->match_data == nullptr) {
                sc->match_data = pcre2_fn_match_data_create(32, nullptr);
            }
            if (sc->match_data != nullptr) {
                sc->mctx = pcre2_fn_match_context_create(nullptr);
                if (p->jit_ok) {
                    sc->jit_stack = pcre2_fn_jit_stack_create(32 * 1024, 512 * 1024, nullptr);
                    if (sc->mctx != nullptr && sc->jit_stack != nullptr) {
                        pcre2_fn_jit_stack_assign(sc->mctx, nullptr, sc->jit_stack);
                    }
                }
            }
        }
        if (CRG_UNLIKELY(sc == nullptr || sc->match_data == nullptr)) {
            tmp_scratch = crg_pat_scratch_new(p);
            if (tmp_scratch == nullptr) {
                return false;
            }
            sc = tmp_scratch;
        }

        uint32_t mopts = notempty_atstart ? PCRE2_NOTEMPTY_ATSTART : 0u;
        int rc;

        if (CRG_UNLIKELY(crlf && !p->crlf)) {
            bool cjit = false;
            pcre2_code *cre = get_crlf_re(p, &cjit);
            if (cjit && (p->re_match_invalid_utf || !p->re_utf)) {
                rc = pcre2_fn_jit_match(cre, (PCRE2_SPTR)subject, slen, startoffset, mopts,
                                        sc->match_data, sc->mctx);
            } else if (cjit && !bytes_has_non_ascii(subject, slen)) {
                rc = pcre2_fn_jit_match(cre, (PCRE2_SPTR)subject, slen, startoffset,
                                        mopts | PCRE2_NO_UTF_CHECK, sc->match_data, sc->mctx);
            } else {
                rc = pcre2_fn_match(cre, (PCRE2_SPTR)subject, slen, startoffset, mopts,
                                    sc->match_data, sc->mctx);
            }
        } else {
            bool subject_is_ascii = false;
            if (p->re_ascii != nullptr) {
                if (slen <= 256) {
                    subject_is_ascii = !bytes_has_non_ascii(subject, slen);
                } else if (startoffset > 0 && sc->ascii_cache_buf == subject &&
                           sc->ascii_cache_len == slen) {
                    subject_is_ascii = sc->ascii_cache_is_ascii;
                } else {
                    subject_is_ascii = !bytes_has_non_ascii(subject, slen);
                    sc->ascii_cache_buf = subject;
                    sc->ascii_cache_len = slen;
                    sc->ascii_cache_is_ascii = subject_is_ascii;
                }
            }

            if (p->re_ascii != nullptr && subject_is_ascii) {
                if (p->jit_ascii_ok) {
                    rc = pcre2_fn_jit_match(p->re_ascii, (PCRE2_SPTR)subject, slen, startoffset,
                                            mopts, sc->match_data, sc->mctx);
                } else {
                    rc = pcre2_fn_match(p->re_ascii, (PCRE2_SPTR)subject, slen, startoffset, mopts,
                                        sc->match_data, sc->mctx);
                }
            } else if (p->jit_ok && (p->re_match_invalid_utf || !p->re_utf)) {
                rc = pcre2_fn_jit_match(p->re, (PCRE2_SPTR)subject, slen, startoffset, mopts,
                                        sc->match_data, sc->mctx);
            } else if (p->jit_ok && !bytes_has_non_ascii(subject, slen)) {
                rc = pcre2_fn_jit_match(p->re, (PCRE2_SPTR)subject, slen, startoffset,
                                        mopts | PCRE2_NO_UTF_CHECK, sc->match_data, sc->mctx);
            } else {
                rc = pcre2_fn_match(p->re, (PCRE2_SPTR)subject, slen, startoffset, mopts,
                                    sc->match_data, sc->mctx);
            }
        }

        if (rc < 0) {
            crg_pat_scratch_free(tmp_scratch);
            return false;
        }

        PCRE2_SIZE *ov = pcre2_fn_get_ovector_pointer(sc->match_data);
        out_span->start = (size_t)ov[0];
        out_span->end = (size_t)ov[1];

        if (out_gstarts != nullptr && out_gends != nullptr && out_ngroups != nullptr) {
            uint32_t ov_cnt = pcre2_fn_get_ovector_count(sc->match_data);
            size_t limit = (size_t)rc;
            if (limit == 0 || limit > (size_t)ov_cnt) {
                limit = (size_t)ov_cnt;
            }
            if (limit > CRG_MAX_CAPTURES) {
                limit = CRG_MAX_CAPTURES;
            }
            for (size_t g = 0; g < limit; ++g) {
                if (ov[2 * g] == PCRE2_UNSET || ov[2 * g + 1] == PCRE2_UNSET) {
                    out_gstarts[g] = SIZE_MAX;
                    out_gends[g] = SIZE_MAX;
                } else {
                    out_gstarts[g] = (size_t)ov[2 * g];
                    out_gends[g] = (size_t)ov[2 * g + 1];
                }
            }
            *out_ngroups = limit;
        }

        crg_pat_scratch_free(tmp_scratch);
        return true;
    }
#endif

#if !defined(CRG_HAVE_PCRE2) || defined(CRG_PCRE2_DLOPEN)
    (void)scratch;
    (void)crlf;
    if (!p->posix_compiled) {
        return false;
    }
    char stack_buf[512];
    char *copy = stack_buf;
    if (slen >= sizeof(stack_buf)) {
        copy = (char *)malloc(slen + 1);
        if (copy == nullptr) {
            return false;
        }
    }
    if (slen > 0) {
        memcpy(copy, subject, slen);
    }
    copy[slen] = '\0';

    size_t pos = startoffset;
    bool matched = false;
    regmatch_t rm[CRG_MAX_CAPTURES];

    while (pos <= slen) {
        int eflags = 0;
        if (pos > 0 && copy[pos - 1] != '\n') {
            eflags |= REG_NOTBOL;
        }
        int rc = regexec(&p->posix_re, copy + pos, CRG_MAX_CAPTURES, rm, eflags);
        if (rc != 0 || rm[0].rm_so < 0 || rm[0].rm_eo < rm[0].rm_so) {
            break;
        }
        size_t ms = pos + (size_t)rm[0].rm_so;
        size_t me = pos + (size_t)rm[0].rm_eo;
        if (notempty_atstart && ms == startoffset && me == ms) {
            if (ms >= slen) {
                break;
            }
            pos = ms + 1;
            continue;
        }
        if ((!p->word_regexp && !p->line_regexp) ||
            check_boundaries(subject, slen, ms, me, p->word_regexp, p->line_regexp)) {
            out_span->start = ms;
            out_span->end = me;
            if (out_gstarts != nullptr && out_gends != nullptr && out_ngroups != nullptr) {
                for (size_t g = 0; g < CRG_MAX_CAPTURES; ++g) {
                    if (rm[g].rm_so >= 0 && rm[g].rm_eo >= rm[g].rm_so) {
                        out_gstarts[g] = pos + (size_t)rm[g].rm_so;
                        out_gends[g] = pos + (size_t)rm[g].rm_eo;
                    } else {
                        out_gstarts[g] = SIZE_MAX;
                        out_gends[g] = SIZE_MAX;
                    }
                }
                *out_ngroups = CRG_MAX_CAPTURES;
            }
            matched = true;
            break;
        }
        if (ms >= slen) {
            break;
        }
        pos = ms + 1;
    }

    if (copy != stack_buf) {
        free(copy);
    }
    return matched;
#else
    (void)scratch;
    (void)subject;
    (void)crlf;
    (void)notempty_atstart;
    (void)out_span;
    (void)out_gstarts;
    (void)out_gends;
    (void)out_ngroups;
    return false;
#endif
}

/* ============================================================================
 * Public Search Functions
 * ============================================================================ */
bool crg_pattern_find_next_ex(const crg_pattern_t *p, crg_pat_scratch_t *scratch, const char *buf,
                              size_t len, size_t from, bool crlf, bool notempty_atstart,
                              crg_match_span_t *out_span) {
    if (from > len) {
        return false;
    }
    if (from == len) {
        if (notempty_atstart || len == 0 || buf[len - 1] == '\n') {
            return false;
        }
        if (p->kind != CRG_PAT_REGEX) {
            return false;
        }
    }

    switch (p->kind) {
    case CRG_PAT_ALL:
        if (notempty_atstart || from >= len) {
            return false;
        }
        out_span->start = from;
        out_span->end = from;
        return true;

    case CRG_PAT_LITERAL:
        return lit_find_bounded(p, buf, len, from, out_span);

    case CRG_PAT_TEDDY:
        return teddy_find_bounded(p, buf, len, from, out_span);

    case CRG_PAT_AHO:
        return aho_find_bounded(p, buf, len, from, !p->multiline, out_span);

    case CRG_PAT_REGEX_PREFILTER: {
        size_t scan = from;
        size_t line_floor = 0;
        while (scan < len) {
            size_t hit_off = 0;
            if (!prefilter_scan_buf(p, buf, len, scan, &hit_off)) {
                return false;
            }

            const char *prev_nl = crg_simd_memrchr(buf + line_floor, '\n', hit_off - line_floor);
            size_t line_start = (prev_nl != nullptr) ? ((size_t)(prev_nl - buf) + 1) : line_floor;
            const char *next_nl = crg_simd_memchr(buf + hit_off, '\n', len - hit_off);
            size_t line_end = (next_nl != nullptr) ? (size_t)(next_nl - buf) : len;
            size_t match_end = line_end;
            if (crlf && match_end > line_start && buf[match_end - 1] == '\r') {
                match_end--;
            }

            size_t line_from = (from > line_start) ? (from - line_start) : 0;
            size_t llen = match_end - line_start;
            if (line_from <= llen) {
                crg_match_span_t lspan;
                bool matched = false;
                if (p->has_glushkov && (!crlf || !p->glushkov->has_dot) &&
                    !bytes_has_non_ascii(buf + line_start, llen)) {
                    matched = glushkov_find_in_line(p->glushkov, buf + line_start, llen, line_from,
                                                    &lspan);
                } else {
                    bool line_notempty = notempty_atstart && (from >= line_start);
                    matched = regex_exec_once(p, scratch, buf + line_start, llen, line_from, crlf,
                                              line_notempty, &lspan, nullptr, nullptr, nullptr);
                }
                if (matched) {
                    out_span->start = line_start + lspan.start;
                    out_span->end = line_start + lspan.end;
                    return true;
                }
            }
            if (line_end >= len) {
                return false;
            }
            scan = line_end + 1;
            line_floor = scan;
        }
        return false;
    }

    case CRG_PAT_REGEX: {
        if (p->has_glushkov && (!crlf || !p->glushkov->has_dot) &&
            scratch_is_ascii_buf(scratch, buf, len)) {
            return glushkov_find_in_buf(p->glushkov, buf, len, from, crlf, out_span);
        }

        size_t scan = from;
        size_t line_floor = 0;
        bool cur_notempty = notempty_atstart;
        while (scan <= len) {
            crg_match_span_t mspan;
            if (!regex_exec_once(p, scratch, buf, len, scan, crlf, cur_notempty, &mspan, nullptr,
                                 nullptr, nullptr)) {
                return false;
            }
            // Reject phantom empty match strictly after a trailing '\n' at EOF
            if (mspan.start == len && len > 0 && buf[len - 1] == '\n') {
                return false;
            }
            if (!p->multiline && mspan.end > mspan.start &&
                crg_simd_memchr(buf + mspan.start, '\n', mspan.end - mspan.start) != nullptr) {
                // Match crossed a newline in single-line mode: re-verify strictly within the line
                const char *prev_nl =
                    crg_simd_memrchr(buf + line_floor, '\n', mspan.start - line_floor);
                size_t line_start =
                    (prev_nl != nullptr) ? ((size_t)(prev_nl - buf) + 1) : line_floor;
                const char *next_nl = crg_simd_memchr(buf + mspan.start, '\n', len - mspan.start);
                size_t line_end = (next_nl != nullptr) ? (size_t)(next_nl - buf) : len;
                size_t match_end = line_end;
                if (crlf && match_end > line_start && buf[match_end - 1] == '\r') {
                    match_end--;
                }

                size_t line_from = (scan > line_start) ? (scan - line_start) : 0;
                crg_match_span_t lspan;
                if (line_from <= match_end - line_start &&
                    regex_exec_once(p, scratch, buf + line_start, match_end - line_start, line_from,
                                    crlf, cur_notempty && (scan >= line_start), &lspan, nullptr,
                                    nullptr, nullptr)) {
                    out_span->start = line_start + lspan.start;
                    out_span->end = line_start + lspan.end;
                    return true;
                }
                if (line_end >= len) {
                    return false;
                }
                scan = line_end + 1;
                line_floor = scan;
                cur_notempty = false;
                continue;
            }
            *out_span = mspan;
            return true;
        }
        return false;
    }
    }
    return false;
}

bool crg_pattern_find_next(const crg_pattern_t *p, crg_pat_scratch_t *scratch, const char *buf,
                           size_t len, size_t from, crg_match_span_t *out_span) {
    return crg_pattern_find_next_ex(p, scratch, buf, len, from, p->crlf, false, out_span);
}

bool crg_pattern_find_in_line_ex(const crg_pattern_t *p, crg_pat_scratch_t *scratch,
                                 const char *line, size_t line_len, size_t from, bool crlf,
                                 bool notempty_atstart, crg_match_span_t *out_span) {
    if (from > line_len) {
        return false;
    }

    switch (p->kind) {
    case CRG_PAT_ALL:
        if (notempty_atstart) {
            return false;
        }
        out_span->start = from;
        out_span->end = from;
        return true;

    case CRG_PAT_LITERAL: {
        if (p->never_matches) {
            return false;
        }
        if (p->line_regexp) {
            if (from > 0) {
                return false;
            }
            size_t eff_len = line_len;
            if (eff_len == p->lit_finder.len + 1 && line[eff_len - 1] == '\r') {
                eff_len--;
            }
            if (eff_len != p->lit_finder.len) {
                return false;
            }
            bool eq = p->case_insensitive ? crg_simd_eq_ci(line, p->lit_finder.needle, eff_len)
                                          : (memcmp(line, p->lit_finder.needle, eff_len) == 0);
            if (!eq) {
                return false;
            }
            out_span->start = 0;
            out_span->end = eff_len;
            return true;
        }
        return lit_find_bounded(p, line, line_len, from, out_span);
    }

    case CRG_PAT_TEDDY:
        return teddy_find_bounded(p, line, line_len, from, out_span);

    case CRG_PAT_AHO:
        return aho_find_bounded(p, line, line_len, from, true, out_span);

    case CRG_PAT_REGEX_PREFILTER: {
        size_t hit_off = 0;
        if (!prefilter_scan_buf(p, line, line_len, from, &hit_off)) {
            return false;
        }
        if (p->has_glushkov && (!crlf || !p->glushkov->has_dot) &&
            !bytes_has_non_ascii(line, line_len)) {
            size_t eff_len = line_len;
            if (crlf && eff_len > 0 && line[eff_len - 1] == '\r') {
                eff_len--;
            }
            return glushkov_find_in_line(p->glushkov, line, eff_len, from, out_span);
        }
        return regex_exec_once(p, scratch, line, line_len, from, crlf, notempty_atstart, out_span,
                               nullptr, nullptr, nullptr);
    }

    case CRG_PAT_REGEX:
        if (p->has_glushkov && (!crlf || !p->glushkov->has_dot) &&
            !bytes_has_non_ascii(line, line_len)) {
            size_t eff_len = line_len;
            if (crlf && eff_len > 0 && line[eff_len - 1] == '\r') {
                eff_len--;
            }
            return glushkov_find_in_line(p->glushkov, line, eff_len, from, out_span);
        }
        return regex_exec_once(p, scratch, line, line_len, from, crlf, notempty_atstart, out_span,
                               nullptr, nullptr, nullptr);
    }
    return false;
}

bool crg_pattern_find_in_line(const crg_pattern_t *p, crg_pat_scratch_t *scratch, const char *line,
                              size_t line_len, size_t from, crg_match_span_t *out_span) {
    return crg_pattern_find_in_line_ex(p, scratch, line, line_len, from, p->crlf, false, out_span);
}

/* ============================================================================
 * Replacement Expansion (--replace)
 * ============================================================================ */
static bool dst_append(char **dst_buf, size_t *dst_len, size_t *dst_cap, const char *src,
                       size_t n) {
    if (n == 0) {
        return true;
    }
    size_t need = 0;
    if (ckd_add(&need, *dst_len, n)) {
        return false;
    }
    if (need > *dst_cap) {
        size_t ncap = (*dst_cap == 0) ? 256 : *dst_cap;
        while (ncap < need) {
            if (ckd_mul(&ncap, ncap, 2)) {
                ncap = need;
                break;
            }
        }
        char *nb = (char *)realloc(*dst_buf, ncap);
        if (nb == nullptr) {
            return false;
        }
        *dst_buf = nb;
        *dst_cap = ncap;
    }
    memcpy(*dst_buf + *dst_len, src, n);
    *dst_len += n;
    return true;
}

static inline bool is_cap_ident_byte(unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
}

static bool resolve_capture_group(const crg_pattern_t *p, const char *name, size_t name_len,
                                  size_t *out_idx) {
    if (name_len == 0) {
        return false;
    }
    if (name_len == 1 && name[0] == '&') {
        *out_idx = 0;
        return true;
    }
    // Check if all ASCII digits
    bool all_digits = true;
    size_t val = 0;
    for (size_t k = 0; k < name_len; ++k) {
        if (name[k] < '0' || name[k] > '9') {
            all_digits = false;
            break;
        }
        if (val < 1000000) {
            val = val * 10 + (size_t)(name[k] - '0');
        }
    }
    if (all_digits) {
        *out_idx = val;
        return true;
    }

#if defined(CRG_HAVE_PCRE2)
    if (p != nullptr && p->re != nullptr) {
        char stack_name[128];
        char *nbuf = stack_name;
        if (name_len >= sizeof(stack_name)) {
            nbuf = (char *)malloc(name_len + 1);
            if (nbuf == nullptr) {
                return false;
            }
        }
        memcpy(nbuf, name, name_len);
        nbuf[name_len] = '\0';
        int num = pcre2_fn_substring_number_from_name(p->re, (PCRE2_SPTR)nbuf);
        if (nbuf != stack_name) {
            free(nbuf);
        }
        if (num > 0) {
            *out_idx = (size_t)num;
            return true;
        }
    }
#else
    (void)p;
#endif
    return false;
}

static bool expand_replacement(const crg_pattern_t *p, const char *line, const size_t *gstarts,
                               const size_t *gends, size_t ngroups, const char *replacement,
                               size_t repl_len, char **dst_buf, size_t *dst_len, size_t *dst_cap) {
    size_t i = 0;
    while (i < repl_len) {
        const char *dollar = crg_simd_memchr(replacement + i, '$', repl_len - i);
        if (dollar == nullptr) {
            return dst_append(dst_buf, dst_len, dst_cap, replacement + i, repl_len - i);
        }
        size_t dpos = (size_t)(dollar - replacement);
        if (dpos > i) {
            if (!dst_append(dst_buf, dst_len, dst_cap, replacement + i, dpos - i)) {
                return false;
            }
        }
        if (dpos + 1 >= repl_len) {
            return dst_append(dst_buf, dst_len, dst_cap, "$", 1);
        }
        unsigned char next = (unsigned char)replacement[dpos + 1];
        if (next == '$') {
            if (!dst_append(dst_buf, dst_len, dst_cap, "$", 1)) {
                return false;
            }
            i = dpos + 2;
        } else if (next == '&') {
            if (ngroups > 0 && gstarts[0] != SIZE_MAX) {
                if (!dst_append(dst_buf, dst_len, dst_cap, line + gstarts[0],
                                gends[0] - gstarts[0])) {
                    return false;
                }
            }
            i = dpos + 2;
        } else if (next == '{') {
            size_t close = dpos + 2;
            while (close < repl_len && replacement[close] != '}') {
                close++;
            }
            if (close < repl_len && close > dpos + 2) {
                size_t g = 0;
                if (resolve_capture_group(p, replacement + dpos + 2, close - (dpos + 2), &g) &&
                    g < ngroups && gstarts[g] != SIZE_MAX) {
                    if (!dst_append(dst_buf, dst_len, dst_cap, line + gstarts[g],
                                    gends[g] - gstarts[g])) {
                        return false;
                    }
                }
                i = close + 1;
            } else {
                if (!dst_append(dst_buf, dst_len, dst_cap, "$", 1)) {
                    return false;
                }
                i = dpos + 1;
            }
        } else if (is_cap_ident_byte(next)) {
            size_t end_id = dpos + 2;
            while (end_id < repl_len && is_cap_ident_byte((unsigned char)replacement[end_id])) {
                end_id++;
            }
            size_t g = 0;
            if (resolve_capture_group(p, replacement + dpos + 1, end_id - (dpos + 1), &g) &&
                g < ngroups && gstarts[g] != SIZE_MAX) {
                if (!dst_append(dst_buf, dst_len, dst_cap, line + gstarts[g],
                                gends[g] - gstarts[g])) {
                    return false;
                }
            }
            i = end_id;
        } else {
            if (!dst_append(dst_buf, dst_len, dst_cap, "$", 1)) {
                return false;
            }
            i = dpos + 1;
        }
    }
    return true;
}

static inline size_t advance_one_char(const crg_pattern_t *p, const char *s, size_t len,
                                      size_t pos) {
    if (pos >= len) {
        return len;
    }
    pos++;
#if defined(CRG_HAVE_PCRE2)
    if (p->re_utf) {
        while (pos < len && (((unsigned char)s[pos] & 0xC0u) == 0x80u)) {
            pos++;
        }
    }
#else
    (void)p;
    (void)s;
#endif
    return pos;
}

bool crg_pattern_replace_line_spans(const crg_pattern_t *p, crg_pat_scratch_t *scratch,
                                    const char *line, size_t line_len, const char *replacement,
                                    size_t repl_len, bool crlf, char **dst_buf, size_t *dst_len,
                                    size_t *dst_cap, crg_match_span_t *out_spans, size_t max_spans,
                                    size_t *out_span_count) {
    size_t copy_from = 0;
    size_t search_from = 0;
    bool has_prev = false;
    size_t prev_end = 0;
    size_t span_cnt = 0;
    bool use_glushkov_repl =
        p->has_glushkov && (!crlf || !p->glushkov->has_dot) &&
        (!p->glushkov->has_captures || !replacement_needs_subcaptures(replacement, repl_len)) &&
        !bytes_has_non_ascii(line, line_len);

    while (search_from <= line_len) {
        crg_match_span_t span = {0, 0};
        size_t gstarts[CRG_MAX_CAPTURES];
        size_t gends[CRG_MAX_CAPTURES];
        size_t ngroups = 0;
        bool matched = false;
        bool notempty = has_prev && (search_from == prev_end);

        for (int attempt = 0; attempt < 2; ++attempt) {
            if ((p->kind == CRG_PAT_REGEX || p->kind == CRG_PAT_REGEX_PREFILTER) &&
                !use_glushkov_repl) {
                bool run_re = true;
                if (p->kind == CRG_PAT_REGEX_PREFILTER) {
                    size_t hit_off = 0;
                    run_re = prefilter_scan_buf(p, line, line_len, search_from, &hit_off);
                }
                if (run_re) {
                    matched = regex_exec_once(p, scratch, line, line_len, search_from, crlf,
                                              notempty, &span, gstarts, gends, &ngroups);
                }
            } else {
                matched = crg_pattern_find_in_line_ex(p, scratch, line, line_len, search_from, crlf,
                                                      notempty, &span);
                if (matched) {
                    gstarts[0] = span.start;
                    gends[0] = span.end;
                    ngroups = 1;
                }
            }

            if (matched || !notempty) {
                break;
            }
            // No non-empty match at prev_end: advance by 1 character and retry normally
            if (search_from >= line_len) {
                break;
            }
            search_from = advance_one_char(p, line, line_len, search_from);
            notempty = false;
        }

        if (!matched) {
            break;
        }

        if (span.start > copy_from) {
            if (!dst_append(dst_buf, dst_len, dst_cap, line + copy_from, span.start - copy_from)) {
                return false;
            }
        }

        size_t rstart = *dst_len;
        if (!expand_replacement(p, line, gstarts, gends, ngroups, replacement, repl_len, dst_buf,
                                dst_len, dst_cap)) {
            return false;
        }
        size_t rend = *dst_len;

        if (out_spans != nullptr && span_cnt < max_spans) {
            out_spans[span_cnt].start = rstart;
            out_spans[span_cnt].end = rend;
        }
        span_cnt++;

        copy_from = span.end;
        has_prev = true;
        prev_end = span.end;
        search_from = span.end;
    }

    if (copy_from < line_len) {
        if (!dst_append(dst_buf, dst_len, dst_cap, line + copy_from, line_len - copy_from)) {
            return false;
        }
    }
    if (out_span_count != nullptr) {
        *out_span_count = span_cnt;
    }
    return true;
}

bool crg_pattern_replace_line(const crg_pattern_t *p, crg_pat_scratch_t *scratch, const char *line,
                              size_t line_len, const char *replacement, size_t repl_len,
                              char **dst_buf, size_t *dst_len, size_t *dst_cap) {
    return crg_pattern_replace_line_spans(p, scratch, line, line_len, replacement, repl_len,
                                          p->crlf, dst_buf, dst_len, dst_cap, nullptr, 0, nullptr);
}

bool crg_pattern_replace_match_ex(const crg_pattern_t *p, crg_pat_scratch_t *scratch,
                                  const char *line, size_t line_len, crg_match_span_t match_span,
                                  const char *replacement, size_t repl_len, bool crlf,
                                  char **dst_buf, size_t *dst_len, size_t *dst_cap) {
    size_t gstarts[CRG_MAX_CAPTURES];
    size_t gends[CRG_MAX_CAPTURES];
    size_t ngroups = 0;

    bool need_re = (p->kind == CRG_PAT_REGEX || p->kind == CRG_PAT_REGEX_PREFILTER) &&
                   (!p->has_glushkov ||
                    (p->glushkov->has_captures &&
                     replacement_needs_subcaptures(replacement, repl_len)));
    if (need_re) {
        crg_match_span_t span = {0, 0};
        if (regex_exec_once(p, scratch, line, line_len, match_span.start, crlf, false, &span,
                            gstarts, gends, &ngroups)) {
            return expand_replacement(p, line, gstarts, gends, ngroups, replacement, repl_len,
                                      dst_buf, dst_len, dst_cap);
        }
    }

    gstarts[0] = match_span.start;
    gends[0] = match_span.end;
    ngroups = 1;
    return expand_replacement(p, line, gstarts, gends, ngroups, replacement, repl_len, dst_buf,
                              dst_len, dst_cap);
}

bool crg_pattern_replace_match(const crg_pattern_t *p, crg_pat_scratch_t *scratch, const char *line,
                               size_t line_len, crg_match_span_t match_span,
                               const char *replacement, size_t repl_len, char **dst_buf,
                               size_t *dst_len, size_t *dst_cap) {
    return crg_pattern_replace_match_ex(p, scratch, line, line_len, match_span, replacement,
                                        repl_len, p->crlf, dst_buf, dst_len, dst_cap);
}
