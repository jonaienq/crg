#pragma once

#include "common.h"
#include "pattern.h"

typedef enum : uint8_t {
    CRG_COLOR_AUTO = 0,
    CRG_COLOR_ALWAYS = 1,
    CRG_COLOR_NEVER = 2,
} crg_color_mode_t;

typedef enum : uint8_t {
    CRG_MMAP_AUTO = 0,
    CRG_MMAP_ALWAYS = 1,
    CRG_MMAP_NEVER = 2,
} crg_mmap_mode_t;

typedef enum : uint8_t {
    CRG_BINARY_AUTO = 0,   // skip binary files silently in recursive search, warn on explicit file
    CRG_BINARY_TEXT = 1,   // -a / --text: search binary files as text
    CRG_BINARY_SEARCH = 2, // --binary: search binary files, stop & report if match found
} crg_binary_mode_t;

typedef enum : uint8_t {
    CRG_SORT_NONE = 0,
    CRG_SORT_PATH = 1,
    CRG_SORT_MODIFIED = 2,
    CRG_SORT_ACCESSED = 3,
    CRG_SORT_CREATED = 4,
} crg_sort_mode_t;

typedef struct {
    char *pattern;
    bool case_insensitive;
} crg_glob_arg_t;

typedef struct {
    char *spec;
    bool is_clear;
} crg_type_op_t;

typedef struct {
    // Patterns (-e / -f / positional)
    char **patterns;
    size_t pattern_count;
    size_t pattern_cap;

    // Search paths (default: "." or stdin if piped with no paths)
    char **paths;
    size_t path_count;
    size_t path_cap;
    bool search_stdin;
    bool has_explicit_paths;

    // Pattern options
    crg_case_mode_t case_mode;
    bool fixed_strings;    // -F
    bool word_regexp;      // -w
    bool line_regexp;      // -x
    bool invert_match;     // -v
    bool multiline;        // -U
    bool multiline_dotall; // --multiline-dotall
    bool force_pcre2;      // -P
    bool no_unicode;       // --no-unicode / --no-pcre2-unicode

    // Traversal & filtering
    bool hidden;                // -. / --hidden
    bool no_ignore;             // --no-ignore
    bool no_ignore_dot;         // --no-ignore-dot
    bool no_ignore_vcs;         // --no-ignore-vcs
    bool no_ignore_global;      // --no-ignore-global
    bool no_ignore_exclude;     // --no-ignore-exclude
    bool no_ignore_files;       // --no-ignore-files
    bool no_ignore_parent;      // --no-ignore-parent
    bool no_require_git;        // --no-require-git
    bool glob_case_insensitive; // --glob-case-insensitive
    bool follow_symlinks;       // -L / --follow
    bool one_file_system;       // --one-file-system
    uint32_t max_depth;         // -d / --max-depth (UINT32_MAX = unlimited)
    uint64_t max_filesize;      // --max-filesize (0 = unlimited)

    char **ignore_files;
    size_t ignore_file_count;

    crg_glob_arg_t *globs; // -g / --glob / --iglob
    size_t glob_count;

    char **types;          // -t / --type
    size_t type_count;
    char **types_not;      // -T / --type-not
    size_t type_not_count;
    crg_type_op_t *type_ops; // --type-add NAME:GLOB / --type-clear NAME
    size_t type_op_count;
    bool list_types;       // --type-list

    // Content & I/O
    crg_binary_mode_t binary_mode;
    crg_mmap_mode_t mmap_mode;
    uint32_t threads;      // -j / --threads (0 = auto)

    // Output mode & formatting
    bool stdout_is_tty;
    bool show_line_number; // -n / -N
    bool line_number_set;
    bool show_filename;    // -H / -I / --with-filename / --no-filename
    bool filename_set;
    bool heading;          // --heading / --no-heading
    bool heading_set;
    bool show_column;      // --column
    bool show_byte_offset; // -b / --byte-offset
    bool count_only;       // -c / --count
    bool count_matches;    // --count-matches
    bool include_zero;     // --include-zero
    bool files_with_matches;    // -l / --files-with-matches
    bool files_without_match;   // --files-without-match
    bool list_files;            // --files
    bool only_matching;         // -o / --only-matching
    bool quiet;                 // -q / --quiet
    bool print0;                // -0 / --null
    bool vimgrep;               // --vimgrep
    bool json_output;           // --json
    bool stats;                 // --stats
    bool passthru;              // --passthru
    bool trim;                  // --trim
    bool sort_path;             // --sort path / --sort-files / --sortr path (compat alias)
    crg_sort_mode_t sort_mode;  // --sort / --sortr mode
    bool sort_reverse;          // --sortr
    bool no_context_separator;  // --no-context-separator
    bool show_errors;           // --no-messages inverted (default: show on explicit paths)
    bool no_messages;           // --no-messages
    bool crlf;                  // --crlf
    bool null_data;             // --null-data
    bool stop_on_nonmatch;      // --stop-on-nonmatch
    bool has_max_count;         // true if -m / --max-count was explicitly given (allows -m 0)
    bool column_set;            // true if --column / --no-column was explicitly given
    bool max_columns_preview;   // --max-columns-preview
    uint64_t max_columns;       // -M / --max-columns (0 = unlimited)

    char *replacement;            // -r / --replace
    char *context_separator;      // --context-separator (nullptr = "--")
    char *field_match_separator;  // --field-match-separator (nullptr = ":")
    char *field_context_separator;// --field-context-separator (nullptr = "-")
    char path_separator;          // --path-separator (0 = default '/')
    uint32_t before_ctx;          // -B
    uint32_t after_ctx;           // -A
    uint64_t max_count;           // -m / --max-count
    crg_color_mode_t color_mode;
    bool use_color;

    bool show_help;
    bool show_version;
} crg_config_t;

// Parse argv into cfg. Returns 0 on success, 2 on CLI error (error printed to stderr).
int crg_cli_parse(int argc, char **argv, crg_config_t *cfg);
void crg_config_destroy(crg_config_t *cfg);
void crg_cli_print_help(void);
void crg_cli_print_version(void);
