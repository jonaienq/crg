#include "cli.h"
#include "common.h"
#include "ignore.h"
#include "output.h"
#include "pattern.h"
#include "walk.h"

#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>

static void raise_nofile_limit(void) {
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) != 0) {
        return;
    }
    rlim_t target = 65536;
    if (rl.rlim_max != RLIM_INFINITY && rl.rlim_max < target) {
        target = rl.rlim_max;
    }
    if (rl.rlim_cur >= target) {
        return;
    }
    rl.rlim_cur = target;
    if (setrlimit(RLIMIT_NOFILE, &rl) != 0) {
        rlim_t fallback = 10240;
        if (rl.rlim_max != RLIM_INFINITY && rl.rlim_max < fallback) {
            fallback = rl.rlim_max;
        }
        if (fallback > rl.rlim_cur) {
            rl.rlim_cur = fallback;
            (void)setrlimit(RLIMIT_NOFILE, &rl);
        }
    }
}

static double monotonic_sec(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0.0;
    }
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
}

int main(int argc, char **argv) {
    (void)signal(SIGPIPE, SIG_IGN);
    raise_nofile_limit();

    crg_config_t cfg;
    int parse_rc = crg_cli_parse(argc, argv, &cfg);
    if (parse_rc != 0) {
        crg_config_destroy(&cfg);
        return 2;
    }

    if (cfg.show_help) {
        crg_cli_print_help();
        crg_config_destroy(&cfg);
        return 0;
    }

    if (cfg.show_version) {
        crg_cli_print_version();
        crg_config_destroy(&cfg);
        return 0;
    }

    if (cfg.list_types) {
        crg_types_print_list(&cfg);
        crg_config_destroy(&cfg);
        return 0;
    }

    crg_pattern_t *pat = nullptr;
    if (!cfg.list_files) {
        // An empty pattern set (e.g. `-f` on an empty file) matches nothing; with `-v` it
        // matches every line. Model this cleanly by compiling `""` (match-all) and inverting.
        bool empty_pattern_set = (cfg.pattern_count == 0);
        const char *empty_pat_arr[1] = {""};
        if (empty_pattern_set) {
            cfg.invert_match = !cfg.invert_match;
        }
        crg_pattern_opts_t popts = {
            .patterns = empty_pattern_set ? empty_pat_arr : (const char *const *)cfg.patterns,
            .pattern_count = empty_pattern_set ? 1u : cfg.pattern_count,
            .case_mode = cfg.case_mode,
            .fixed_strings = empty_pattern_set ? false : cfg.fixed_strings,
            .word_regexp = empty_pattern_set ? false : cfg.word_regexp,
            .line_regexp = empty_pattern_set ? false : cfg.line_regexp,
            .multiline = empty_pattern_set ? false : cfg.multiline,
            .multiline_dotall = empty_pattern_set ? false : cfg.multiline_dotall,
            .force_pcre2 = empty_pattern_set ? false : cfg.force_pcre2,
            .no_unicode = cfg.no_unicode,
        };
        char err_buf[512];
        err_buf[0] = '\0';
        pat = crg_pattern_compile(&popts, err_buf, sizeof(err_buf));
        if (pat == nullptr) {
            fprintf(stderr, "crg: %s\n", err_buf[0] != '\0' ? err_buf : "failed to compile pattern");
            crg_config_destroy(&cfg);
            return 2;
        }
        if (!cfg.null_data && cfg.binary_mode != CRG_BINARY_TEXT && crg_pattern_may_match_nul(pat)) {
            fprintf(stderr,
                    "crg: the literal \"\\x00\" is not allowed in a regex\n"
                    "Consider enabling heuristic searching of your input via the --text flag.\n");
            crg_pattern_destroy(pat);
            crg_config_destroy(&cfg);
            return 2;
        }
    }

    if (cfg.json_output) {
        cfg.stats = true;
    }

    double t_start = cfg.stats ? monotonic_sec() : 0.0;

    crg_output_t out;
    crg_output_init(&out, &cfg);

    _Atomic uint8_t stop_flag = 0;
    int run_rc = crg_walk_and_search(&cfg, pat, &out, &stop_flag);

    if (cfg.stats) {
        double elapsed = monotonic_sec() - t_start;
        if (elapsed < 0.0) {
            elapsed = 0.0;
        }
        crg_output_print_stats(&out, elapsed);
    }

    bool found = atomic_load_explicit(&out.found_any, memory_order_relaxed) != 0;
    bool had_err =
        (run_rc != 0) || (atomic_load_explicit(&out.had_error, memory_order_relaxed) != 0);

    int exit_code;
    if (run_rc != 0) {
        exit_code = 2;
    } else if (found) {
        exit_code = 0;
    } else if (had_err) {
        exit_code = 2;
    } else {
        exit_code = 1;
    }

#if CRG_FAST_EXIT_ALLOWED
    (void)fflush(stdout);
    (void)fflush(stderr);
#ifdef CRG_ENABLE_BOLT
    // Allow llvm-bolt --instrument's .fini_array runtime to flush .fdata during profiling.
    if (CRG_LIKELY(getenv("CRG_BOLT_INSTR") == nullptr)) {
        _exit(exit_code);
    }
    crg_output_destroy(&out);
    if (pat != nullptr) {
        crg_pattern_destroy(pat);
    }
    crg_config_destroy(&cfg);
    return exit_code;
#else
    _exit(exit_code);
#endif
#else
    crg_output_destroy(&out);
    if (pat != nullptr) {
        crg_pattern_destroy(pat);
    }
    crg_config_destroy(&cfg);
    return exit_code;
#endif
}
