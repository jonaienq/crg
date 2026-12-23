#pragma once

#include "cli.h"
#include "common.h"
#include "output.h"
#include "pattern.h"

// Per-worker reusable search state (zero per-file malloc in the common <64 KiB file case)
typedef struct {
    char *read_buf;     // page-aligned reusable read buffer (starts at 64 KiB, grows as needed)
    size_t read_cap;
    crg_buf_t out_buf;  // per-file formatted output staging buffer
    crg_buf_t repl_buf; // scratch for --replace
    crg_pat_scratch_t *pat_scratch;
} crg_search_worker_t;

bool crg_search_worker_init(crg_search_worker_t *sw, const crg_pattern_t *pat);
void crg_search_worker_destroy(crg_search_worker_t *sw);

// Search an already-located file via openat(dirfd, name, ...) (or open(path) if dirfd == AT_FDCWD).
// Avoids fstat() completely for files < 64 KiB when max_filesize == 0!
void crg_search_file_at(const crg_config_t *cfg, const crg_pattern_t *pat, crg_output_t *out,
                        crg_search_worker_t *sw, int dirfd, const char *open_name,
                        const char *display_path, size_t display_len, bool is_explicit,
                        _Atomic uint8_t *stop_flag);

// Search an open fd (used for stdin or explicit special files)
void crg_search_fd(const crg_config_t *cfg, const crg_pattern_t *pat, crg_output_t *out,
                   crg_search_worker_t *sw, int fd, const char *display_path, size_t display_len,
                   bool is_explicit, _Atomic uint8_t *stop_flag);

// Search an in-memory buffer directly (also called by unit tests)
void crg_search_buffer(const crg_config_t *cfg, const crg_pattern_t *pat, crg_output_t *out,
                       crg_search_worker_t *sw, const char *buf, size_t len,
                       const char *display_path, size_t display_len, bool is_explicit,
                       _Atomic uint8_t *stop_flag);
