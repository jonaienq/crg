#pragma once

#include "cli.h"
#include "common.h"
#include "output.h"
#include "pattern.h"

// Execute parallel directory walk + content search (or single-file / stdin fast path).
// Returns 0 on normal completion, non-zero on fatal error.
int crg_walk_and_search(const crg_config_t *cfg, const crg_pattern_t *pat, crg_output_t *out,
                        _Atomic uint8_t *stop_flag);
