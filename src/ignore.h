#pragma once

#include "cli.h"
#include "common.h"

// 7-tier ignore engine (.rgignore > .ignore > .gitignore > .git/info/exclude >
// global gitignore > --ignore-file) + -g/--iglob overrides + rg file-type matcher.

typedef struct crg_ignore_ctx crg_ignore_ctx_t;
typedef struct crg_ignore_frame crg_ignore_frame_t;

typedef enum : uint8_t {
    CRG_IGN_UNMATCHED = 0,
    CRG_IGN_IGNORED = 1,
    CRG_IGN_WHITELISTED = 2,
} crg_ign_decision_t;

// Glob matcher (iterative ReDoS-safe, supports *, ?, [...], **/, {a,b} braces)
bool crg_glob_match(const char *pat, size_t plen, const char *str, size_t slen, bool ci);

// Print all built-in --type-list entries to stdout
void crg_types_print_list(const crg_config_t *cfg);

crg_ignore_ctx_t *crg_ignore_ctx_new(const crg_config_t *cfg, const char *root_dir,
                                     bool root_in_git_repo);
void crg_ignore_ctx_destroy(crg_ignore_ctx_t *ictx);

crg_ignore_frame_t *crg_ignore_root_frame(crg_ignore_ctx_t *ictx);
void crg_ignore_frame_retain(crg_ignore_frame_t *f);
void crg_ignore_frame_release(crg_ignore_frame_t *f);

// Push a child frame when entering a directory containing any of .rgignore/.ignore/.gitignore.
// Each *_fd can be >= 0 (already opened) or -1 if absent. Takes ownership and closes passed fds.
crg_ignore_frame_t *crg_ignore_push_dir(crg_ignore_ctx_t *ictx, crg_ignore_frame_t *parent,
                                        const char *dir_rel, size_t dir_rel_len,
                                        int rgignore_fd, int ignore_fd, int gitignore_fd,
                                        bool enters_git_repo);

// O(1) check whether any rule in the active stack needs relative path matching
bool crg_ignore_needs_rel_path(const crg_ignore_ctx_t *ictx, const crg_ignore_frame_t *frame);

// Check whether an entry (dir or file) is ignored by ignore files or -g/--iglob rules.
bool crg_ignore_is_ignored(const crg_ignore_ctx_t *ictx, const crg_ignore_frame_t *frame,
                           const char *rel_path, size_t rel_len,
                           const char *name, size_t name_len, bool is_dir);

// Check whether a file matches -g/--iglob positive globs and -t/-T file-type filters.
bool crg_ignore_file_allowed(const crg_ignore_ctx_t *ictx, const char *rel_path, size_t rel_len,
                             const char *name, size_t name_len);
