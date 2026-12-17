#pragma once
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PTCPR_EPOCH_BYTES (65536u * 16u)
#define PTCPR_IO_RUN 65100
#define PTCPR_NOISE 65002

struct ptcpr_lane;
struct ptcpr_counts {
    uint64_t mode[3];
    uint64_t folded, elided, io_runs, io_members, cross_batch_merges;
    uint64_t epoch_seals, fd_seals, evictions;
};

void *ptcpr_map_epochs(const char *path, int pkey);
size_t ptcpr_lane_bytes(void);
struct ptcpr_lane *ptcpr_init(void *storage, uint32_t tid, uint32_t tgid);
void ptcpr_destroy(struct ptcpr_lane *lane);
/* Optional pre-binding before the first config. The caller owns this mapping. */
void ptcpr_use_epochs(struct ptcpr_lane *lane, void *table);
int ptcpr_apply_lua_config(struct ptcpr_lane *lane, const char *script_path, FILE *out);
/* Native frames remain borrowed until finish or a successful reload. */
int ptcpr_consume(struct ptcpr_lane *lane, const void *frame, size_t len, FILE *out);
int ptcpr_finish(struct ptcpr_lane *lane, FILE *out, int last);
struct ptcpr_counts ptcpr_counts(const struct ptcpr_lane *lane);

void ptcpr_live_init(uint32_t tid, uint32_t tgid, int pkey);
int ptcpr_live_sync_lua(const char *lua_path, long lua_mtime, FILE *out);
int ptcpr_live_consume(const void *frame, size_t len, FILE *out);
int ptcpr_live_finish(FILE *out, int last);

#ifdef __cplusplus
}
#endif
