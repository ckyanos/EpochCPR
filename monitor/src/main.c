#include <errno.h>
#include <sys/syscall.h>
#include <unistd.h>
#include "common.h"
#include "ioctl.h"
#include "record_writer.h"
#include "epoch_monitor.h"

_Static_assert(sizeof(struct nod_event_hdr) == 28, "NoDrop native frame");

void nod_monitor_init(int argc, char **argv, char **env) {
    const struct nod_stack_info *stack = (const void *)argv[argc - 1];
    unsigned tid = syscall(SYS_gettid);
    struct timeval tv;
    gettimeofday(&tv, NULL);
    set_record_path(tv, tid);
    ptcpr_live_init(tid, syscall(SYS_getpid), stack->pkey);
}

int nod_monitor_main(char *buffer, struct nod_buffer_info *info, struct nod_lua_state *state,
                     int record_flag, int is_last) {
    struct record_writer rw = {.mode = -1};
    new_record_writer(&rw, record_flag);
    const int reducing = record_flag == NOD_RECORD_MODE_START;
    if ((reducing && !rw.file) || (record_flag == NOD_RECORD_MODE_COMPRESS && !rw.gzfile))
        return -1;
    int error = reducing ? ptcpr_live_sync_lua(state->lua_path, state->lua_mtime, rw.file) : 0;
    if (error)
        goto done;
    char *ptr = buffer, *buffer_end = buffer + info->tail;
    while (ptr < buffer_end) {
        const struct nod_event_hdr *hdr = (const void *)ptr;
        size_t left = buffer_end - ptr;
        if (left < sizeof(*hdr) || hdr->len < sizeof(*hdr) || hdr->len > left) {
            error = EINVAL;
            break;
        }
        if (reducing) {
            error = ptcpr_live_consume(ptr, hdr->len, rw.file);
            if (error)
                break;
        } else {
            write_record_writer(&rw, ptr);
        }
        info->n_solved_evts++;
        ptr += hdr->len;
    }
    if (reducing && !error)
        error = ptcpr_live_finish(rw.file, is_last);
done:
    close_record_writer(&rw);
    if (error) {
        errno = error;
        perror("EpochCPR");
        return -1;
    }
    info->nevents = info->tail = 0;
    return 0;
}
