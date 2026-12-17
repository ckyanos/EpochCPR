#define _GNU_SOURCE
#include "epoch_monitor.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

void *ptcpr_map_epochs(const char *path, int pkey) {
    int fd = open(path, O_RDWR | O_CLOEXEC);
    if (fd < 0)
        return NULL;
    struct stat st;
    if (fstat(fd, &st) || st.st_size != PTCPR_EPOCH_BYTES) {
        close(fd);
        errno = EINVAL;
        return NULL;
    }
    const int prot = PROT_READ | PROT_WRITE;
    void *table = mmap(NULL, PTCPR_EPOCH_BYTES, prot, MAP_SHARED, fd, 0);
    close(fd);
    if (table == MAP_FAILED)
        return NULL;
    if (pkey >= 0 && syscall(SYS_pkey_mprotect, table, PTCPR_EPOCH_BYTES, prot, pkey)) {
        int err = errno;
        munmap(table, PTCPR_EPOCH_BYTES);
        errno = err;
        return NULL;
    }
    return table;
}
