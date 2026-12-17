#pragma once
#include <stdint.h>
#include <string.h>
#include <limits.h>
#define MAXKEY 2048
#define PACK __attribute__((packed))
typedef struct PACK {
    uint64_t ts;
    uint32_t tid;
    uint16_t cpu, type;
    uint32_t len, n, magic;
} H;
static inline uint16_t u16(const void *p) {
    uint16_t x;
    memcpy(&x, p, 2);
    return x;
}
static inline uint32_t argc_os(const H *h) { return h->n; }
static inline int sizearg(const H *h, int i) {
    return i < 0 || (unsigned)i >= argc_os(h) ? 0 : u16((const char *)(h + 1) + 2 * i);
}
static inline const unsigned char *arg(const H *h, int i) {
    const unsigned char *p = (const unsigned char *)(h + 1) + 2 * argc_os(h);
    for (int j = 0; j < i; j++)
        p += sizearg(h, j);
    return p;
}
static inline int64_t num(const H *h, int i) {
    int n = sizearg(h, i);
    if (!n)
        return INT64_MIN;
    const void *p = arg(h, i);
    switch (n) {
    case 1: {
        int8_t v;
        memcpy(&v, p, 1);
        return v;
    }
    case 2: {
        int16_t v;
        memcpy(&v, p, 2);
        return v;
    }
    case 4: {
        int32_t v;
        memcpy(&v, p, 4);
        return v;
    }
    case 8: {
        int64_t v;
        memcpy(&v, p, 8);
        return v;
    }
    default:
        return INT64_MIN;
    }
}
enum class Op {
  Other,
  Noise,
  QueryFd,
  QueryId,
  Fcntl,
  Mmap,
  Mprotect,
  Munmap,
  Open,
  Socket,
  Connect,
  Accept,
  Remap,
  Pipe,
  Dup,
  Close,
  Clone,
  Birth,
  Exec,
  Chdir,
  ResetFd,
  Read,
  Write,
  Stat,
  End
};
