#include "epoch_monitor.h"
#include "config.hpp"
#include "native_engine.h"

#include <array>
#include <atomic>
#include <cerrno>
#include <new>
#include <span>
#include <sys/mman.h>

static_assert(sizeof(H) == 28 && offsetof(H, type) == 14);

namespace {
using std::string_view;
constexpr size_t MaxStep = 13; // u64 timestamp delta and u16 CPU, encoded as varints
constexpr uint64_t FnvOffset = 14695981039346656037ull;
constexpr uint32_t NativeMagic = 0xcafebabe;

struct Epoch {
    uint64_t in_epoch, out_epoch;
};
constexpr size_t SharedBuckets = PTCPR_EPOCH_BYTES / sizeof(Epoch);
static_assert(sizeof(Epoch) == 16 && std::atomic_ref<uint64_t>::is_always_lock_free);

struct EdgeSchema {
    Op op;
    unsigned syscall_key;
    int8_t res, endpoint, exe, flags, paths[8];
    uint8_t np, c0, rd, wr, open, mut, spawn, exec, create, net, perm;
    int8_t fd, dirfd, cmd, path, cwd, addr, length, prot, map_flags;
    bool chdir, needs_result;
};
#include "edges.inc"

struct Writer {
    FILE *file;
    bool failed = false;
    void write(const void *data, size_t size) {
        if (fwrite(data, 1, size, file) != size)
            failed = true;
    }
    template<class T> void put(const T& value) { write(&value, sizeof(value)); }
    void native(const H *h) { write(h, h->len); }
};

struct PACK Summary {
    uint64_t last, count, bytes;
    int32_t fd;
    uint32_t key, lasttid;
};
struct PACK Frequency {
    uint32_t key;
    int64_t result;
    uint32_t count;
};

struct NoiseRun {
    const H *first = nullptr;
    uint64_t last_ts = 0;
    uint32_t key = 0, count = 0, used = 0;
    std::array<Frequency, 12> bins{};

    void flush(Writer& dst) {
        if (!count)
            return;
        if (count == 1) {
            dst.native(first);
        } else {
            H h = *first;
            h.type = PTCPR_NOISE;
            h.n = 0;
            h.len = sizeof(H) + sizeof(Summary) + used * sizeof(Frequency);
            dst.put(h);
            dst.put(Summary{last_ts, count, 0, -1, key, h.tid});
            dst.write(bins.data(), used * sizeof(Frequency));
        }
        count = used = 0;
    }

    void add(const H *h, unsigned k, int64_t result, Writer& dst) {
        if (count && h->ts < last_ts)
            flush(dst);
        const auto id = edge_schema[k].syscall_key;
        unsigned i = 0;
        while (i < used && (bins[i].key != id || bins[i].result != result))
            ++i;
        if (i == bins.size()) {
            flush(dst);
            i = 0;
        }
        if (i == used)
            bins[used++] = {id, result, 0};
        ++bins[i].count;
        if (!count) {
            first = h;
            key = k;
        }
        ++count;
        last_ts = h->ts;
    }
};

string_view literal(const H *h, int field) {
    size_t n = sizearg(h, field);
    if (!n)
        return {};
    auto *p = reinterpret_cast<const char *>(arg(h, field));
    return strnlen(p, n) == n - 1 ? string_view(p, n - 1) : string_view{};
}

struct Context {
    char cwd[PATH_MAX]{};
    bool born_single = false, cloned = false;
    struct Region { uint64_t lo, hi; };
    std::array<Region, 16> regions{};

    void setcwd(string_view path) {
        if (!path.starts_with('/') || path.size() >= sizeof(cwd))
            path = {};
        if (!path.empty())
            memcpy(cwd, path.data(), path.size());
        cwd[path.size()] = 0;
    }

    // Track process state even with folding disabled, so a reload sees the current cwd.
    void update(const H *h, const EdgeSchema& s, int64_t result, bool leader) {
        switch (s.op) {
        case Op::End:
            born_single = false;
            regions = {};
            setcwd({});
            break;
        case Op::Exec:
            if (result >= 0) {
                regions = {};
                setcwd(literal(h, s.cwd));
                born_single = leader;
            }
            break;
        case Op::Clone:
            cloned = true;
            regions = {};
            break;
        case Op::Birth:
            if (!result) {
                born_single = leader;
                setcwd(literal(h, s.cwd));
            }
            break;
        case Op::Chdir:
            if (result >= 0 || result == INT64_MIN)
                setcwd(s.chdir && result >= 0 ? literal(h, s.path) : string_view{});
            break;
        case Op::Remap:
            regions = {};
            break;
        default:
            break;
        }
    }

    bool elide(const H *h, const EdgeSchema& s, int64_t result, int64_t fd) {
        switch (s.op) {
        case Op::QueryFd:
            return result >= 0;
        case Op::QueryId:
            return result >= 0 || (s.res < 0 && !s.needs_result);
        case Op::Fcntl:
            if (result < 0)
                return false;
            switch (num(h, s.cmd)) {
            case 2: case 4: case 6: case 12: case 15: case 17: case 22: case 24: case 29: case 30:
                return true;
            default:
                return false;
            }
        case Op::Mmap: case Op::Munmap: case Op::Mprotect:
            break;
        default:
            return false;
        }
        const auto addr = s.op == Op::Mmap ? result : num(h, s.addr);
        const auto len = num(h, s.length), prot = num(h, s.prot);
        if (result == INT64_MIN)
            regions = {};
        if (result < 0 || addr < 0 || len <= 0)
            return false;
        uint64_t lo = addr, hi = lo + uint64_t(len);
        bool priv = false;
        for (auto& range : regions) {
            if (lo < range.hi && range.lo < hi) {
                priv |= range.lo <= lo && range.hi >= hi;
                if (s.op != Op::Mprotect || prot < 0 || (prot & 4))
                    range = {};
            }
        }
        if (s.op == Op::Mmap) {
            const auto flags = num(h, s.map_flags);
            priv = flags >= 0 && (flags & 11) == 10 && fd == -1;
            if (priv && prot >= 0 && !(prot & 4))
                for (auto& range : regions)
                    if (!range.hi) {
                        range = {lo, hi};
                        break;
                    }
        }
        return born_single && !cloned && priv && (s.op == Op::Munmap || (prot >= 0 && !(prot & 4)));
    }
};

uint64_t fnv(uint64_t hash, string_view bytes) {
    for (unsigned char byte : bytes)
        hash = (hash ^ byte) * 1099511628211ull;
    return hash;
}

uint64_t process_hash(uint32_t id) {
    char buffer[10];
    char *const end = buffer + sizeof(buffer);
    char *digit = end;
    do {
        *--digit = '0' + id % 10;
        id /= 10;
    } while (id);
    return fnv(fnv(FnvOffset, "p:"), {digit, size_t(end - digit)});
}

uint64_t observe(uint64_t& counter) {
    return std::atomic_ref(counter).load(std::memory_order_seq_cst);
}

void raise(uint64_t& counter) {
    std::atomic_ref(counter).fetch_add(1, std::memory_order_seq_cst);
}

unsigned varint(uint64_t value, unsigned char *out) {
    unsigned used = 0;
    while (value >= 128) {
        out[used++] = (value & 127) | 128;
        value >>= 7;
    }
    out[used++] = value;
    return used;
}

struct Binding {
    uint64_t file_hash = 0;
    bool known = false, guarded = false;
};

struct Run {
    uint64_t in = 0, out = 0, unknown = 0;
    uint64_t last_ts = 0, batch = 0, age = 0;
    unsigned key = 0;
    int fd = -1;
    uint16_t count = 0, len = 0, tail = 0;
    std::array<unsigned char, EpochCprConfig::FrameCapacity> first{};
    std::array<unsigned char, (EpochCprConfig::MemberCapacity - 1) * MaxStep> steps{};
};

enum class Seal { Other, Epoch, Descriptor, Eviction };

// Match the graph's literal absolute labels. Relative paths use only captured
// cwd and simple names with an unambiguous lexical base.
string_view project_path(const Context& state, const H *h, int field, int dirfd, char *resolved) {
    auto path = literal(h, field);
    if (path.empty() || path == "(NULL)")
        return {};
    if (!path.starts_with('/')) {
        size_t base = strlen(state.cwd);
        if (!base || (dirfd >= 0 && num(h, dirfd) != -100) ||
            path.starts_with("./") || path.starts_with("../") || path == "." || path == ".." ||
            path.find("/./") != path.npos || path.find("/../") != path.npos ||
            path.ends_with("/.") || path.ends_with("/..") || path.find("//") != path.npos ||
            base + path.size() + 1 >= PATH_MAX)
            return {};
        memcpy(resolved, state.cwd, base);
        if (resolved[base - 1] != '/')
            resolved[base++] = '/';
        memcpy(resolved + base, path.data(), path.size());
        path = {resolved, base + path.size()};
    }
    return path;
}

uint64_t file_hash(string_view path) {
    return fnv(fnv(FnvOffset, "f:"), path);
}
}

struct ptcpr_lane {
    uint32_t tid, tgid;
    uint64_t proc_hash, batch = 0, order = 0, last_ts = 0;
    Epoch *table = nullptr;
    int pkey = -1;
    bool owned = false;
    EpochCprConfig config{};
    Context context;
    NoiseRun noise;
    std::array<Binding, 64> bindings{};
    std::array<Run, EpochCprConfig::SlotCapacity> slots{};
    struct ptcpr_counts counts{};

    auto active() { return std::span(slots).first(config.slots); }
    Epoch& epoch(uint64_t hash) const { return table[1 + hash % (SharedBuckets - 1)]; }

    void release_table() {
        if (owned)
            munmap(table, PTCPR_EPOCH_BYTES);
    }

    Binding fd_binding(int64_t fd) const {
        return fd >= 0 && size_t(fd) < bindings.size() ? bindings[fd] : Binding{};
    }

    void edge(Epoch& u, Epoch& v) {
        raise(u.out_epoch);
        raise(v.in_epoch);
    }

    void uncertain(Epoch& process) {
        raise(process.in_epoch);
        raise(process.out_epoch);
        raise(table[0].in_epoch);
    }

    void seal(Run& run, Writer& dst, Seal cause = Seal::Other) {
        if (!run.count)
            return;
        const auto *first = reinterpret_cast<const H *>(run.first.data());
        if (run.count == 1) {
            dst.native(first);
        } else {
            H header = *first;
            header.type = PTCPR_IO_RUN;
            header.n = 0;
            header.len = sizeof(H) + sizeof(run.count) + run.len + run.tail;
            dst.put(header);
            dst.put(run.count);
            dst.native(first);
            dst.write(run.steps.data(), run.tail);
            ++counts.io_runs;
            counts.io_members += run.count;
        }
        run.count = 0;
        counts.epoch_seals += cause == Seal::Epoch;
        counts.fd_seals += cause == Seal::Descriptor;
        counts.evictions += cause == Seal::Eviction;
    }

    void invalidate(int64_t fd, Writer& dst, bool all = false) {
        for (auto& slot : active())
            if (all || slot.fd == fd)
                seal(slot, dst, Seal::Descriptor);
        if (all)
            bindings = {};
        else if (fd >= 0 && size_t(fd) < bindings.size())
            bindings[fd] = {};
    }

    void open_control(const H *h, const EdgeSchema& s, int64_t result, Writer& dst,
                      Epoch& process) {
        invalidate(result, dst);
        raise(process.in_epoch);
        raise(process.out_epoch);
        char resolved[PATH_MAX];
        auto path = project_path(context, h, s.paths[0], s.dirfd, resolved);
        if (path.empty()) {
            raise(table[0].in_epoch);
            return;
        }
        auto hash = file_hash(path);
        if (size_t(result) < bindings.size())
            bindings[result] = {hash, true, config.is_protected(path)};
        auto& file = epoch(hash);
        const int64_t flags = num(h, s.flags);
        if (flags < 0) {
            raise(file.in_epoch);
            raise(file.out_epoch);
        } else {
            if (!s.create && (flags & 1))
                edge(file, process);
            if (s.create || (flags & (2 | 4 | 8 | 256 | 8192)))
                edge(process, file);
        }
    }

    void control(const H *h, const EdgeSchema& s, int64_t result, int64_t fd,
                 Binding binding, Writer& dst) {
        const auto category = s.op;
        auto& process = epoch(proc_hash);
        if (category == Op::End) {
            invalidate(-1, dst, true);
            return;
        }
        if (result < 0 && result != INT64_MIN)
            return;
        const auto command = num(h, s.cmd);
        if (category == Op::Close || category == Op::Dup || category == Op::Socket ||
            category == Op::Accept || category == Op::Connect ||
            (category == Op::Fcntl && (command == 1 || command == 26))) {
            if (category == Op::Close || category == Op::Connect)
                invalidate(fd, dst, fd == INT64_MIN);
            else
                invalidate(result, dst, result == INT64_MIN);
            raise(process.in_epoch);
            raise(process.out_epoch);
            if (s.net)
                raise(table[0].in_epoch);
        } else if (category == Op::ResetFd || category == Op::Pipe || s.exec || s.spawn ||
                   (s.open && result == INT64_MIN)) {
            invalidate(-1, dst, true);
            uncertain(process);
            if (s.exec) {
                char resolved[PATH_MAX];
                auto image = project_path(context, h, s.exe, s.dirfd, resolved);
                if (!image.empty())
                    edge(epoch(file_hash(image)), process);
            } else if (s.spawn && result > 0 && result <= UINT32_MAX) {
                edge(process, epoch(process_hash(result)));
            }
        } else if (s.mut) {
            char resolved[PATH_MAX];
            for (unsigned i = 0; i < s.np; ++i) {
                auto file = project_path(context, h, s.paths[i], s.dirfd, resolved);
                if (!file.empty())
                    edge(process, epoch(file_hash(file)));
                else
                    raise(table[0].in_epoch);
            }
        } else if (!s.c0 && (bool(s.rd) != bool(s.wr)) && result > 0 && binding.known) {
            auto& file = epoch(binding.file_hash);
            if (s.wr)
                edge(process, file);
            else
                edge(file, process);
        } else if (s.perm || s.net || category == Op::Chdir ||
                   (!s.c0 && (s.rd || s.wr)) || category == Op::Read || category == Op::Write) {
            uncertain(process);
        }
    }

    void merge(const H *h, unsigned key, int fd, Binding binding, bool write,
               Writer& dst) {
        auto& process = epoch(proc_hash);
        auto& file = epoch(binding.file_hash);
        auto& u = write ? process : file;
        auto& v = write ? file : process;
        const auto in = observe(u.in_epoch), out = observe(v.out_epoch);
        const auto unknown = observe(table[0].in_epoch);
        Run *same = nullptr, *free = nullptr, *old = &slots.front();
        for (auto& slot : active()) {
            if (slot.count && slot.fd == fd && slot.key == key) {
                same = &slot;
                break;
            }
            if (!slot.count)
                free = &slot;
            if (slot.age < old->age)
                old = &slot;
        }
        if (same) {
            auto& run = *same;
            const bool stale = run.in != in || run.out != out || run.unknown != unknown;
            if (!stale && run.count < config.max_members && h->ts > run.last_ts && run.len == h->len &&
                !memcmp(run.first.data() + offsetof(H, type),
                        reinterpret_cast<const unsigned char *>(h) + offsetof(H, type),
                        h->len - offsetof(H, type))) {
                unsigned char step[MaxStep];
                unsigned length = varint(h->ts - run.last_ts, step);
                length += varint(h->cpu, step + length);
                if (run.count > 1 || sizeof(H) + sizeof(run.count) + length < h->len) {
                    memcpy(run.steps.data() + run.tail, step, length);
                    run.tail += length;
                    ++run.count;
                    counts.cross_batch_merges += run.batch != batch;
                    run.last_ts = h->ts;
                    run.batch = batch;
                    run.age = order;
                    edge(u, v);
                    return;
                }
            }
            seal(run, dst, stale ? Seal::Epoch : Seal::Other);
        }
        auto& run = *(same ? same : free ? free : old);
        if (!same && !free)
            seal(run, dst, Seal::Eviction);
        run.in = in;
        run.out = out;
        run.unknown = unknown;
        run.last_ts = h->ts;
        run.batch = batch;
        run.age = order;
        run.count = 1;
        run.key = key;
        run.fd = fd;
        run.len = h->len;
        run.tail = 0;
        memcpy(run.first.data(), h, h->len);
        edge(u, v);
    }
};

namespace {
constinit ptcpr_lane live_lane{};
char live_path[PATH_MAX]{};
long live_mtime = 0;

void initialize(ptcpr_lane& lane, uint32_t tid, uint32_t tgid, int pkey) {
    lane.tid = tid;
    lane.tgid = tgid;
    lane.proc_hash = process_hash(tgid);
    lane.pkey = pkey;
}
}

size_t ptcpr_lane_bytes(void) { return sizeof(ptcpr_lane); }

ptcpr_lane *ptcpr_init(void *storage, uint32_t tid, uint32_t tgid) {
    auto *lane = new (storage) ptcpr_lane{};
    initialize(*lane, tid, tgid, -1);
    return lane;
}

void ptcpr_destroy(ptcpr_lane *lane) {
    lane->release_table();
    lane->~ptcpr_lane();
}

void ptcpr_use_epochs(ptcpr_lane *lane, void *table) {
    lane->table = static_cast<Epoch *>(table);
}

struct ptcpr_counts ptcpr_counts(const ptcpr_lane *lane) { return lane->counts; }

int ptcpr_apply_lua_config(ptcpr_lane *lane, const char *path, FILE *out) {
    if (!path || !*path)
        return EINVAL;
    EpochCprConfig next{};
    if (int error = load_config(path, next))
        return error;
    const auto& current = lane->config;
    const bool remap = !lane->table ||
        (current.epoch_file[0] && strcmp(current.epoch_file, next.epoch_file));
    Epoch *table = lane->table;
    if (remap) {
        table = static_cast<Epoch *>(ptcpr_map_epochs(next.epoch_file, lane->pkey));
        if (!table)
            return errno;
    }
    if (out && current.slots) {
        if (int error = ptcpr_finish(lane, out, 1)) {
            if (remap)
                munmap(table, PTCPR_EPOCH_BYTES);
            return error;
        }
    }
    if (remap) {
        lane->release_table();
        lane->table = table;
        lane->owned = true;
    }
    lane->config = next;
    lane->context.regions = {};
    // Drop cached FD labels so previously open FDs conservatively pass raw under new rules.
    lane->bindings = {};
    return 0;
}

int ptcpr_consume(ptcpr_lane *lane, const void *frame, size_t len, FILE *out) {
    const auto *h = static_cast<const H *>(frame);
    if (len < sizeof(H) || h->len != len)
        return EINVAL;
    const auto generic = h->type ? -1 : num(h, 0);
    unsigned key = h->type ? h->type : generic >= 0 && generic < 1024 ? 1024 + generic : MAXKEY;
    if (key >= MAXKEY)
        return EINVAL;
    auto& t = *lane;
    const auto& cfg = t.config;
    if (!t.table || !cfg.slots)
        return ENXIO;
    Writer dst{out};
    const auto& s = edge_schema[key];
    const auto result = num(h, s.res), fd = num(h, s.fd);
    const auto binding = t.fd_binding(fd);
    const bool protected_fd = cfg.enable_guard && binding.guarded;
    t.context.update(h, s, result, t.tid == t.tgid);
    if (cfg.enable_l1_noise) {
        if (s.op == Op::Noise && (result >= 0 || s.res < 0)) {
            ++t.counts.mode[0];
            ++t.counts.folded;
            t.noise.add(h, key, result, dst);
            return dst.failed ? EIO : 0;
        }
        t.noise.flush(dst);
        if (!protected_fd && t.context.elide(h, s, result, fd)) {
            ++t.counts.mode[0];
            ++t.counts.elided;
            return dst.failed ? EIO : 0;
        }
    }
    if (h->ts <= t.last_ts)
        for (auto& slot : t.active())
            t.seal(slot, dst);
    t.last_ts = h->ts;
    ++t.order;
    const bool guarded = protected_fd || (cfg.enable_guard && (s.perm || s.exec || sizearg(h, s.endpoint)));
    if (!s.c0 && (bool(s.rd) != bool(s.wr)) && result > 0 && binding.known &&
        !guarded && len <= cfg.max_frame) {
        ++t.counts.mode[1];
        t.merge(h, key, int(fd), binding, s.wr, dst);
    } else {
        ++t.counts.mode[2];
        if (s.open && result >= 0)
            t.open_control(h, s, result, dst, t.epoch(t.proc_hash));
        else
            t.control(h, s, result, fd, binding, dst);
        dst.native(h);
    }
    return dst.failed ? EIO : 0;
}

int ptcpr_finish(ptcpr_lane *lane, FILE *out, int last) {
    Writer dst{out};
    lane->noise.flush(dst);
    if (last)
        for (auto& slot : lane->active())
            lane->seal(slot, dst);
    ++lane->batch;
    return dst.failed || fflush(out) ? EIO : 0;
}

void ptcpr_live_init(uint32_t tid, uint32_t tgid, int pkey) {
    ptcpr_destroy(&live_lane);
    new (&live_lane) ptcpr_lane{};
    initialize(live_lane, tid, tgid, pkey);
    live_path[0] = 0;
    live_mtime = 0;
}

int ptcpr_live_sync_lua(const char *path, long mtime, FILE *out) {
    if (!path || !*path || !mtime)
        return EINVAL;
    const size_t size = strlen(path) + 1;
    if (size > sizeof(live_path))
        return EINVAL;
    if (mtime == live_mtime && !strcmp(path, live_path))
        return 0;
    if (int error = ptcpr_apply_lua_config(&live_lane, path, out))
        return error;
    memcpy(live_path, path, size);
    live_mtime = mtime;
    return 0;
}

int ptcpr_live_consume(const void *frame, size_t len, FILE *out) {
    return ptcpr_consume(&live_lane, frame, len, out);
}

int ptcpr_live_finish(FILE *out, int last) {
    return ptcpr_finish(&live_lane, out, last);
}
