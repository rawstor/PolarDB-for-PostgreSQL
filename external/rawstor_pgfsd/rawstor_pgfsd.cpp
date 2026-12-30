/*
 * Copyright (c) 2026, RawStor
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
#include "polar_vfs/polar_rawstor_proto.h"
#include "pgfs_caspaxos.hpp"

#include <rawstor/object.h>
#include <rawstor/rawio.h>
#include <rawstor/rawstor.h>
#include <rawstor/target.h>

#include <xxhash.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <deque>
#include <dirent.h>
#include <fcntl.h>
#include <functional>
#include <linux/futex.h>
#include <linux/memfd.h>
#include <map>
#include <memory>
#include <mutex>
#include <poll.h>
#include <random>
#include <shared_mutex>
#include <string>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#ifndef F_GET_SEALS
#define F_GET_SEALS 1034
#endif
#ifndef F_SEAL_SHRINK
#define F_SEAL_SHRINK 0x0002
#endif

namespace {

constexpr uint64_t kSuperMagic    = 0x5253504746533032ULL; /* "RSPGFS02" */
constexpr uint64_t kLeaseMagic    = 0x52534C4541534532ULL; /* "RSLEASE2" */
constexpr uint64_t kJBlkMagic     = 0x524A424C4B303032ULL; /* "RJBLK002" */
constexpr uint32_t kPageSize      = 4096;
constexpr uint64_t kLeaseOff      = kPageSize;
constexpr uint64_t kJournalOff    = 2ULL * kPageSize;
constexpr uint64_t kMetaChunkSize = 4ULL << 20;
constexpr uint64_t kMetaInitSize  = 64ULL << 20;
constexpr uint64_t kDataChunkSize    = 64ULL << 20;
constexpr uint64_t kGrowChunkMin     = 256ULL << 20;
constexpr uint64_t kGrowLowWatermark = 256ULL << 20;
constexpr int64_t  kGrowRetryDelayMs = 2000;
constexpr uint64_t kExtentUnit       = 65536ULL;
constexpr uint64_t kWalExtentSize = 16ULL << 20;
constexpr uint64_t kLogIdxExtSize = 4ULL << 20;
constexpr unsigned int kMaxWorkers    = 32;
constexpr unsigned int kMetaDirtySlot = kMaxWorkers;
constexpr uint64_t kDirtyMetaBit      = 1ULL << kMetaDirtySlot;

enum JournalOp : uint16_t {
    JOP_MKDIR = 1, JOP_CREATE = 2, JOP_SET_SIZE = 3, JOP_RENAME = 4,
    JOP_UNLINK = 5, JOP_RMDIR = 6, JOP_CHMOD = 7, JOP_FENCE = 8,
    JOP_EXTENT_ADD = 9, JOP_EXTENT_TRUNC = 10, JOP_DATA_RESIZE = 11,
    JOP_EXTENT_RECLAIM = 12,
};

struct __attribute__((packed)) Superblock {
    uint64_t magic;
    uint32_t version;
    uint32_t extent_unit;
    char     disk_name[128];
    char     data_uuid[40];
    uint64_t checksum;
};

constexpr uint32_t kMaxUnfencedOwners = 32;

struct __attribute__((packed)) LeaseOwner {
    uint64_t epoch;
    uint64_t owner_id;
};

struct __attribute__((packed)) LeaseBlock {
    uint64_t magic;
    uint64_t epoch;
    uint64_t owner_id;
    uint64_t lease_ms;
    int64_t  timestamp_ms;
    uint64_t min_journal_blks;
    uint64_t min_seqno;
    uint32_t unfenced_count;
    uint32_t reserved;
    LeaseOwner unfenced[kMaxUnfencedOwners];
    uint64_t checksum;
};
static_assert(sizeof(LeaseBlock) <= kPageSize, "LeaseBlock must fit in one page");

struct __attribute__((packed)) JournalBlockHeader {
    uint64_t magic;
    uint64_t block_idx;
    uint64_t gen;
    uint32_t used_bytes;
    uint32_t reserved;
    uint64_t checksum;
};

struct __attribute__((packed)) JournalRecHeader {
    uint64_t seqno;
    uint16_t op;
    uint16_t flags;
    uint32_t payload_len;
};

uint64_t align_up(uint64_t v, uint64_t a) { return (v + a - 1) & ~(a - 1); }
uint64_t align_down(uint64_t v, uint64_t a) { return v & ~(a - 1); }
int64_t now_mono_ns() {
    using namespace std::chrono;
    return duration_cast<nanoseconds>(steady_clock::now().time_since_epoch()).count();
}
int64_t now_mono_ms() { return now_mono_ns() / 1000000LL; }
int64_t now_wall_ms() {
    using namespace std::chrono;
    return duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
}

std::string deterministic_uuid(const std::string& key) {
    XXH128_hash_t h = XXH3_128bits(key.data(), key.size());
    uint8_t b[16];
    memcpy(b, &h.low64, 8);
    memcpy(b + 8, &h.high64, 8);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    char buf[37];
    snprintf(buf, sizeof(buf),
             "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
             b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
             b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
    return buf;
}

uint64_t random_u64() {
    static thread_local std::mt19937_64 rng(std::random_device{}() ^ (uint64_t)getpid() ^ (uint64_t)now_mono_ns());
    return rng() | 1ULL;
}

std::string normalize_path(const std::string& raw) {
    std::vector<std::string> parts;
    for (size_t i = 0; i < raw.size(); ) {
        while (i < raw.size() && raw[i] == '/') ++i;
        size_t j = i;
        while (j < raw.size() && raw[j] != '/') ++j;
        if (j > i) {
            std::string seg = raw.substr(i, j - i);
            if (seg == "..") { if (!parts.empty()) parts.pop_back(); }
            else if (seg != ".") parts.push_back(std::move(seg));
        }
        i = j;
    }
    if (parts.empty()) return "/";
    std::string out;
    for (const auto& s : parts) { out.push_back('/'); out += s; }
    return out;
}

std::string parent_of(const std::string& p) {
    auto pos = p.find_last_of('/');
    return (p == "/" || pos == std::string::npos || pos == 0) ? "/" : p.substr(0, pos);
}

struct Extent { uint64_t logical_off, phys_off, len; };
struct IoSeg  { size_t buf_off; uint64_t phys_off; size_t len; };

struct Inode {
    uint64_t ino = 0;
    bool is_dir = false, is_wal = false, is_logindex = false, unlinked = false, reclaimed = false, tail_needs_zero = false;
    uint32_t mode = 0600;
    int64_t mtime_sec = 0;
    uint64_t logical_size = 0;
    uint64_t extent_gen = 0;
    int open_fds = 0;
    std::vector<Extent> extents;
    std::atomic<uint64_t> dirty_mask{0};
    std::array<std::atomic<uint64_t>, kMaxWorkers + 1> dirty_seq{};

    Inode() {
        for (auto& s : dirty_seq) s.store(0, std::memory_order_relaxed);
    }

    uint64_t mapped_bytes() const {
        uint64_t s = 0;
        for (const auto& e : extents) s += e.len;
        return s;
    }
};

struct OpenFd {
    uint64_t ino = 0;
    int flags = 0;
    int64_t cursor = 0;
    uint64_t conn_id = 0;

    bool readable() const { return (flags & O_ACCMODE) != O_WRONLY; }
    bool writable() const { return (flags & O_ACCMODE) != O_RDONLY; }
};
struct DeferredFree { uint64_t phys_off, len, required_seqno; int64_t due_mono_ms; bool reclaim_logged = false; };
enum class ReplayMode { None, StartupFull, LiveIncremental };

struct SyncRes { bool done = false; ssize_t result = 0; size_t bytes = 0; int error = 0; };
int sync_cb_status(ssize_t res, void* d) {
    auto* r = static_cast<SyncRes*>(d);
    r->result = res; r->error = (res < 0) ? (int)(-res) : 0; r->done = true;
    return 0;
}
int sync_cb_io(size_t res, int err, void* d) {
    auto* r = static_cast<SyncRes*>(d);
    r->bytes = res; r->error = err; r->done = true;
    return 0;
}

struct Config {
    std::string mds_uri = "mds://127.0.0.1:7776";
    bool mds_explicit = false;
    std::string direct_osts_csv;
    std::vector<std::string> direct_osts;
    std::vector<std::string> direct_ost_ids;
    std::string write_manifest_path;
    uint64_t host_id = 0;
    std::string paxos_bind;
    std::vector<std::string> paxos_peers;
    std::string paxos_state_path;
    std::string paxos_ca, paxos_cert, paxos_key;
    std::string sock_path = PGFS_DEFAULT_SOCK;
    std::string default_disk = "pg1";
    std::string fence_cmd;
    unsigned int width = 1, workers = 8;
    uint64_t data_init_mb = 512, lease_ms = 1000, spin_us = 40, reclaim_delay_ms = 60000;
    bool insecure = true;
    bool allow_unsafe_timed_takeover = false;
};

static void sleep_monotonic_ms(uint64_t ms) {
    struct timespec target {};
    clock_gettime(CLOCK_MONOTONIC, &target);
    target.tv_sec += static_cast<time_t>(ms / 1000ULL);
    target.tv_nsec += static_cast<long>((ms % 1000ULL) * 1000000ULL);
    if (target.tv_nsec >= 1000000000L) {
        target.tv_sec += 1;
        target.tv_nsec -= 1000000000L;
    }
    while (clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &target, nullptr) == EINTR) {
    }
}

static bool parse_strict_u64(const char* s, uint64_t& out) {
    if (!s || s[0] < '0' || s[0] > '9') return false;
    errno = 0;
    char* end = nullptr;
    unsigned long long v = strtoull(s, &end, 10);
    if (errno != 0 || end == nullptr || *end != '\0') return false;
    out = static_cast<uint64_t>(v);
    return true;
}

std::vector<std::string> split_csv(const std::string& s) {
    std::vector<std::string> out;
    size_t pos = 0;
    while (pos < s.size()) {
        size_t comma = s.find(',', pos);
        if (comma == std::string::npos) comma = s.size();
        if (comma == pos || comma + 1 == s.size()) return {};
        auto item = s.substr(pos, comma - pos);
        if (item.find_first_of(" \t\r\n") != std::string::npos) return {};
        out.push_back(std::move(item));
        pos = comma + 1;
    }
    return out;
}

struct OpStats {
    std::atomic<uint64_t> pread_cnt{0}, pread_ns{0}, pwrite_cnt{0}, pwrite_ns{0};
    std::atomic<uint64_t> pwrite_sync_cnt{0}, pwrite_sync_ns{0}, fsync_cnt{0}, fsync_ns{0};
    std::atomic<uint64_t> meta_fwd_cnt{0}, fast_stat_cnt{0};

    void dump() const {
        auto avg = [](uint64_t ns, uint64_t c) { return c ? (double)ns / (double)c / 1000.0 : 0.0; };
        fprintf(stderr,
                "[rawstor-pgfsd] v3 stats: pread=%llu(%.1fus) pwrite=%llu(%.1fus) "
                "pwrite_dsync=%llu(%.1fus) fsync=%llu(%.1fus) fast_meta=%llu meta_fwd=%llu\n",
                (unsigned long long)pread_cnt.load(), avg(pread_ns, pread_cnt),
                (unsigned long long)pwrite_cnt.load(), avg(pwrite_ns, pwrite_cnt),
                (unsigned long long)pwrite_sync_cnt.load(), avg(pwrite_sync_ns, pwrite_sync_cnt),
                (unsigned long long)fsync_cnt.load(), avg(fsync_ns, fsync_cnt),
                (unsigned long long)fast_stat_cnt.load(), (unsigned long long)meta_fwd_cnt.load());
    }
};

class PgfsDaemon;
class DataWorker;

struct ShmClient {
    uint64_t conn_id = 0;
    int shm_fd = -1;
    PgfsShmSlot* slot = nullptr;
    DataWorker* worker = nullptr;
    bool inflight = false, detaching = false;
    int64_t req_start_ns = 0;
};

struct ClientConn {
    int fd = -1;
    uint64_t conn_id = 0;
    bool closed = false, read_armed = false, write_armed = false, handling = false, deferred = false;
    ShmClient* shm = nullptr;
    std::vector<uint8_t> in_buf, payload, out, write_buf;
    size_t in_pos = 0, write_pos = 0;
    PgfsReqHeader req {};
    PgfsRespHeader resp {};
    std::string path1, path2;
};

struct MetaTask {
    enum Kind { FULL_RPC = 1, META_SYNC_ONLY = 2, PREPARE_WRITE = 3, RO_REFRESH_ONLY = 4 };
    Kind kind = FULL_RPC;
    DataWorker* worker = nullptr;
    ShmClient* sc = nullptr;
    uint64_t conn_id = 0;
    uint64_t ino_id = 0;
    PgfsReqHeader req {};
    std::string path1, path2;
    bool do_sync = false;
    int err = 0;
    int64_t ret = 0;
    std::vector<uint8_t> out;
    std::vector<IoSeg> segs;
    std::function<void(MetaTask*)> on_done;
};

int g_stop_efd = -1;
void sig_handler(int) {
    if (g_stop_efd >= 0) { uint64_t one = 1; ssize_t r = write(g_stop_efd, &one, sizeof(one)); (void)r; }
}

void fill_stat(const Inode* ino, PgfsStat& st) {
    memset(&st, 0, sizeof(st));
    st.st_ino = ino->ino;
    st.st_size = ino->is_dir ? 4096 : ino->logical_size;
    st.st_blocks = (st.st_size + 511) / 512;
    st.st_mtime_sec = ino->mtime_sec;
    st.st_mode = ino->mode;
    st.st_nlink = ino->is_dir ? 2 : 1;
    st.st_blksize = 8192;
}

void map_range_to_segs(const Inode* ino, uint64_t off, size_t len, std::vector<IoSeg>& segs) {
    segs.clear();
    uint64_t cur = off, end = off + len;
    size_t boff = 0;
    auto it = std::lower_bound(ino->extents.begin(), ino->extents.end(), cur,
                               [](const Extent& e, uint64_t c) { return e.logical_off + e.len <= c; });
    while (cur < end) {
        if (it != ino->extents.end() && it->logical_off <= cur) {
            uint64_t e_end = it->logical_off + it->len;
            uint64_t take = std::min(end, e_end) - cur;
            segs.push_back({ boff, it->phys_off + (cur - it->logical_off), (size_t)take });
            cur += take; boff += (size_t)take;
            if (cur >= e_end) ++it;
        } else {
            uint64_t take = std::min(end, it != ino->extents.end() ? it->logical_off : end) - cur;
            segs.push_back({ boff, UINT64_MAX, (size_t)take });
            cur += take; boff += (size_t)take;
        }
    }
}

int create_io_queue(RawIOQueue** q) {
    int rc = rawio_queue_create(512, q);
    if (rc == -ENOMEM) rc = rawio_queue_create(256, q);
    return rc;
}

// ============================================================================
// DataWorker: independent io_uring thread + own RawstorObject* data_obj
// ============================================================================
enum class Barrier { Drain, Flush, Close };

class DataWorker {
public:
    DataWorker(int id, PgfsDaemon* daemon) : id_(id), daemon_(daemon) {}

    bool init() {
        wakeup_efd_ = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        if (wakeup_efd_ < 0) { perror("worker eventfd"); return false; }
        return true;
    }
    int wakeup_efd() const { return wakeup_efd_; }
    bool start() {
        {
            std::lock_guard<std::mutex> lk(start_mu_);
            start_done_ = false;
            start_ok_ = false;
        }
        thr_ = std::thread([this] { run(); });
        std::unique_lock<std::mutex> lk(start_mu_);
        start_cv_.wait(lk, [this] { return start_done_; });
        if (!start_ok_) {
            if (thr_.joinable()) thr_.join();
            return false;
        }
        return true;
    }

    void stop_and_join() {
        stop_.store(true, std::memory_order_release);
        kick();
        if (thr_.joinable()) thr_.join();
        if (wakeup_efd_ >= 0) { close(wakeup_efd_); wakeup_efd_ = -1; }
    }

    void kick() {
        if (wakeup_efd_ >= 0) { uint64_t one = 1; ssize_t r = write(wakeup_efd_, &one, sizeof(one)); (void)r; }
    }

    void attach_client(ShmClient* sc) {
        { std::lock_guard<std::mutex> lk(mu_); pending_attach_.push_back(sc); }
        kick();
    }

    void detach_client_async(ShmClient* sc, std::atomic<bool>* done_flag) {
        { std::lock_guard<std::mutex> lk(mu_); pending_detach_.push_back({ sc, done_flag }); }
        kick();
    }

    void barrier_async(std::atomic<int>* done_flag, std::atomic<int>* remaining, Barrier action) {
        { std::lock_guard<std::mutex> lk(mu_); pending_barriers_.push_back({ done_flag, remaining, action }); }
        kick();
    }

    bool has_unflushed_writes() const {
        return close_error_atomic_.load(std::memory_order_acquire) != 0 ||
               dirty_write_seq_.load(std::memory_order_acquire) !=
               flushed_write_seq_.load(std::memory_order_acquire);
    }
    uint64_t flushed_write_seq() const { return flushed_write_seq_.load(std::memory_order_acquire); }
    int close_error() const { return close_error_atomic_.load(std::memory_order_acquire); }

    void post_meta_done(MetaTask* task) {
        { std::lock_guard<std::mutex> lk(mu_); meta_done_.push_back(task); }
        kick();
    }

private:
    struct DetachReq  { ShmClient* sc; std::atomic<bool>* done; };
    struct BarrierReq { std::atomic<int>* result; std::atomic<int>* remaining; Barrier action; };

    void run();
    void arm_wakeup();
    static int wakeup_cb(ssize_t, void* data);
    int close_data_obj_sync();
    int flush_data_obj_sync();
    int close_error_ = 0;
    int ensure_data_obj(uint64_t need_end = 0);
    int check_writable(bool check_lease) const;
    void finish_shm(ShmClient* sc, int err, int64_t ret, uint32_t out_len = 0);
    void dispatch_shm_req(ShmClient* sc);
    void try_shm_read(ShmClient* sc, const PgfsReqHeader& req, bool allow_ro_refresh);
    void start_shm_read_segs(ShmClient* sc, int fd, bool is_seq, uint64_t ino_id, uint64_t pre_extent_gen,
                             size_t to_read, const std::vector<IoSeg>& segs);
    void start_shm_write_segs(ShmClient* sc, int fd, uint64_t ino_id, bool is_seq, int64_t new_end, size_t wlen,
                              bool do_sync, bool wait_meta_sync, const std::vector<IoSeg>& segs);

    int id_;
    PgfsDaemon* daemon_;
    std::thread thr_;
    RawIOQueue* queue_ = nullptr;
    int wakeup_efd_ = -1;
    bool wakeup_armed_ = false;
    std::atomic<bool> stop_{false};

    RawstorObject* data_obj_ = nullptr;
    uint64_t local_data_gen_ = 0;
    uint64_t local_data_size_ = 0;
    int inflight_ = 0;
    int inflight_writes_ = 0;
    std::atomic<uint64_t> dirty_write_seq_{0};
    std::atomic<uint64_t> flushed_write_seq_{0};
    std::atomic<int> close_error_atomic_{0};
    int64_t last_active_ns_ = 0;

    std::mutex start_mu_;
    std::condition_variable start_cv_;
    bool start_done_ = false;
    bool start_ok_ = false;

    std::mutex mu_;
    std::deque<ShmClient*> pending_attach_;
    std::deque<DetachReq> pending_detach_;
    std::deque<BarrierReq> pending_barriers_;
    std::deque<MetaTask*> meta_done_;
    std::vector<ShmClient*> clients_;
    std::vector<DetachReq> waiting_detach_;
};

// ============================================================================
// PgfsDaemon: Meta/Control owner + namespace + lease + DataWorker manager
// ============================================================================
class PgfsDaemon {
public:
    explicit PgfsDaemon(Config cfg) : cfg_(std::move(cfg)) {}

    ~PgfsDaemon() {
        stop_paxos_threads();
        for (auto& w : workers_) w->stop_and_join();
        workers_.clear();
        close_storage_objects();
        if (queue_) { rawio_queue_delete(queue_); queue_ = nullptr; }
        if (stop_efd_ >= 0) { close(stop_efd_); stop_efd_ = -1; g_stop_efd = -1; }
        if (meta_efd_ >= 0) { close(meta_efd_); meta_efd_ = -1; }
        if (rawstor_inited_) { rawstor_terminate(); rawstor_inited_ = false; }
    }

    bool init(int listen_fd) {
        listen_fd_ = listen_fd;
        RawstorOpts opts {};
        opts.insecure = cfg_.insecure ? 1 : 0;
        if (cfg_.lease_ms > 0) {
            // Bound per-I/O retry & TCP stall time below the lease window so
            // stale writes cannot linger indefinitely across a primary takeover.
            opts.io_attempts = 1;
            opts.tcp_user_timeout = (unsigned int)std::min<uint64_t>(cfg_.lease_ms, 60000ULL);
            opts.so_sndtimeo = (unsigned int)std::min<uint64_t>(cfg_.lease_ms, 60000ULL);
            opts.so_rcvtimeo = (unsigned int)std::min<uint64_t>(cfg_.lease_ms, 60000ULL);
        }
        if (int rc = rawstor_initialize(&opts); rc != 0) {
            fprintf(stderr, "rawstor_initialize failed: %d (%s)\n", rc, strerror(rc < 0 ? -rc : rc));
            return false;
        }
        rawstor_inited_ = true;
        if (int rc = create_io_queue(&queue_); rc != 0) {
            fprintf(stderr, "rawio_queue_create failed: %d (%s)\n", rc, strerror(rc < 0 ? -rc : rc));
            return false;
        }
        stop_efd_ = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        meta_efd_ = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        if (stop_efd_ < 0 || meta_efd_ < 0) { perror("eventfd"); return false; }
        g_stop_efd = stop_efd_;

        if (!cfg_.paxos_peers.empty()) {
            auto tls = pgfs::detail::make_context(cfg_.paxos_ca, cfg_.paxos_cert,
                                                   cfg_.paxos_key, cfg_.host_id);
            if (!tls) {
                fprintf(stderr, "Cannot load CASPaxos mTLS identity for pgfs-%llu\n",
                        (unsigned long long)cfg_.host_id);
                return false;
            }
            paxos_server_ = std::make_unique<pgfs::CasPaxosAcceptorServer>(
                cfg_.paxos_bind, cfg_.paxos_state_path, tls, cfg_.paxos_peers);
            if (!paxos_server_->start()) return false;
            paxos_coord_ = std::make_unique<pgfs::CasPaxosCoordinator>(
                cfg_.host_id, cfg_.paxos_peers, tls);
            if (!paxos_coord_->resolved()) return false;
        }

        unsigned int nw = std::max(1U, std::min(cfg_.workers, kMaxWorkers));
        for (unsigned int i = 0; i < nw; ++i) {
            auto w = std::make_unique<DataWorker>((int)i, this);
            if (!w->init()) return false;
            workers_.push_back(std::move(w));
        }
        for (auto& w : workers_) {
            if (!w->start()) {
                for (auto& sw : workers_) sw->stop_and_join();
                workers_.clear();
                return false;
            }
        }
        if (paxos_coord_) {
            paxos_renew_thr_ = std::thread([this] { paxos_renew_loop(); });
        }
        return true;
    }

    const Config& cfg() const { return cfg_; }
    OpStats& stats() { return stats_; }
    std::shared_mutex& ns_mu() { return ns_mu_; }
    bool is_mounted() const { return mounted_atomic_.load(std::memory_order_acquire); }
    bool is_remounting() const { return remounting_atomic_.load(std::memory_order_acquire); }
    bool is_writable() const { return writable_atomic_.load(std::memory_order_acquire); }
    bool is_fenced() const {
        return fenced_atomic_.load(std::memory_order_acquire) ||
               paxos_fenced_atomic_.load(std::memory_order_acquire);
    }
    bool is_write_lease_valid(int64_t now) const {
        if (is_fenced() || !is_writable() || !is_mounted()) return false;
        if (cfg_.lease_ms == 0) return true;
        // Stop admission early. Only the external hook can isolate accepted I/O.
        const int64_t margin_ms = paxos_coord_ ? std::min<int64_t>(200, (int64_t)cfg_.lease_ms / 4) : 0;
        if (now + margin_ms >= lease_valid_until_atomic_.load(std::memory_order_acquire)) {
            return false;
        }
        if (paxos_coord_) {
            int64_t paxos_until = paxos_lease_until_ms_.load(std::memory_order_acquire);
            if (paxos_until <= 0 || now + margin_ms >= paxos_until) return false;
        }
        return true;
    }
    uint64_t data_gen() const { return data_gen_.load(std::memory_order_acquire); }
    uint64_t data_alloc_size() const { return data_alloc_size_atomic_.load(std::memory_order_acquire); }
    int64_t lease_valid_until_ms() const { return lease_valid_until_atomic_.load(std::memory_order_acquire); }
    bool meta_needs_sync() const { return meta_needs_sync_atomic_.load(std::memory_order_acquire); }

    std::string data_target_uri() const {
        std::shared_lock<std::shared_mutex> lk(ns_mu_);
        return target_uri(data_uuid_);
    }

    uint64_t instance_id() const { return instance_id_; }
    OpenFd* find_fd_shared(int fd, uint64_t req_instance_id) {
        if (req_instance_id != instance_id_) return nullptr;
        auto it = fds_.find(fd);
        return it != fds_.end() ? &it->second : nullptr;
    }
    Inode* find_inode_shared(uint64_t ino) {
        auto it = inodes_.find(ino);
        return it != inodes_.end() ? it->second.get() : nullptr;
    }
    Inode* find_path_shared(const std::string& path) {
        auto it = path_to_ino_.find(path);
        return it != path_to_ino_.end() ? find_inode_shared(it->second) : nullptr;
    }

    uint64_t compute_inode_flush_mask_shared(const Inode* ino) const {
        uint64_t mask = ino->dirty_mask.load(std::memory_order_acquire);
        if (mask == 0) return 0;
        uint64_t need = 0;
        uint64_t m = mask & ~kDirtyMetaBit;
        while (m) {
            unsigned int idx = (unsigned int)__builtin_ctzll(m);
            m &= (m - 1);
            if (idx >= workers_.size()) continue;
            uint64_t dseq = ino->dirty_seq[idx].load(std::memory_order_acquire);
            if (workers_[idx]->close_error() != 0 || workers_[idx]->flushed_write_seq() < dseq)
                need |= (1ULL << idx);
        }
        if (mask & kDirtyMetaBit) {
            uint64_t dseq = ino->dirty_seq[kMetaDirtySlot].load(std::memory_order_acquire);
            if (meta_flushed_write_seq_.load(std::memory_order_acquire) < dseq)
                need |= kDirtyMetaBit;
        }
        return need;
    }

    void wake_meta() {
        if (meta_efd_ >= 0) {
            uint64_t one = 1;
            ssize_t r = write(meta_efd_, &one, sizeof(one));
            (void)r;
        }
    }

    void submit_meta_task(MetaTask* task) {
        stats_.meta_fwd_cnt.fetch_add(1, std::memory_order_relaxed);
        { std::lock_guard<std::mutex> lk(meta_q_mu_); meta_q_.push_back(task); }
        wake_meta();
    }

    void run_loop() {
        arm_stop_poll();
        arm_accept_poll();
        arm_meta_q_poll();

        while (!stop_) {
            drain_grow_waiters();
            drain_meta_tasks();
            drain_deferred_conns();
            if (in_sync_slowpath_ == 0 && discard_inflight_ == 0) reap_retiring_data_objs(false);
            if (mounted_ && writable_ && !fenced_) {
                maybe_kick_lease_check(now_mono_ms());
                if (!fenced_) {
                    maybe_kick_pregrow();
                    reap_deferred_frees();
                    if (!dirty_pages_.empty() && !meta_flush_inflight_) maybe_start_meta_flush();
                }
            }
            if (!deferred_read_conns_.empty() || has_pending_meta_tasks() || has_ready_grow_waiters()) continue;
            rawio_wait_timeout(queue_, 50);
        }

        if (listen_fd_ >= 0) { close(listen_fd_); listen_fd_ = -1; }
        for (auto* c : all_conns_) {
            if (c->shm) {
                ShmClient* sc = c->shm;
                c->shm = nullptr;
                __atomic_store_n(&sc->slot->state, PGFS_SHM_DEAD, __ATOMIC_SEQ_CST);
                syscall(SYS_futex, &sc->slot->state, FUTEX_WAKE, 1, NULL, NULL, 0);
                detach_shm_client_pumped(sc);
                munmap(sc->slot, sizeof(PgfsShmSlot));
                close(sc->shm_fd);
                delete sc;
            }
            if (c->fd >= 0) { close(c->fd); c->fd = -1; }
            c->closed = true;
        }
        if (mounted_) close_workers_sync();
        for (auto& w : workers_) w->stop_and_join();
        workers_.clear();

        drain_all_inflight();
        if (mounted_) {
            flush_and_release_writable_mount("shutdown");
        }
        stop_paxos_threads();
        close_storage_objects();
        if (queue_) { rawio_queue_delete(queue_); queue_ = nullptr; }
        if (stop_efd_ >= 0) { close(stop_efd_); stop_efd_ = -1; g_stop_efd = -1; }
        if (meta_efd_ >= 0) { close(meta_efd_); meta_efd_ = -1; }
        for (auto* c : all_conns_) delete c;
        all_conns_.clear();
        stats_.dump();
        if (rawstor_inited_) { rawstor_terminate(); rawstor_inited_ = false; }
    }

private:
    void wake_meta_loop() {
        if (meta_efd_ >= 0) {
            uint64_t one = 1;
            ssize_t r = write(meta_efd_, &one, sizeof(one));
            (void)r;
        }
    }

    void stop_paxos_threads() {
        {
            std::lock_guard<std::mutex> lk(paxos_state_mu_);
            paxos_stop_.store(true, std::memory_order_release);
        }
        paxos_cv_.notify_all();
        if (paxos_renew_thr_.joinable()) paxos_renew_thr_.join();
        if (paxos_server_) paxos_server_->stop();
    }

    void set_paxos_epoch_state(uint64_t epoch, int64_t lease_until_ms, bool clear_fenced) {
        {
            std::lock_guard<std::mutex> lk(paxos_state_mu_);
            ++paxos_mount_gen_;
            paxos_active_epoch_.store(epoch, std::memory_order_release);
            paxos_lease_until_ms_.store(lease_until_ms, std::memory_order_release);
            if (clear_fenced) {
                paxos_fenced_atomic_.store(false, std::memory_order_release);
            }
        }
        paxos_cv_.notify_all();
    }

    std::string target_uri(const std::string& uuid) const {
        if (!cfg_.direct_osts.empty()) {
            std::string out;
            for (size_t i = 0; i < cfg_.direct_osts.size(); ++i) {
                if (i > 0) out.push_back(',');
                const std::string& base = cfg_.direct_osts[i];
                out += (!base.empty() && base.back() == '/') ? (base + uuid) : (base + "/" + uuid);
            }
            return out;
        }
        return (!cfg_.mds_uri.empty() && cfg_.mds_uri.back() == '/')
                   ? (cfg_.mds_uri + uuid) : (cfg_.mds_uri + "/" + uuid);
    }

    int write_system_manifest_if_configured() const {
        if (cfg_.write_manifest_path.empty() || cfg_.direct_osts.empty()) return 0;
        if (cfg_.direct_ost_ids.size() != cfg_.direct_osts.size()) {
            fprintf(stderr, "[rawstor-pgfsd] manifest requires --ost-ids count (%zu) == --direct count (%zu)\n",
                    cfg_.direct_ost_ids.size(), cfg_.direct_osts.size());
            return EINVAL;
        }
        std::string tmp = cfg_.write_manifest_path + ".tmp.XXXXXX";
        int fd = mkostemp(tmp.data(), O_CLOEXEC);
        if (fd < 0) {
            int err = errno;
            perror("write manifest");
            return err ? err : EIO;
        }
        (void)fchmod(fd, 0600);
        FILE* f = fdopen(fd, "w");
        if (!f) {
            int err = errno;
            close(fd);
            unlink(tmp.c_str());
            perror("write manifest fdopen");
            return err ? err : EIO;
        }
        fprintf(f, "meta_uuid=%s\n", meta_uuid_.c_str());
        fprintf(f, "meta_size=%llu\n", (unsigned long long)meta_alloc_size_);
        fprintf(f, "data_uuid=%s\n", data_uuid_.c_str());
        fprintf(f, "data_size=%llu\n", (unsigned long long)data_alloc_size_);
        for (size_t i = 0; i < cfg_.direct_osts.size(); ++i) {
            fprintf(f, "ost=%s %s\n", cfg_.direct_ost_ids[i].c_str(), cfg_.direct_osts[i].c_str());
        }
        bool ok = (fflush(f) == 0) && (ferror(f) == 0) && (fsync(fileno(f)) == 0);
        int saved_err = ok ? 0 : (errno ? errno : EIO);
        if (fclose(f) != 0 && ok) { ok = false; saved_err = errno ? errno : EIO; }
        if (!ok || rename(tmp.c_str(), cfg_.write_manifest_path.c_str()) != 0) {
            if (ok) saved_err = errno ? errno : EIO;
            unlink(tmp.c_str());
            fprintf(stderr, "[rawstor-pgfsd] write manifest %s failed: %s\n",
                    cfg_.write_manifest_path.c_str(), strerror(saved_err));
            return saved_err;
        }
        size_t slash = cfg_.write_manifest_path.rfind('/');
        std::string dir = (slash == std::string::npos)
                              ? "."
                              : (slash == 0 ? "/" : cfg_.write_manifest_path.substr(0, slash));
        int dfd = open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dfd < 0) {
            int err = errno ? errno : EIO;
            perror("write manifest open dir");
            return err;
        }
        bool dir_ok = (fsync(dfd) == 0);
        int derr = dir_ok ? 0 : (errno ? errno : EIO);
        close(dfd);
        if (!dir_ok) {
            fprintf(stderr, "[rawstor-pgfsd] write manifest dir fsync failed: %s\n", strerror(derr));
            return derr;
        }
        fprintf(stderr, "[rawstor-pgfsd] wrote system manifest %s (meta=%s data=%s)\n",
                cfg_.write_manifest_path.c_str(), meta_uuid_.c_str(), data_uuid_.c_str());
        return 0;
    }

    void paxos_renew_loop() {
        uint64_t next_wait_ms = std::max<uint64_t>(50, cfg_.lease_ms / 3);
        while (true) {
            uint64_t gen = 0, ep = 0;
            {
                std::unique_lock<std::mutex> lk(paxos_state_mu_);
                paxos_cv_.wait_for(lk, std::chrono::milliseconds(next_wait_ms), [this] {
                    return paxos_stop_.load(std::memory_order_acquire);
                });
                if (paxos_stop_.load(std::memory_order_acquire)) break;
                if (cfg_.lease_ms == 0 ||
                    !mounted_atomic_.load(std::memory_order_acquire) ||
                    !writable_atomic_.load(std::memory_order_acquire) ||
                    fenced_atomic_.load(std::memory_order_acquire) ||
                    paxos_fenced_atomic_.load(std::memory_order_acquire)) {
                    next_wait_ms = std::max<uint64_t>(50, cfg_.lease_ms / 3);
                    continue;
                }
                gen = paxos_mount_gen_;
                ep = paxos_active_epoch_.load(std::memory_order_acquire);
            }
            if (ep == 0) continue;

            int64_t t_start = now_mono_ms();
            pgfs::PolarClusterState st {};
            int rc = paxos_coord_->renew_lease(ep, st);

            bool should_wake_meta = false;
            {
                std::lock_guard<std::mutex> lk(paxos_state_mu_);
                if (paxos_stop_.load(std::memory_order_acquire)) break;
                // Ignore stale result if a remount / umount / self-fence changed
                // the active epoch or mount generation while renew_lease ran.
                if (paxos_mount_gen_ != gen ||
                    paxos_active_epoch_.load(std::memory_order_acquire) != ep ||
                    fenced_atomic_.load(std::memory_order_acquire)) {
                    next_wait_ms = std::max<uint64_t>(50, cfg_.lease_ms / 3);
                    continue;
                }
                if (rc == 0) {
                    extend_paxos_deadline_locked(t_start + (int64_t)cfg_.lease_ms);
                    next_wait_ms = std::max<uint64_t>(50, cfg_.lease_ms / 3);
                } else if (rc == ESTALE) {
                    fprintf(stderr, "[rawstor-pgfsd] CASPaxos renew_lease ESTALE (my_epoch=%llu cluster_epoch=%llu owner=%llu)\n",
                            (unsigned long long)ep, (unsigned long long)st.epoch,
                            (unsigned long long)st.primary_hostid);
                    paxos_fenced_atomic_.store(true, std::memory_order_release);
                    paxos_lease_until_ms_.store(0, std::memory_order_release);
                    should_wake_meta = true;
                } else {
                    int64_t until = paxos_lease_until_ms_.load(std::memory_order_acquire);
                    if (until <= 0 || now_mono_ms() >= until) {
                        fprintf(stderr, "[rawstor-pgfsd] CASPaxos lease EXPIRED (err=%d my_epoch=%llu)\n",
                                rc, (unsigned long long)ep);
                        paxos_fenced_atomic_.store(true, std::memory_order_release);
                        paxos_lease_until_ms_.store(0, std::memory_order_release);
                        should_wake_meta = true;
                    } else {
                        // Retry quickly on transient failure before lease expires.
                        next_wait_ms = 50;
                    }
                }
            }
            if (should_wake_meta) {
                wake_meta_loop();
            }
        }
    }

    void update_meta_sync_flag() {
        meta_needs_sync_atomic_.store(!dirty_pages_.empty() || !inflight_dirty_pages_.empty() ||
                                      meta_unsynced_ || meta_flush_inflight_,
                                      std::memory_order_release);
    }

    void detach_shm_client_pumped(ShmClient* sc) {
        std::atomic<bool> done{false};
        sc->worker->detach_client_async(sc, &done);
        while (!done.load(std::memory_order_acquire)) {
            drain_meta_tasks();
            if (!dirty_pages_.empty() && !meta_flush_inflight_ && mounted_ && writable_ && !fenced_)
                maybe_start_meta_flush();
            rawio_wait_timeout(queue_, 1);
        }
    }

    int barrier_workers_sync(Barrier action, uint64_t worker_mask = ~0ULL) {
        // Each handle owns its dirty chunks. Run the operation on its queue
        // and wait for every result, even after the first failure.
        in_sync_slowpath_++;
        std::vector<std::atomic<int>> results(workers_.size());
        std::atomic<int> remaining{0};
        int dispatched = 0;
        for (size_t i = 0; i < workers_.size(); ++i) {
            if (action == Barrier::Flush &&
                ((worker_mask & (1ULL << i)) == 0 || !workers_[i]->has_unflushed_writes())) {
                results[i].store(0, std::memory_order_relaxed);
                continue;
            }
            results[i].store(-1, std::memory_order_relaxed);
            remaining.fetch_add(1, std::memory_order_relaxed);
            dispatched++;
        }
        if (dispatched > 0) {
            for (size_t i = 0; i < workers_.size(); ++i) {
                if (results[i].load(std::memory_order_relaxed) == -1)
                    workers_[i]->barrier_async(&results[i], &remaining, action);
            }
            while (remaining.load(std::memory_order_acquire) > 0)
                rawio_wait_timeout(queue_, 5);
        }
        int err = 0;
        for (auto& result : results) {
            int rc = result.load(std::memory_order_acquire);
            if (!err && rc != 0) err = rc;
        }
        in_sync_slowpath_--;
        return err;
    }

    int close_workers_sync() {
        int err = barrier_workers_sync(Barrier::Close);
        if (err && writable_) trigger_self_fence("worker close failed");
        return err;
    }

    void wait_sync(SyncRes& sr) {
        in_sync_slowpath_++;
        while (!sr.done) rawio_wait_timeout(queue_, 5);
        in_sync_slowpath_--;
    }

    void drain_all_inflight() {
        in_sync_slowpath_++;
        while (meta_flush_inflight_ || lease_check_inflight_ || discard_inflight_ > 0 ||
               grow_state_ != GrowState::Idle || !retiring_data_objs_.empty() || async_close_inflight_ > 0) {
            if (discard_inflight_ == 0 && grow_state_ == GrowState::Idle)
                reap_retiring_data_objs(true);
            rawio_wait_timeout(queue_, 5);
        }
        in_sync_slowpath_--;
    }

    template <typename Fn>
    int rs_sync(Fn&& fn) {
        SyncRes sr;
        int rc = fn(&sr);
        if (rc != 0) return -rc;
        wait_sync(sr);
        return sr.error;
    }

    // Check on the queue that submits the write, after any blocking opens
    // or metadata work. During mount only a fresh majority may extend time.
    int check_paxos_write() {
        if (!paxos_coord_) return 0;
        if (!writable_ || is_fenced()) return EIO;
        if (now_mono_ms() < paxos_lease_until_ms_.load(std::memory_order_acquire)) return 0;
        if (!mounted_ && is_remounting()) return renew_claim_sync(paxos_active_epoch_.load());
        return EIO;
    }

    int rs_create(const std::string& uuid, uint64_t size, uint64_t csz) {
        if (int e = check_paxos_write(); e) return e;
        RawstorObjectSpec spec {};
        spec.size = size;
        if (!cfg_.direct_osts.empty()) {
            spec.width = static_cast<uint8_t>(cfg_.direct_osts.size());
            spec.chunk_size = 0; // single-chunk standalone mirrored object
        } else {
            spec.width = cfg_.width;
            spec.chunk_size = csz;
        }
        std::string u = target_uri(uuid);
        return rs_sync([&](SyncRes* s) { return rawstor_target_create(queue_, u.c_str(), &spec, sync_cb_status, s); });
    }
    int rs_open(const std::string& uuid, bool ro, RawstorObject** out) {
        *out = nullptr;
        std::string u = target_uri(uuid);
        return rs_sync([&](SyncRes* s) {
            return rawstor_target_open(queue_, u.c_str(), ro ? RAWSTOR_READONLY : 0, out, sync_cb_status, s);
        });
    }
    int rs_close(RawstorObject*& obj) {
        if (!obj) return 0;
        RawstorObject* h = obj; obj = nullptr;
        return rs_sync([&](SyncRes* s) { return rawstor_object_close(h, sync_cb_status, s); });
    }
    int rs_resize(const std::string& uuid, uint64_t sz) {
        if (int e = check_paxos_write(); e) return e;
        std::string u = target_uri(uuid);
        return rs_sync([&](SyncRes* s) { return rawstor_target_resize(queue_, u.c_str(), sz, sync_cb_status, s); });
    }
    int rs_spec(const std::string& uuid, RawstorObjectSpec& spec) {
        std::string u = target_uri(uuid);
        return rs_sync([&](SyncRes* s) { return rawstor_target_spec(queue_, u.c_str(), &spec, sync_cb_status, s); });
    }
    template <typename Fn>
    int rs_io_sync(size_t expected, Fn&& fn) {
        SyncRes sr;
        int rc = fn(&sr);
        if (rc != 0) return -rc;
        wait_sync(sr);
        if (sr.error != 0) return sr.error;
        return sr.bytes == expected ? 0 : EIO;
    }

    int rs_pread_sync(RawstorObject* o, void* b, size_t n, uint64_t off) {
        return n == 0 ? 0 : rs_io_sync(n, [&](SyncRes* s) { return rawstor_object_pread(o, b, n, off, sync_cb_io, s); });
    }
    int rs_pwrite_sync(RawstorObject* o, const void* b, size_t n, uint64_t off, bool sync) {
        if (int e = check_paxos_write(); e) return e;
        return n == 0 ? 0 : rs_io_sync(n, [&](SyncRes* s) { return rawstor_object_pwrite(o, b, n, off, sync, sync_cb_io, s); });
    }
    int rs_flush_sync(RawstorObject* o) {
        return rs_sync([&](SyncRes* s) { return rawstor_object_flush(o, sync_cb_status, s); });
    }
    int rs_write_zeroes_sync(RawstorObject* o, size_t n, uint64_t off, bool unmap, bool sync = false) {
        if (int e = check_paxos_write(); e) return e;
        return n == 0 ? 0 : rs_io_sync(n, [&](SyncRes* s) {
            return rawstor_object_write_zeroes(o, n, off, unmap, sync, sync_cb_io, s);
        });
    }

    std::string claim_uuid_for_epoch(uint64_t epoch) const {
        return deterministic_uuid("rawstor-pgfs-claim-v1:" + disk_name_ + ":" + std::to_string(epoch));
    }

    uint64_t current_durable_journal_blks() const {
        if (durable_seqno_ == 0) return min_journal_blks_;
        uint64_t blks = cur_blk_idx_ + (cur_blk_used_ > 0 ? 1ULL : 0ULL);
        if (!dirty_pages_.empty()) blks = std::min(blks, dirty_pages_.begin()->first);
        return std::max(min_journal_blks_, blks);
    }

    int release_lease_cleanly() {
        if (!meta_obj_ || !writable_ || fenced_ || my_epoch_ == 0) return EIO;
        if (int cerr = verify_claim_active_sync(my_epoch_); cerr != 0) return cerr;
        min_journal_blks_ = current_durable_journal_blks();
        min_seqno_ = std::max(min_seqno_, durable_seqno_);
        // Mark owner_id = 0 while preserving monotonic epoch and durable journal
        // watermarks so a subsequent clean restart does not have to wait out an
        // active-owner lease window while still detecting zeroed/truncated logs.
        return write_lease_sync(my_epoch_, 0, cfg_.lease_ms, min_journal_blks_, min_seqno_, {});
    }

    int flush_and_release_writable_mount(const char* context) {
        if (fenced_) {
            fprintf(stderr, "[rawstor-pgfsd] %s on fenced writable mount disk='%s'; keeping lease unreleased\n",
                    context, disk_name_.c_str());
            return EIO;
        }
        if (!writable_) return 0;
        if (int lerr = verify_lease_before_write(); lerr != 0) {
            fprintf(stderr, "[rawstor-pgfsd] %s lease check failed on disk='%s': %s\n",
                    context, disk_name_.c_str(), strerror(lerr));
            return lerr;
        }
        int derr = data_obj_ ? rs_flush_sync(data_obj_) : 0;
        int merr = flush_meta_sync(true);
        if (derr != 0 || merr != 0 || fenced_ ||
            !dirty_pages_.empty() || !inflight_dirty_pages_.empty() || meta_unsynced_) {
            int ferr = derr ? derr : (merr ? merr : EIO);
            fprintf(stderr,
                    "[rawstor-pgfsd] %s durable flush failed on disk='%s' (data=%d meta=%d fenced=%d); keeping lease active for recovery\n",
                    context, disk_name_.c_str(), derr, merr, fenced_ ? 1 : 0);
            trigger_self_fence("unmount flush failed");
            return ferr;
        }
        int rerr = release_lease_cleanly();
        if (rerr != 0) {
            fprintf(stderr, "[rawstor-pgfsd] %s failed to release lease on disk='%s': %s\n",
                    context, disk_name_.c_str(), strerror(rerr));
            trigger_self_fence("lease release failed");
            return rerr;
        }
        return 0;
    }

    void close_storage_objects() { rs_close(data_obj_); rs_close(meta_obj_); }

    // ---- Lease / Fencing ----
    static uint64_t calc_lease_checksum(const LeaseBlock& lb) {
        LeaseBlock t = lb; t.checksum = 0; return XXH3_64bits(&t, sizeof(t));
    }
    static bool lease_valid(const LeaseBlock& lb) {
        return lb.magic == kLeaseMagic &&
               lb.unfenced_count <= kMaxUnfencedOwners &&
               lb.checksum == calc_lease_checksum(lb);
    }

    void trigger_self_fence(const char* reason) {
        if (fenced_) return;
        fenced_ = true; writable_ = false;
        fenced_atomic_.store(true, std::memory_order_release);
        writable_atomic_.store(false, std::memory_order_release);
        lease_valid_until_atomic_.store(0, std::memory_order_release);
        set_paxos_epoch_state(0, 0, false);
        data_gen_.fetch_add(1, std::memory_order_release);
        fprintf(stderr, "[rawstor-pgfsd] *** SELF-FENCED (%s) disk='%s' my_epoch=%llu my_owner=0x%llx ***\n",
                reason, disk_name_.c_str(), (unsigned long long)my_epoch_, (unsigned long long)my_owner_id_);
        dirty_pages_.clear();
        inflight_dirty_pages_.clear();
        deferred_frees_.clear();
        update_meta_sync_flag();
        auto w1 = std::move(meta_waiters_cur_), w2 = std::move(meta_waiters_next_);
        for (auto& cb : w1) cb(EIO);
        for (auto& cb : w2) cb(EIO);
        fail_grow_waiters(EIO);
        for (auto& w : workers_) w->kick();
    }

    int write_lease_sync(uint64_t epoch, uint64_t owner_id, uint64_t lease_ms,
                         uint64_t min_journal_blks, uint64_t min_seqno,
                         const std::vector<LeaseOwner>& unfenced) {
        if (paxos_coord_) {
            if (int e = renew_claim_sync(epoch); e) return e;
        }
        if (unfenced.size() > kMaxUnfencedOwners) return EIO;
        uint8_t page[kPageSize] {};
        LeaseBlock lb {};
        lb.magic = kLeaseMagic;
        lb.epoch = epoch;
        lb.owner_id = owner_id;
        lb.lease_ms = lease_ms;
        lb.timestamp_ms = now_wall_ms();
        lb.min_journal_blks = min_journal_blks;
        lb.min_seqno = min_seqno;
        lb.unfenced_count = (uint32_t)unfenced.size();
        for (size_t i = 0; i < unfenced.size(); ++i) lb.unfenced[i] = unfenced[i];
        lb.checksum = calc_lease_checksum(lb);
        memcpy(page, &lb, sizeof(lb));
        int err = rs_pwrite_sync(meta_obj_, page, kPageSize, kLeaseOff, true);
        return err ? err : rs_flush_sync(meta_obj_);
    }

    // Both renewal paths publish under paxos_state_mu_. An older
    // request completing late must not shorten a newer lease.
    void extend_paxos_deadline_locked(int64_t deadline) {
        if (deadline > paxos_lease_until_ms_.load())
            paxos_lease_until_ms_.store(deadline, std::memory_order_release);
    }

    int renew_claim_sync(uint64_t epoch) {
        if (!epoch || epoch != paxos_active_epoch_.load() || is_fenced()) return ESTALE;
        int64_t deadline = now_mono_ms() + (int64_t)cfg_.lease_ms;
        pgfs::PolarClusterState state {};
        if (int e = paxos_coord_->renew_lease(epoch, state); e) return e;
        std::lock_guard<std::mutex> lk(paxos_state_mu_);
        if (now_mono_ms() >= deadline || is_fenced() || epoch != paxos_active_epoch_.load()) return ESTALE;
        extend_paxos_deadline_locked(deadline);
        return 0;
    }

    // Linearizable ownership check via MDS claim objects:
    // epoch E is active iff claim(E) still exists AND claim(E + 1) does not.
    int verify_claim_active_sync(uint64_t epoch) {
        if (paxos_coord_) return renew_claim_sync(epoch);
        RawstorObjectSpec sp {};
        int cur = rs_spec(claim_uuid_for_epoch(epoch), sp);
        if (cur != 0) return (cur == ENOENT) ? ESTALE : cur;
        int nxt = rs_spec(claim_uuid_for_epoch(epoch + 1), sp);
        if (nxt == 0) return ESTALE;
        if (nxt != ENOENT) return nxt;
        return 0;
    }

    enum class LeaseState { Empty, Valid, Corrupt };

    int read_lease_sync(LeaseBlock& out_lb, LeaseState& state) {
        uint8_t page[kPageSize];
        int err = rs_pread_sync(meta_obj_, page, kPageSize, kLeaseOff);
        if (err != 0) return err;
        if (page_all_zero(page, kPageSize)) {
            memset(&out_lb, 0, sizeof(out_lb));
            state = LeaseState::Empty;
            return 0;
        }
        memcpy(&out_lb, page, sizeof(out_lb));
        state = lease_valid(out_lb) ? LeaseState::Valid : LeaseState::Corrupt;
        return 0;
    }

    enum class SuperblockState { Empty, Valid, Corrupt };

    static bool page_all_zero(const uint8_t* page, size_t n) {
        size_t i = 0;
        for (; i + sizeof(uint64_t) <= n; i += sizeof(uint64_t)) {
            uint64_t w = 0;
            memcpy(&w, page + i, sizeof(w));
            if (w != 0) return false;
        }
        for (; i < n; ++i) {
            if (page[i] != 0) return false;
        }
        return true;
    }

    int read_superblock_sync(Superblock& out_sb, SuperblockState& state) {
        uint8_t page[kPageSize];
        int err = rs_pread_sync(meta_obj_, page, kPageSize, 0);
        if (err != 0) return err;
        if (page_all_zero(page, kPageSize)) {
            memset(&out_sb, 0, sizeof(out_sb));
            state = SuperblockState::Empty;
            return 0;
        }
        memcpy(&out_sb, page, sizeof(out_sb));
        uint64_t expect = XXH3_64bits(&out_sb, sizeof(out_sb) - sizeof(out_sb.checksum));
        state = (out_sb.magic == kSuperMagic && out_sb.checksum == expect)
                    ? SuperblockState::Valid
                    : SuperblockState::Corrupt;
        return 0;
    }

    int run_external_fence_cmd(uint64_t old_epoch, uint64_t old_owner,
                               uint64_t new_epoch, uint64_t new_owner,
                               bool contended, const char* disk = nullptr) {
        if (cfg_.fence_cmd.empty()) return EPERM;
        pid_t pid = fork();
        if (pid < 0) return errno;
        if (pid == 0) {
            char buf[64];
            setenv("PGFS_DISK", disk ? disk : disk_name_.c_str(), 1);
            snprintf(buf, sizeof(buf), "%llu", (unsigned long long)old_epoch);
            setenv("PGFS_OLD_EPOCH", buf, 1);
            snprintf(buf, sizeof(buf), "0x%llx", (unsigned long long)old_owner);
            setenv("PGFS_OLD_OWNER", buf, 1);
            snprintf(buf, sizeof(buf), "%llu", (unsigned long long)new_epoch);
            setenv("PGFS_NEW_EPOCH", buf, 1);
            snprintf(buf, sizeof(buf), "0x%llx", (unsigned long long)new_owner);
            setenv("PGFS_NEW_OWNER", buf, 1);
            setenv("PGFS_CONTENDED", contended ? "1" : "0", 1);
            char* const argv[] = { const_cast<char*>(cfg_.fence_cmd.c_str()), nullptr };
            execv(cfg_.fence_cmd.c_str(), argv);
            _exit(127);
        }
        int status = 0;
        while (waitpid(pid, &status, 0) < 0) {
            if (errno != EINTR) return errno;
        }
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            fprintf(stderr, "[rawstor-pgfsd] external fence-cmd '%s' failed (status=0x%x)\n",
                    cfg_.fence_cmd.c_str(), status);
            return EIO;
        }
        return 0;
    }

    int require_fence_policy(const char* why) const {
        if (!cfg_.fence_cmd.empty() || cfg_.allow_unsafe_timed_takeover) return 0;
        fprintf(stderr,
                "[rawstor-pgfsd] refusing %s on disk '%s' without --fence-cmd "
                "(configure --fence-cmd /abs/path/to/stonith-hook, or pass --allow-unsafe-timed-takeover for local testing only)\n",
                why, disk_name_.c_str());
        return EPERM;
    }

    int check_owned_lease_sync(LeaseBlock* out_lb, bool update_timer) {
        int64_t t_start = now_mono_ms();
        if (int cerr = verify_claim_active_sync(my_epoch_); cerr != 0) return cerr;
        LeaseBlock lb {}; LeaseState lstate = LeaseState::Empty;
        if (int lerr = read_lease_sync(lb, lstate); lerr != 0) return lerr;
        if (out_lb) *out_lb = lb;
        if (lstate != LeaseState::Valid || lb.epoch != my_epoch_ || lb.owner_id != my_owner_id_)
            return ESTALE;
        if (update_timer) {
            lease_valid_until_ms_ = t_start + (int64_t)cfg_.lease_ms;
            lease_valid_until_atomic_.store(lease_valid_until_ms_, std::memory_order_release);
            last_lease_check_ms_ = t_start;
        }
        return 0;
    }

    int verify_lease_before_write() {
        if (fenced_) return EIO;
        if (paxos_fenced_atomic_.load(std::memory_order_acquire)) {
            trigger_self_fence("CASPaxos lease stolen");
            return EIO;
        }
        if (!writable_) return EROFS;
        if (paxos_coord_ && cfg_.lease_ms > 0) {
            int64_t paxos_until = paxos_lease_until_ms_.load(std::memory_order_acquire);
            if (paxos_until <= 0 || now_mono_ms() >= paxos_until) {
                trigger_self_fence("CASPaxos lease expired");
                return EIO;
            }
        }
        if (cfg_.lease_ms == 0 || now_mono_ms() < lease_valid_until_ms_) return 0;

        LeaseBlock lb {};
        int err = check_owned_lease_sync(&lb, true);
        if (err != 0) {
            char msg[128];
            if (err == ESTALE) {
                snprintf(msg, sizeof(msg), "lease/claim superseded: disk_epoch=%llu disk_owner=0x%llx",
                         (unsigned long long)lb.epoch, (unsigned long long)lb.owner_id);
            } else {
                snprintf(msg, sizeof(msg), "lease/claim check error: %s", strerror(err));
            }
            trigger_self_fence(msg);
            return EIO;
        }
        return 0;
    }

    static int async_lease_cb(size_t n, int err, void* data) {
        auto* self = static_cast<PgfsDaemon*>(data);
        self->lease_check_inflight_ = false;
        if (self->fenced_ || !self->writable_ || !self->mounted_ || err != 0 || n != kPageSize) return 0;
        LeaseBlock lb {};
        memcpy(&lb, self->lease_read_buf_, sizeof(lb));
        if (!lease_valid(lb) || lb.epoch != self->my_epoch_ || lb.owner_id != self->my_owner_id_) {
            char msg[128];
            snprintf(msg, sizeof(msg), "lease stolen on async heartbeat: disk_epoch=%llu disk_owner=0x%llx",
                     (unsigned long long)lb.epoch, (unsigned long long)lb.owner_id);
            self->trigger_self_fence(msg);
            return 0;
        }
        self->lease_valid_until_ms_ = self->lease_check_start_ms_ + (int64_t)self->cfg_.lease_ms;
        self->lease_valid_until_atomic_.store(self->lease_valid_until_ms_, std::memory_order_release);
        return 0;
    }

    void maybe_kick_lease_check(int64_t now) {
        if (paxos_fenced_atomic_.load(std::memory_order_acquire)) {
            trigger_self_fence("CASPaxos lease stolen");
            return;
        }
        if (paxos_coord_ && cfg_.lease_ms > 0) {
            int64_t paxos_until = paxos_lease_until_ms_.load(std::memory_order_acquire);
            if (paxos_until <= 0 || now >= paxos_until) {
                trigger_self_fence("CASPaxos lease expired");
                return;
            }
        }
        if (cfg_.lease_ms == 0 || lease_check_inflight_ || !meta_obj_) return;
        if (now - last_lease_check_ms_ < std::max<int64_t>(50, (int64_t)cfg_.lease_ms / 4)) return;
        last_lease_check_ms_ = lease_check_start_ms_ = now;
        lease_check_inflight_ = true;
        if (rawstor_object_pread(meta_obj_, lease_read_buf_, kPageSize, kLeaseOff, async_lease_cb, this) != 0)
            lease_check_inflight_ = false;
    }

    // ---- Free-Extent Pool & Extent Allocator ----
    static void pool_release(std::map<uint64_t, uint64_t>& pool, uint64_t off, uint64_t len) {
        if (len == 0) return;
        auto it = pool.lower_bound(off);
        if (it != pool.end() && off + len == it->first) { len += it->second; it = pool.erase(it); }
        if (it != pool.begin()) {
            auto prev = std::prev(it);
            if (prev->first + prev->second == off) { prev->second += len; return; }
        }
        pool[off] = len;
    }

    static uint64_t pool_consume(std::map<uint64_t, uint64_t>& pool, uint64_t off, uint64_t len) {
        if (len == 0) return 0;
        uint64_t end = off + len, removed = 0;
        auto it = pool.upper_bound(off);
        if (it != pool.begin()) --it;
        while (it != pool.end() && it->first < end) {
            uint64_t fs = it->first, fe = fs + it->second;
            if (fe <= off) { ++it; continue; }
            removed += std::min(fe, end) - std::max(fs, off);
            it = pool.erase(it);
            if (fs < off) pool[fs] = off - fs;
            if (fe > end) pool[end] = fe - end;
        }
        return removed;
    }

    void free_pool_release(uint64_t off, uint64_t len) {
        if (len == 0) return;
        free_bytes_ -= pool_consume(free_extents_, off, len);
        pool_release(free_extents_, off, len);
        free_bytes_ += len;
    }
    void unzeroed_release(uint64_t off, uint64_t len) {
        pool_consume(unzeroed_extents_, off, len);
        pool_release(unzeroed_extents_, off, len);
    }
    void free_pool_consume(uint64_t off, uint64_t len) {
        free_bytes_ -= pool_consume(free_extents_, off, len);
        pool_consume(unzeroed_extents_, off, len);
    }

    bool free_pool_alloc(uint64_t want, uint64_t min_len, uint64_t& out_off, uint64_t& out_len) {
        auto best = free_extents_.end();
        for (auto it = free_extents_.begin(); it != free_extents_.end(); ++it) {
            if (it->second >= want) { best = it; break; }
            if (it->second >= min_len && (best == free_extents_.end() || it->second > best->second)) best = it;
        }
        if (best == free_extents_.end()) return false;
        out_off = best->first;
        out_len = std::min(want, best->second);
        uint64_t rem = best->second - out_len;
        free_extents_.erase(best);
        if (rem > 0) free_extents_[out_off + out_len] = rem;
        free_bytes_ -= out_len;
        return true;
    }

    static int async_close_cb(ssize_t, void* d) {
        auto* self = static_cast<PgfsDaemon*>(d);
        self->async_close_inflight_--;
        return 0;
    }

    void async_close_obj(RawstorObject* obj) {
        if (!obj) return;
        async_close_inflight_++;
        if (rawstor_object_close(obj, async_close_cb, this) != 0)
            async_close_inflight_--;
    }

    void reap_retiring_data_objs(bool force) {
        if (retiring_data_objs_.empty()) return;
        if (!force && (in_sync_slowpath_ > 0 || discard_inflight_ > 0 ||
                       meta_dirty_write_seq_.load(std::memory_order_acquire) !=
                       meta_flushed_write_seq_.load(std::memory_order_acquire))) return;
        auto objs = std::move(retiring_data_objs_);
        retiring_data_objs_.clear();
        for (RawstorObject* h : objs) async_close_obj(h);
    }

    bool has_ready_grow_waiters() const {
        return !ready_grow_meta_.empty() || !ready_grow_conns_.empty();
    }

    void fail_grow_waiters(int err) {
        auto mw = std::move(grow_meta_waiters_); grow_meta_waiters_.clear();
        auto rm = std::move(ready_grow_meta_); ready_grow_meta_.clear();
        auto cw = std::move(grow_conn_waiters_); grow_conn_waiters_.clear();
        auto rc = std::move(ready_grow_conns_); ready_grow_conns_.clear();
        for (MetaTask* t : mw) complete_meta_task(t, err, -1);
        for (MetaTask* t : rm) complete_meta_task(t, err, -1);
        for (ClientConn* c : cw) finish_conn(c, err, -1);
        for (ClientConn* c : rc) finish_conn(c, err, -1);
    }

    void drain_grow_waiters() {
        if (in_sync_slowpath_ > 0) return;
        std::deque<MetaTask*> mb;
        std::deque<ClientConn*> cb;
        mb.swap(ready_grow_meta_);
        cb.swap(ready_grow_conns_);
        for (MetaTask* t : mb) handle_meta_task(t);
        for (ClientConn* c : cb) {
            if (c->closed) finish_conn(c, EIO, -1);
            else handle_af_unix_request(c);
        }
    }

    void finish_async_grow(int err) {
        grow_state_ = GrowState::Idle;
        if (err == 0) {
            grow_retry_after_ms_ = 0;
            while (!grow_meta_waiters_.empty()) {
                ready_grow_meta_.push_back(grow_meta_waiters_.front());
                grow_meta_waiters_.pop_front();
            }
            while (!grow_conn_waiters_.empty()) {
                ready_grow_conns_.push_back(grow_conn_waiters_.front());
                grow_conn_waiters_.pop_front();
            }
        } else {
            fprintf(stderr, "[rawstor-pgfsd] async grow data_obj %s failed: %s\n",
                    data_uuid_.c_str(), strerror(err));
            grow_retry_after_ms_ = now_mono_ms() + kGrowRetryDelayMs;
            fail_grow_waiters(err);
        }
    }

    static int async_grow_open_cb(ssize_t res, void* d) {
        auto* self = static_cast<PgfsDaemon*>(d);
        int err = res < 0 ? (int)(-res) : 0;
        RawstorObject* new_obj = self->grow_new_obj_;
        self->grow_new_obj_ = nullptr;
        if (err != 0 || !new_obj || self->fenced_ || !self->writable_ || !self->mounted_) {
            if (new_obj) self->async_close_obj(new_obj);
            self->finish_async_grow(err ? err : EIO);
            return 0;
        }
        RawstorObject* old_obj = self->data_obj_;
        self->data_obj_ = new_obj;
        self->data_needs_reopen_ = false;
        if (old_obj) self->retiring_data_objs_.push_back(old_obj);

        std::vector<uint8_t> pl;
        put_u64(pl, self->grow_target_size_);
        if (int jerr = self->append_journal_mem(JOP_DATA_RESIZE, pl); jerr != 0) {
            self->finish_async_grow(jerr);
            return 0;
        }
        self->grow_state_ = GrowState::FlushingMeta;
        uint64_t old_sz = self->grow_old_size_;
        uint64_t new_sz = self->grow_target_size_;
        self->flush_meta_async(true, [self, old_sz, new_sz](int ferr) {
            if (ferr != 0 || self->fenced_ || !self->writable_ || !self->mounted_) {
                self->finish_async_grow(ferr ? ferr : EIO);
                return;
            }
            if (new_sz > self->data_alloc_size_) {
                uint64_t base = std::max(old_sz, self->data_alloc_size_);
                self->free_pool_release(base, new_sz - base);
                self->data_alloc_size_ = new_sz;
                self->data_alloc_size_atomic_.store(new_sz, std::memory_order_release);
            }
            self->finish_async_grow(0);
        });
        return 0;
    }

    static int async_grow_resize_cb(ssize_t res, void* d) {
        auto* self = static_cast<PgfsDaemon*>(d);
        int err = res < 0 ? (int)(-res) : 0;
        if (err == ENOTSUP || err == EOPNOTSUPP) self->grow_unsupported_ = true;
        if (err != 0 || self->fenced_ || !self->writable_ || !self->mounted_) {
            self->finish_async_grow(err ? err : EIO);
            return 0;
        }
        self->grow_state_ = GrowState::Opening;
        self->grow_new_obj_ = nullptr;
        std::string u = self->target_uri(self->data_uuid_);
        int rc = rawstor_target_open(self->queue_, u.c_str(), 0, &self->grow_new_obj_, async_grow_open_cb, self);
        if (rc != 0) self->finish_async_grow(-rc);
        return 0;
    }

    void maybe_kick_pregrow(uint64_t extra_need = 0) {
        if (!mounted_ || !writable_ || fenced_ || grow_unsupported_ || grow_state_ != GrowState::Idle) return;
        if (!cfg_.direct_osts.empty()) {
            if (extra_need > 0) {
                fprintf(stderr, "[rawstor-pgfsd] direct mode: data_obj cap %llu MiB reached (no resize)\n",
                        (unsigned long long)(data_alloc_size_ >> 20));
            }
            return;
        }
        const uint64_t low_wm = std::min<uint64_t>(
            kGrowLowWatermark, std::max<uint64_t>(kDataChunkSize, data_alloc_size_ / 2));
        if (extra_need == 0) {
            if (free_bytes_ >= low_wm) return;
            if (now_mono_ms() < grow_retry_after_ms_) return;
        }
        uint64_t grow_by = std::max<uint64_t>(kGrowChunkMin, align_up(extra_need, kDataChunkSize));
        uint64_t new_size = align_up(data_alloc_size_ + grow_by, kDataChunkSize);
        grow_state_ = GrowState::Resizing;
        grow_old_size_ = data_alloc_size_;
        grow_target_size_ = new_size;
        grow_new_obj_ = nullptr;
        fprintf(stderr, "[rawstor-pgfsd] async growing data_obj %s: %llu -> %llu MiB (free=%llu MiB)\n",
                data_uuid_.c_str(), (unsigned long long)(data_alloc_size_ >> 20),
                (unsigned long long)(new_size >> 20), (unsigned long long)(free_bytes_ >> 20));
        std::string u = target_uri(data_uuid_);
        int rc = rawstor_target_resize(queue_, u.c_str(), new_size, async_grow_resize_cb, this);
        if (rc != 0) finish_async_grow(-rc);
    }

    static void insert_inode_extent(Inode* ino, const Extent& ext) {
        auto& v = ino->extents;
        auto it = std::lower_bound(v.begin(), v.end(), ext.logical_off,
                                   [](const Extent& a, uint64_t lo) { return a.logical_off < lo; });
        it = v.insert(it, ext);
        if (it + 1 != v.end() && it->logical_off + it->len == (it + 1)->logical_off &&
            it->phys_off + it->len == (it + 1)->phys_off) {
            it->len += (it + 1)->len; v.erase(it + 1);
        }
        if (it != v.begin()) {
            auto prev = it - 1;
            if (prev->logical_off + prev->len == it->logical_off && prev->phys_off + prev->len == it->phys_off) {
                prev->len += it->len; v.erase(it);
            }
        }
    }

    uint64_t choose_extent_len(const Inode* ino, uint64_t min_need) const {
        if (ino->is_wal) return std::max(align_up(min_need, kExtentUnit), kWalExtentSize);
        if (ino->is_logindex) return std::max(align_up(min_need, kExtentUnit), kLogIdxExtSize);
        uint64_t cur = ino->mapped_bytes();
        uint64_t target = cur >= (4ULL << 20) ? (4ULL << 20) : cur >= (1ULL << 20) ? (1ULL << 20)
                        : cur >= (256ULL << 10) ? (256ULL << 10) : kExtentUnit;
        return std::max(align_up(min_need, kExtentUnit), target);
    }

    int ensure_extents_for_range(Inode* ino, uint64_t off, uint64_t len, bool& allocated_any,
                                 uint64_t* need_grow_bytes = nullptr) {
        uint64_t cur = align_down(off, kExtentUnit), end = align_up(off + len, kExtentUnit);
        while (cur < end) {
            uint64_t gap_end = UINT64_MAX;
            bool covered = false;
            {
                std::shared_lock<std::shared_mutex> lk(ns_mu_);
                auto it = std::lower_bound(ino->extents.begin(), ino->extents.end(), cur,
                                           [](const Extent& e, uint64_t c) { return e.logical_off + e.len <= c; });
                if (it != ino->extents.end() && it->logical_off <= cur) { cur = it->logical_off + it->len; covered = true; }
                else if (it != ino->extents.end()) gap_end = it->logical_off;
            }
            if (covered) continue;

            uint64_t want = choose_extent_len(ino, std::min(end, gap_end) - cur);
            if (gap_end != UINT64_MAX) want = std::min(want, gap_end - cur);

            uint64_t po = 0, got = 0;
            if (!free_pool_alloc(want, kExtentUnit, po, got)) {
                if (grow_unsupported_) return ENOSPC;
                if (need_grow_bytes) *need_grow_bytes = std::max(want, end - cur);
                return EAGAIN;
            }
            std::vector<uint8_t> pl;
            put_u64(pl, ino->ino); put_u64(pl, cur); put_u64(pl, po); put_u64(pl, got);
            if (int jerr = append_journal_mem(JOP_EXTENT_ADD, pl); jerr != 0) {
                free_pool_release(po, got);
                return jerr;
            }
            { std::unique_lock<std::shared_mutex> lk(ns_mu_); insert_inode_extent(ino, { cur, po, got }); }
            allocated_any = true;
            cur += got;
        }
        if (allocated_any) maybe_kick_pregrow();
        return 0;
    }

    void schedule_deferred_free(uint64_t po, uint64_t len, uint64_t req_seqno) {
        // PolarDB coordinates shared-storage unlinks/truncates with active RO
        // replicas via polar_enable_sync_ddl and replication-slot LSN pinning
        // (same contract as PolarFS/pfsd); reclaim_delay_ms adds an extra grace
        // window (0 disables automatic extent reuse for both live unlinks and
        // mount replay). Before zeroing/reusing any extent, reap_deferred_frees()
        // durably logs JOP_EXTENT_RECLAIM so RO readers holding an unlinked FD
        // fail closed with ESTALE instead of reading zeroed or reallocated data.
        if (!writable_ || fenced_ || len == 0 || cfg_.reclaim_delay_ms == 0) return;
        deferred_frees_.push_back({ po, len, req_seqno, now_mono_ms() + (int64_t)cfg_.reclaim_delay_ms, false });
    }

    struct DiscardCtx { PgfsDaemon* self; uint64_t po, len; };
    static int async_discard_cb(size_t n, int err, void* data) {
        auto* ctx = static_cast<DiscardCtx*>(data);
        ctx->self->discard_inflight_--;
        if (err == 0 && n == ctx->len && !ctx->self->fenced_) ctx->self->free_pool_release(ctx->po, ctx->len);
        delete ctx;
        return 0;
    }

    void reap_deferred_frees() {
        if (!writable_ || !data_obj_ || deferred_frees_.empty() || fenced_) return;
        int64_t now = now_mono_ms();
        if (cfg_.lease_ms != 0 && now >= lease_valid_until_ms_) return;
        bool need_sync = false;
        for (size_t i = 0; i < deferred_frees_.size(); ++i) {
            const DeferredFree df = deferred_frees_[i];
            if (df.due_mono_ms > now) break;
            if (df.reclaim_logged) {
                if (df.required_seqno > durable_seqno_) need_sync = true;
                continue;
            }
            if (df.required_seqno > durable_seqno_) { need_sync = true; break; }
            std::vector<uint8_t> pl;
            put_u64(pl, df.phys_off); put_u64(pl, df.len);
            if (append_journal_mem(JOP_EXTENT_RECLAIM, pl) != 0) break;
            if (fenced_ || i >= deferred_frees_.size()) return;
            deferred_frees_[i].reclaim_logged = true;
            deferred_frees_[i].required_seqno = last_seqno_;
            need_sync = true;
        }
        if (fenced_) return;
        if (need_sync) {
            meta_next_need_sync_ = true;
            update_meta_sync_flag();
            maybe_start_meta_flush();
        }
        while (!deferred_frees_.empty() && discard_inflight_ < 16 && !fenced_) {
            const auto& front = deferred_frees_.front();
            // Gate zeroing on grace delay AND durable JOP_EXTENT_RECLAIM persistence.
            if (!front.reclaim_logged || front.required_seqno > durable_seqno_ || front.due_mono_ms > now) break;
            if (check_paxos_write()) break;
            auto df = front; deferred_frees_.pop_front();
            auto* ctx = new DiscardCtx{ this, df.phys_off, df.len };
            discard_inflight_++;
            // Durably zero reclaimed space before returning it to free_extents_.
            if (rawstor_object_write_zeroes(data_obj_, df.len, df.phys_off, true, true, async_discard_cb, ctx) != 0) {
                discard_inflight_--; delete ctx;
            }
        }
    }

    // ---- Journal Serialization, Replay & Group Commit ----
    static uint64_t calc_jblk_checksum(const uint8_t* page, uint32_t used) {
        JournalBlockHeader hdr {}; memcpy(&hdr, page, sizeof(hdr)); hdr.checksum = 0;
        XXH3_state_t* st = XXH3_createState();
        XXH3_64bits_reset(st);
        XXH3_64bits_update(st, &hdr, sizeof(hdr));
        XXH3_64bits_update(st, page + sizeof(hdr), used);
        uint64_t sum = XXH3_64bits_digest(st);
        XXH3_freeState(st);
        return sum;
    }
    static void put_u64(std::vector<uint8_t>& b, uint64_t v) { size_t p = b.size(); b.resize(p + 8); memcpy(b.data() + p, &v, 8); }
    static void put_u32(std::vector<uint8_t>& b, uint32_t v) { size_t p = b.size(); b.resize(p + 4); memcpy(b.data() + p, &v, 4); }
    static void put_str(std::vector<uint8_t>& b, const std::string& s) {
        put_u32(b, (uint32_t)s.size()); size_t p = b.size(); b.resize(p + s.size()); memcpy(b.data() + p, s.data(), s.size());
    }
    static bool get_u64(const uint8_t* d, size_t n, size_t& p, uint64_t& v) {
        if (p + 8 > n) return false;
        memcpy(&v, d + p, 8); p += 8; return true;
    }
    static bool get_u32(const uint8_t* d, size_t n, size_t& p, uint32_t& v) {
        if (p + 4 > n) return false;
        memcpy(&v, d + p, 4); p += 4; return true;
    }
    static bool get_str(const uint8_t* d, size_t n, size_t& p, std::string& s) {
        uint32_t len = 0;
        if (!get_u32(d, n, p, len) || p + len > n) return false;
        s.assign((const char*)(d + p), len); p += len; return true;
    }

    void reset_namespace() {
        std::unique_lock<std::shared_mutex> lk(ns_mu_);
        inodes_.clear(); path_to_ino_.clear(); next_ino_ = 2;
        free_extents_.clear();
        free_bytes_ = 0;
        unzeroed_extents_.clear();
        truncated_inodes_.clear();
        if (data_alloc_size_ > 0) { free_extents_[0] = data_alloc_size_; free_bytes_ = data_alloc_size_; }
        auto root = std::make_unique<Inode>();
        root->ino = 1; root->is_dir = true; root->mode = S_IFDIR | 0755; root->mtime_sec = time(nullptr);
        inodes_[1] = std::move(root);
        path_to_ino_["/"] = 1;
    }

    void rebuild_open_fds_locked() {
        for (auto& kv : inodes_) kv.second->open_fds = 0;
        for (const auto& kv : fds_) {
            if (auto it = inodes_.find(kv.second.ino); it != inodes_.end())
                it->second->open_fds++;
        }
    }

    void truncate_inode_extents_locked(Inode* ino, uint64_t new_sz, ReplayMode mode, uint64_t req_seqno = 0) {
        ino->extent_gen++;
        uint64_t keep_end = align_up(new_sz, kExtentUnit);
        std::vector<Extent> kept;
        auto free_it = [&](uint64_t po, uint64_t l) {
            if (mode == ReplayMode::StartupFull) unzeroed_release(po, l);
            else if (mode == ReplayMode::None) schedule_deferred_free(po, l, req_seqno);
        };
        for (const auto& e : ino->extents) {
            if (e.logical_off >= keep_end) free_it(e.phys_off, e.len);
            else if (e.logical_off + e.len > keep_end) {
                uint64_t klen = keep_end - e.logical_off;
                kept.push_back({ e.logical_off, e.phys_off, klen });
                free_it(e.phys_off + klen, e.len - klen);
            } else kept.push_back(e);
        }
        ino->extents = std::move(kept);
    }

    void unlink_inode_locked(Inode* ino, ReplayMode mode) {
        ino->unlinked = true;
        const bool retained = (mode == ReplayMode::StartupFull)
                                  ? (startup_retained_inos_.count(ino->ino) != 0)
                                  : (ino->open_fds > 0);
        if (retained) return;
        if (mode == ReplayMode::StartupFull) {
            for (const auto& e : ino->extents) unzeroed_release(e.phys_off, e.len);
            ino->extents.clear();
        } else if (mode == ReplayMode::LiveIncremental) {
            inodes_.erase(ino->ino);
        }
    }

    void apply_journal_record(uint16_t op, const uint8_t* data, size_t len, ReplayMode mode) {
        std::unique_lock<std::shared_mutex> lk(ns_mu_);
        size_t p = 0;
        if (op == JOP_MKDIR || op == JOP_CREATE) {
            uint64_t ino = 0; uint32_t mode_bits = 0; std::string path;
            if (!get_u64(data, len, p, ino) || !get_u32(data, len, p, mode_bits) || !get_str(data, len, p, path)) return;
            auto n = std::make_unique<Inode>();
            n->ino = ino; n->is_dir = (op == JOP_MKDIR);
            n->mode = (n->is_dir ? S_IFDIR : S_IFREG) | (mode_bits & 07777);
            n->mtime_sec = time(nullptr);
            if (!n->is_dir) {
                n->is_wal = path.find("/pg_wal/") != std::string::npos;
                n->is_logindex = path.find("/pg_logindex/") != std::string::npos ||
                                 path.find("/polar_logindex/") != std::string::npos;
            }
            inodes_[ino] = std::move(n);
            path_to_ino_[path] = ino;
            if (ino >= next_ino_) next_ino_ = ino + 1;
        } else if (op == JOP_EXTENT_ADD) {
            uint64_t ino = 0, lo = 0, po = 0, elen = 0;
            if (!get_u64(data, len, p, ino) || !get_u64(data, len, p, lo) ||
                !get_u64(data, len, p, po) || !get_u64(data, len, p, elen)) return;
            if (mode != ReplayMode::None) free_pool_consume(po, elen);
            if (auto it = inodes_.find(ino); it != inodes_.end()) {
                if (mode == ReplayMode::StartupFull && it->second->unlinked && startup_retained_inos_.count(ino) == 0)
                    unzeroed_release(po, elen);
                else
                    insert_inode_extent(it->second.get(), { lo, po, elen });
            }
        } else if (op == JOP_EXTENT_RECLAIM) {
            uint64_t po = 0, elen = 0;
            if (!get_u64(data, len, p, po) || !get_u64(data, len, p, elen) || elen == 0) return;
            const uint64_t pend = po + elen;
            if (pend < po) return;
            if (mode == ReplayMode::StartupFull) unzeroed_release(po, elen);
            for (auto& kv : inodes_) {
                Inode* n = kv.second.get();
                if (!n->unlinked) continue;
                bool touched = false;
                std::vector<Extent> kept;
                for (const auto& e : n->extents) {
                    uint64_t es = e.phys_off, ee = e.phys_off + e.len;
                    if (ee <= po || es >= pend) { kept.push_back(e); continue; }
                    touched = true;
                    if (es < po) kept.push_back({ e.logical_off, es, po - es });
                    if (ee > pend) kept.push_back({ e.logical_off + (pend - es), pend, ee - pend });
                }
                if (touched) {
                    n->reclaimed = true;
                    n->extents = std::move(kept);
                }
            }
        } else if (op == JOP_SET_SIZE || op == JOP_EXTENT_TRUNC) {
            uint64_t ino = 0, sz = 0;
            if (!get_u64(data, len, p, ino) || !get_u64(data, len, p, sz)) return;
            if (auto it = inodes_.find(ino); it != inodes_.end()) {
                if (op == JOP_EXTENT_TRUNC) {
                    truncate_inode_extents_locked(it->second.get(), sz, mode, last_seqno_);
                    if (mode == ReplayMode::StartupFull) truncated_inodes_.insert(ino);
                }
                it->second->logical_size = sz; it->second->mtime_sec = time(nullptr);
            }
        } else if (op == JOP_DATA_RESIZE) {
            uint64_t new_sz = 0;
            if (get_u64(data, len, p, new_sz) && new_sz > data_alloc_size_) {
                if (mode != ReplayMode::None) free_pool_release(data_alloc_size_, new_sz - data_alloc_size_);
                data_alloc_size_ = new_sz;
                data_alloc_size_atomic_.store(data_alloc_size_, std::memory_order_release);
                if (data_obj_) data_needs_reopen_ = true;
            }
        } else if (op == JOP_RENAME) {
            std::string oldp, newp;
            if (!get_str(data, len, p, oldp) || !get_str(data, len, p, newp)) return;
            auto it_old = path_to_ino_.find(oldp);
            if (it_old == path_to_ino_.end()) return;
            uint64_t moving = it_old->second;
            if (auto it_new = path_to_ino_.find(newp); it_new != path_to_ino_.end() && it_new->second != moving) {
                if (auto vit = inodes_.find(it_new->second); vit != inodes_.end())
                    unlink_inode_locked(vit->second.get(), mode);
            }
            path_to_ino_.erase(it_old);
            path_to_ino_[newp] = moving;
            if (auto mit = inodes_.find(moving); mit != inodes_.end() && mit->second->is_dir) {
                std::string pref = oldp + "/";
                std::vector<std::pair<std::string, uint64_t>> moved;
                for (auto it = path_to_ino_.begin(); it != path_to_ino_.end(); ) {
                    if (it->first.rfind(pref, 0) == 0) {
                        moved.emplace_back(newp + "/" + it->first.substr(pref.size()), it->second);
                        it = path_to_ino_.erase(it);
                    } else ++it;
                }
                for (auto& kv : moved) path_to_ino_[kv.first] = kv.second;
            }
        } else if (op == JOP_UNLINK || op == JOP_RMDIR) {
            std::string path;
            if (!get_str(data, len, p, path)) return;
            if (auto it = path_to_ino_.find(path); it != path_to_ino_.end()) {
                uint64_t ino = it->second; path_to_ino_.erase(it);
                if (op == JOP_RMDIR) inodes_.erase(ino);
                else if (auto iit = inodes_.find(ino); iit != inodes_.end())
                    unlink_inode_locked(iit->second.get(), mode);
            }
        } else if (op == JOP_CHMOD) {
            std::string path; uint32_t mode_bits = 0;
            if (!get_str(data, len, p, path) || !get_u32(data, len, p, mode_bits)) return;
            if (auto it = path_to_ino_.find(path); it != path_to_ino_.end())
                if (auto iit = inodes_.find(it->second); iit != inodes_.end())
                    iit->second->mode = (iit->second->mode & S_IFMT) | (mode_bits & 07777);
        } else if (op == JOP_FENCE) {
            uint64_t fep = 0, fown = 0, paxos_ep = 0;
            if (get_u64(data, len, p, fep) && get_u64(data, len, p, fown)) {
                uint64_t seen_ep = get_u64(data, len, p, paxos_ep) ? paxos_ep : fep;
                if (seen_ep > observed_paxos_epoch_) observed_paxos_epoch_ = seen_ep;
            }
        }
    }

    int append_journal_mem(uint16_t op, const std::vector<uint8_t>& payload) {
        if (fenced_) return EIO;
        if (!writable_ || !meta_obj_) return EROFS;
        size_t rec_total = sizeof(JournalRecHeader) + payload.size();
        if (sizeof(JournalBlockHeader) + rec_total > kPageSize) return ENAMETOOLONG;
        const bool rollover = sizeof(JournalBlockHeader) + cur_blk_used_ + rec_total > kPageSize;
        const uint64_t target = cur_blk_idx_ + (rollover ? 1 : 0);
        if (kJournalOff + (target + 1) * kPageSize > meta_alloc_size_) {
            if (!cfg_.direct_osts.empty()) {
                fprintf(stderr, "[rawstor-pgfsd] direct mode: meta_obj cap reached (no resize)\n");
                return ENOSPC;
            }
            in_sync_slowpath_++;
            while (meta_flush_inflight_) rawio_wait_timeout(queue_, 5);
            if (!dirty_pages_.empty()) flush_meta_sync(true);
            uint64_t new_sz = meta_alloc_size_ + kMetaInitSize;
            int err = fenced_ ? EIO : rs_flush_sync(meta_obj_);
            if (!err) { rs_close(meta_obj_); err = rs_resize(meta_uuid_, new_sz); }
            if (!err) err = rs_open(meta_uuid_, false, &meta_obj_);
            in_sync_slowpath_--;
            if (err) return err;
            meta_alloc_size_ = new_sz;
            if (fenced_ || !writable_ || !meta_obj_) return EIO;
        }

        // A failed rollover must leave the previous page available for smaller records.
        if (rollover) {
            cur_blk_idx_ = target;
            cur_blk_gen_ = cur_blk_used_ = 0;
            memset(cur_blk_buf_, 0, kPageSize);
        }
        JournalRecHeader rh { ++last_seqno_, op, 0, (uint32_t)payload.size() };
        uint8_t* dst = cur_blk_buf_ + sizeof(JournalBlockHeader) + cur_blk_used_;
        memcpy(dst, &rh, sizeof(rh));
        if (!payload.empty()) memcpy(dst + sizeof(rh), payload.data(), payload.size());
        cur_blk_used_ += (uint32_t)rec_total;
        cur_blk_gen_++;

        JournalBlockHeader bh { kJBlkMagic, cur_blk_idx_, cur_blk_gen_, cur_blk_used_, 0, 0 };
        memcpy(cur_blk_buf_, &bh, sizeof(bh));
        bh.checksum = calc_jblk_checksum(cur_blk_buf_, cur_blk_used_);
        memcpy(cur_blk_buf_, &bh, sizeof(bh));
        memcpy(dirty_pages_[cur_blk_idx_].data(), cur_blk_buf_, kPageSize);
        update_meta_sync_flag();
        return 0;
    }

    void finish_meta_flush(int err, bool cleared_unsynced) {
        meta_flush_inflight_ = false;
        if (err == 0) {
            inflight_dirty_pages_.clear();
            if (cleared_unsynced) {
                meta_unsynced_ = false;
                durable_seqno_ = std::max(durable_seqno_, inflight_max_seqno_);
            } else {
                meta_unsynced_ = true;
            }
        } else {
            // Restore failed pages unless a newer version is already queued.
            for (auto& kv : inflight_dirty_pages_) {
                dirty_pages_.try_emplace(kv.first, kv.second);
            }
            inflight_dirty_pages_.clear();
            meta_unsynced_ = true;
        }
        update_meta_sync_flag();
        auto waiters = std::move(meta_waiters_cur_);
        for (auto& cb : waiters) cb(err);
        if (err == 0 || !meta_waiters_next_.empty()) maybe_start_meta_flush();
    }

    void maybe_start_meta_flush() {
        if (meta_flush_inflight_ || fenced_ || !writable_ || !meta_obj_) return;
        bool has_dirty = !dirty_pages_.empty(), need_sync = meta_next_need_sync_;
        if (!has_dirty && !(need_sync && meta_unsynced_)) {
            auto waiters = std::move(meta_waiters_next_);
            meta_next_need_sync_ = false;
            update_meta_sync_flag();
            for (auto& cb : waiters) cb(0);
            return;
        }

        meta_waiters_cur_ = std::move(meta_waiters_next_);
        meta_cur_was_sync_ = need_sync;
        meta_next_need_sync_ = false;
        meta_flush_inflight_ = true;
        inflight_max_seqno_ = last_seqno_;
        update_meta_sync_flag();

        if (!has_dirty) {
            auto fcb = [](ssize_t res, void* d) -> int {
                static_cast<PgfsDaemon*>(d)->finish_meta_flush(res < 0 ? (int)(-res) : 0, true);
                return 0;
            };
            if (int rc = rawstor_object_flush(meta_obj_, fcb, this); rc != 0) finish_meta_flush(-rc, false);
            return;
        }

        uint64_t first_blk = dirty_pages_.begin()->first, last_blk = dirty_pages_.rbegin()->first;
        meta_write_buf_.assign((size_t)(last_blk - first_blk + 1) * kPageSize, 0);
        for (const auto& kv : dirty_pages_)
            memcpy(meta_write_buf_.data() + (size_t)(kv.first - first_blk) * kPageSize, kv.second.data(), kPageSize);
        inflight_dirty_pages_.swap(dirty_pages_);
        dirty_pages_.clear();

        auto wcb = [](size_t n, int err, void* d) -> int {
            auto* s = static_cast<PgfsDaemon*>(d);
            if (!err && n != s->meta_write_buf_.size()) err = EIO;
            s->finish_meta_flush(err, s->meta_cur_was_sync_);
            return 0;
        };
        if (int e = check_paxos_write(); e) {
            finish_meta_flush(e, false);
            return;
        }
        if (int rc = rawstor_object_pwrite(meta_obj_, meta_write_buf_.data(), meta_write_buf_.size(),
                                           kJournalOff + first_blk * kPageSize, meta_cur_was_sync_, wcb, this); rc != 0)
            finish_meta_flush(-rc, false);
    }

    void flush_meta_async(bool need_sync, std::function<void(int)> cb) {
        if (fenced_) { cb(EIO); return; }
        if (dirty_pages_.empty() && !meta_flush_inflight_ && (!need_sync || !meta_unsynced_)) { cb(0); return; }
        meta_waiters_next_.push_back(std::move(cb));
        if (need_sync) meta_next_need_sync_ = true;
        update_meta_sync_flag();
        maybe_start_meta_flush();
    }

    int flush_meta_sync(bool need_sync) {
        bool done = false; int err = 0;
        in_sync_slowpath_++;
        flush_meta_async(need_sync, [&](int e) { err = e; done = true; });
        while (!done) rawio_wait_timeout(queue_, 5);
        in_sync_slowpath_--;
        return err;
    }

    int verify_journal_tail_zero_sync(uint64_t zero_blk_idx, uint64_t scan_start_blk) {
        constexpr size_t kZeroScanBatch = 256; // 1 MiB per read
        std::vector<uint8_t> zbuf(kZeroScanBatch * kPageSize);
        uint64_t idx = scan_start_blk;
        for (;;) {
            uint64_t off = kJournalOff + idx * kPageSize;
            if (off >= meta_alloc_size_) return 0;
            size_t to_read = (size_t)std::min<uint64_t>(zbuf.size(), meta_alloc_size_ - off);
            if (int err = rs_pread_sync(meta_obj_, zbuf.data(), to_read, off); err != 0) return err;
            size_t nblks = to_read / kPageSize;
            for (size_t i = 0; i < nblks; ++i) {
                if (!page_all_zero(zbuf.data() + i * kPageSize, kPageSize)) {
                    fprintf(stderr,
                            "[rawstor-pgfsd] all-zero corrupt journal block %llu followed by non-zero block %llu on disk '%s'\n",
                            (unsigned long long)zero_blk_idx, (unsigned long long)(idx + i), disk_name_.c_str());
                    return EIO;
                }
            }
            idx += nblks;
            if (nblks < kZeroScanBatch) return 0;
        }
    }

    int zero_inode_tail_sync(uint64_t ino_id, uint64_t from_off) {
        uint64_t tail_end = align_up(from_off, kExtentUnit);
        if (tail_end <= from_off) {
            std::unique_lock<std::shared_mutex> lk(ns_mu_);
            if (auto* n = find_inode_shared(ino_id)) n->tail_needs_zero = false;
            return 0;
        }
        if (int e = ensure_data_obj_ready(); e != 0) return e;
        std::vector<IoSeg> segs;
        {
            std::shared_lock<std::shared_mutex> lk(ns_mu_);
            auto* n = find_inode_shared(ino_id);
            if (!n) return 0;
            map_range_to_segs(n, from_off, (size_t)(tail_end - from_off), segs);
        }
        for (const auto& s : segs) {
            if (s.phys_off != UINT64_MAX) {
                if (int ze = rs_write_zeroes_sync(data_obj_, s.len, s.phys_off, false, true); ze != 0)
                    return ze;
            }
        }
        {
            std::unique_lock<std::shared_mutex> lk(ns_mu_);
            if (auto* n = find_inode_shared(ino_id)) {
                if (n->logical_size == from_off) n->tail_needs_zero = false;
            }
        }
        return 0;
    }

    int ensure_tail_zeroed(Inode*& ino, int missing_err = EBADF) {
        if (!ino->tail_needs_zero) return 0;
        uint64_t ino_id = ino->ino;
        uint64_t from_off = ino->logical_size;
        in_sync_slowpath_++;
        int ze = flush_meta_sync(true);
        if (ze == 0) {
            barrier_workers_sync(Barrier::Drain);
            ze = zero_inode_tail_sync(ino_id, from_off);
        }
        in_sync_slowpath_--;
        if (ze != 0) return ze;
        std::shared_lock<std::shared_mutex> lk(ns_mu_);
        ino = find_inode_shared(ino_id);
        return ino ? 0 : missing_err;
    }

    int refresh_meta_from_storage(bool full_replay, bool require_nonempty = false) {
        if (!meta_obj_) return ENOENT;
        if (full_replay) {
            startup_retained_inos_.clear();
            {
                std::shared_lock<std::shared_mutex> lk(ns_mu_);
                for (const auto& kv : fds_) startup_retained_inos_.insert(kv.second.ino);
            }
            reset_namespace();
            last_seqno_ = cur_blk_idx_ = cur_blk_gen_ = cur_blk_used_ = 0;
            memset(cur_blk_buf_, 0, kPageSize);
        }
        uint64_t scan_idx = cur_blk_idx_;
        bool first_iter = !full_replay;
        for (;;) {
            uint64_t off = kJournalOff + scan_idx * kPageSize;
            if (off >= meta_alloc_size_) {
                RawstorObjectSpec spec {};
                if (int serr = rs_spec(meta_uuid_, spec); serr != 0) return serr;
                if (spec.size <= meta_alloc_size_) break;
                rs_close(meta_obj_);
                if (int err = rs_open(meta_uuid_, !writable_, &meta_obj_); err != 0) return err;
                meta_alloc_size_ = spec.size;
            }
            size_t batch = first_iter ? 2 : 16; first_iter = false;
            size_t to_read = (size_t)std::min<uint64_t>(batch * kPageSize, meta_alloc_size_ - off);
            std::vector<uint8_t> buf(to_read);
            if (int err = rs_pread_sync(meta_obj_, buf.data(), to_read, off); err != 0) return err;

            size_t nblks = to_read / kPageSize;
            bool stopped = false;
            const ReplayMode rmode = full_replay ? ReplayMode::StartupFull : ReplayMode::LiveIncremental;
            auto valid_jblk = [](const uint8_t* p, uint64_t idx, JournalBlockHeader& out) -> bool {
                memcpy(&out, p, sizeof(out));
                return out.magic == kJBlkMagic && out.block_idx == idx &&
                       out.used_bytes > 0 && out.used_bytes <= kPageSize - sizeof(JournalBlockHeader) &&
                       calc_jblk_checksum(p, out.used_bytes) == out.checksum;
            };
            uint8_t retry_page[kPageSize];
            for (size_t i = 0; i < nblks; ++i) {
                const uint8_t* page = buf.data() + i * kPageSize;
                JournalBlockHeader bh {};
                if (page_all_zero(page, kPageSize)) {
                    if (!full_replay && scan_idx == cur_blk_idx_ && cur_blk_used_ > 0) {
                        // A block we already replayed earlier must never revert to all-zero.
                        usleep(2000);
                        if (rs_pread_sync(meta_obj_, retry_page, kPageSize, kJournalOff + scan_idx * kPageSize) == 0 &&
                            valid_jblk(retry_page, scan_idx, bh)) {
                            page = retry_page;
                        } else {
                            fprintf(stderr,
                                    "[rawstor-pgfsd] established journal block %llu read as all-zero on disk '%s'\n",
                                    (unsigned long long)scan_idx, disk_name_.c_str());
                            return EIO;
                        }
                    } else {
                        for (size_t j = i + 1; j < nblks; ++j) {
                            if (!page_all_zero(buf.data() + j * kPageSize, kPageSize)) {
                                fprintf(stderr,
                                        "[rawstor-pgfsd] all-zero journal block %llu followed by non-zero block %llu on disk '%s'\n",
                                        (unsigned long long)scan_idx, (unsigned long long)(scan_idx + (j - i)),
                                        disk_name_.c_str());
                                return EIO;
                            }
                        }
                        if (full_replay) {
                            if (int zerr = verify_journal_tail_zero_sync(scan_idx, scan_idx + (nblks - i)); zerr != 0)
                                return zerr;
                        }
                        stopped = true;
                        break;
                    }
                }
                if (page != retry_page && !valid_jblk(page, scan_idx, bh)) {
                    bool recovered = false;
                    if (!full_replay) {
                        // Live RO incremental refresh may observe a page while
                        // the primary updates it; re-read once before failing.
                        usleep(2000);
                        if (rs_pread_sync(meta_obj_, retry_page, kPageSize, kJournalOff + scan_idx * kPageSize) == 0) {
                            if (page_all_zero(retry_page, kPageSize) && !(scan_idx == cur_blk_idx_ && cur_blk_used_ > 0)) {
                                stopped = true; break;
                            }
                            if (valid_jblk(retry_page, scan_idx, bh)) {
                                page = retry_page;
                                recovered = true;
                            }
                        }
                    }
                    if (!recovered) {
                        fprintf(stderr, "[rawstor-pgfsd] corrupt journal block %llu on disk '%s' (magic=0x%llx blk=%llu used=%u)\n",
                                (unsigned long long)scan_idx, disk_name_.c_str(),
                                (unsigned long long)bh.magic, (unsigned long long)bh.block_idx, bh.used_bytes);
                        return EIO;
                    }
                }
                size_t rpos = sizeof(JournalBlockHeader), rend = rpos + bh.used_bytes;
                while (rpos + sizeof(JournalRecHeader) <= rend) {
                    JournalRecHeader rh {}; memcpy(&rh, page + rpos, sizeof(rh));
                    rpos += sizeof(rh);
                    if (rpos + rh.payload_len > rend) {
                        fprintf(stderr, "[rawstor-pgfsd] truncated journal record in block %llu on disk '%s'\n",
                                (unsigned long long)scan_idx, disk_name_.c_str());
                        return EIO;
                    }
                    if (full_replay || rh.seqno > last_seqno_) {
                        if (rh.seqno != last_seqno_ + 1) {
                            fprintf(stderr,
                                    "[rawstor-pgfsd] discontinuous journal seqno in block %llu on disk '%s' (got=%llu expected=%llu)\n",
                                    (unsigned long long)scan_idx, disk_name_.c_str(),
                                    (unsigned long long)rh.seqno, (unsigned long long)(last_seqno_ + 1));
                            return EIO;
                        }
                        apply_journal_record(rh.op, page + rpos, rh.payload_len, rmode);
                        last_seqno_ = rh.seqno;
                    }
                    rpos += rh.payload_len;
                }
                if (rpos != rend) {
                    fprintf(stderr, "[rawstor-pgfsd] trailing corrupt bytes in journal block %llu on disk '%s'\n",
                            (unsigned long long)scan_idx, disk_name_.c_str());
                    return EIO;
                }
                cur_blk_idx_ = scan_idx++; cur_blk_gen_ = bh.gen; cur_blk_used_ = bh.used_bytes;
                memcpy(cur_blk_buf_, page, kPageSize);
            }
            if (stopped) break;
        }
        if (full_replay) {
            const uint64_t replayed_blks = (last_seqno_ > 0) ? (cur_blk_idx_ + 1) : 0;
            if (require_nonempty && replayed_blks == 0) {
                fprintf(stderr, "[rawstor-pgfsd] established disk '%s' has empty/zeroed journal block 0\n",
                        disk_name_.c_str());
                return EIO;
            }
            if (replayed_blks < min_journal_blks_ || last_seqno_ < min_seqno_) {
                fprintf(stderr,
                        "[rawstor-pgfsd] journal truncated/zeroed below durable watermark on disk '%s' "
                        "(replayed_blks=%llu min_blks=%llu seqno=%llu min_seqno=%llu)\n",
                        disk_name_.c_str(),
                        (unsigned long long)replayed_blks, (unsigned long long)min_journal_blks_,
                        (unsigned long long)last_seqno_, (unsigned long long)min_seqno_);
                return EIO;
            }
        }
        durable_seqno_ = std::max(durable_seqno_, last_seqno_);
        if (full_replay) {
            startup_retained_inos_.clear();
            std::unique_lock<std::shared_mutex> lk(ns_mu_);
            rebuild_open_fds_locked();
            for (auto it = inodes_.begin(); it != inodes_.end(); ) {
                if (it->second->unlinked && it->second->open_fds == 0) it = inodes_.erase(it);
                else ++it;
            }
        }
        last_ro_refresh_ms_ = now_mono_ms();
        return 0;
    }

    int maybe_ro_refresh(int64_t age_ms) {
        if (!writable_ && now_mono_ms() - last_ro_refresh_ms_ >= age_ms) return refresh_meta_from_storage(false);
        return 0;
    }

    int ensure_data_obj_ready() {
        if (data_obj_ && !data_needs_reopen_) return 0;
        in_sync_slowpath_++;
        rs_close(data_obj_);
        int err = rs_open(data_uuid_, !writable_, &data_obj_);
        if (err == 0) data_needs_reopen_ = false;
        in_sync_slowpath_--;
        return err;
    }

    int do_mount(const std::string& disk_name, int mnt_flags, bool is_remount) {
        std::string dname = disk_name.empty() ? cfg_.default_disk : disk_name;
        if (!dname.empty() && dname[0] == '/') dname.erase(0, 1);
        if (auto sl = dname.find('/'); sl != std::string::npos) dname.resize(sl);
        bool want_rw = (mnt_flags & PGFS_MNT_RDWR) != 0;
        bool force = (mnt_flags & PGFS_MNT_PAXOS_BYFORCE) != 0;

        fprintf(stderr, "[rawstor-pgfsd] %s disk='%s' flags=0x%x (rw=%d force=%d)\n",
                is_remount ? "REMOUNT" : "MOUNT", dname.c_str(), mnt_flags, want_rw ? 1 : 0, force ? 1 : 0);

        if (mounted_ && !is_remount && !is_fenced() && disk_name_ == dname &&
            (writable_ == want_rw || ((mnt_flags & PGFS_MNT_TOOL) && !want_rw))) {
            return writable_ ? verify_lease_before_write() : refresh_meta_from_storage(false);
        }

        {
            std::shared_lock<std::shared_mutex> lk(ns_mu_);
            if (mounted_ && disk_name_ != dname && !fds_.empty()) {
                fprintf(stderr, "[rawstor-pgfsd] refusing disk switch '%s' -> '%s' while %zu fd(s) are open\n",
                        disk_name_.c_str(), dname.c_str(), fds_.size());
                return EBUSY;
            }
        }

        // In CASPaxos mode without explicit --direct or --mds, pull OST list from cluster state.
        if (paxos_coord_ && cfg_.direct_osts.empty() && cfg_.mds_uri.empty()) {
            pgfs::PolarClusterState st {};
            if (paxos_coord_->read_state(st) == 0 && st.ost_list[0] != '\0') {
                std::unique_lock<std::shared_mutex> lk(ns_mu_);
                cfg_.direct_osts_csv = st.ost_list;
                cfg_.direct_osts = split_csv(cfg_.direct_osts_csv);
            }
        }

        const std::string target_meta_uuid = deterministic_uuid("rawstor-pgfs-meta-v2:" + dname);
        const std::string target_data_uuid = deterministic_uuid("rawstor-pgfs-data-v2:" + dname);
        if (paxos_coord_ && cfg_.direct_osts.empty() && cfg_.mds_uri.empty()) return ENODEV;
        if (paxos_coord_ && mounted_ && writable_ && want_rw && !is_fenced() &&
            disk_name_ == dname) return verify_lease_before_write();

        // Acquire CASPaxos Primary lease BEFORE tearing down any existing RO mount.
        // That way, a losing RO replica in a concurrent promote stays mounted and healthy.
        uint64_t paxos_won_epoch = 0;
        uint64_t prev_paxos_lease_ms = 0;

        int64_t paxos_acq_ms = 0;
        if (paxos_coord_) {
            if (want_rw) {
                paxos_acq_ms = now_mono_ms();
                pgfs::PolarClusterState st {};
                uint64_t exp_ep = (is_remount || force) ? observed_paxos_epoch_ : 0;
                int perr = paxos_coord_->acquire_primary(
                    cfg_.lease_ms, is_remount || force, exp_ep,
                    target_meta_uuid, target_data_uuid, cfg_.direct_osts_csv, st,
                    &prev_paxos_lease_ms, !cfg_.fence_cmd.empty() || cfg_.allow_unsafe_timed_takeover
                );
                if (perr != 0) {
                    // EBUSY returns a quorum-decided state. A winner may have
                    // failed before journaling its epoch. Keep this request
                    // refused and use that epoch only on a subsequent retry.
                    if (perr == EBUSY && st.epoch > observed_paxos_epoch_)
                        observed_paxos_epoch_ = st.epoch;
                    fprintf(stderr, "[rawstor-pgfsd] CASPaxos acquire_primary REFUSED (err=%d cluster_epoch=%llu owner=%llu)\n",
                            perr, (unsigned long long)st.epoch, (unsigned long long)st.primary_hostid);
                    return perr;
                }
                paxos_won_epoch = st.epoch;
                observed_paxos_epoch_ = st.epoch;
                fprintf(stderr, "[rawstor-pgfsd] CASPaxos acquire_primary WON epoch=%llu host_id=%llu bootstrap_gen=%llu\n",
                        (unsigned long long)st.epoch, (unsigned long long)cfg_.host_id,
                        (unsigned long long)st.bootstrap_gen);
            } else {
                pgfs::PolarClusterState st {};
                int rerr = paxos_coord_->read_state(st);
                if (rerr != 0) {
                    fprintf(stderr, "[rawstor-pgfsd] CASPaxos RO read_state FAILED (err=%d)\n", rerr);
                    return rerr;
                }
                if (st.bootstrap_gen && (target_meta_uuid != st.meta_uuid ||
                    target_data_uuid != st.data_uuid || cfg_.direct_osts_csv != st.ost_list))
                    return EINVAL;
                if (st.epoch > observed_paxos_epoch_) {
                    observed_paxos_epoch_ = st.epoch;
                }
            }
        }

        // Isolate every older epoch, including owners that never wrote
        // LeaseBlock. Keep the current RO mount intact if isolation fails.
        if (paxos_won_epoch > 1) {
            if (int e = require_fence_policy("CASPaxos takeover"); e) return e;
            if (!cfg_.fence_cmd.empty()) {
                if (int e = run_external_fence_cmd(paxos_won_epoch - 1, 0,
                        paxos_won_epoch, cfg_.host_id, true, dname.c_str()); e) return e;
            }
            pgfs::PolarClusterState renewed {};
            paxos_acq_ms = now_mono_ms();
            if (int e = paxos_coord_->renew_lease(paxos_won_epoch, renewed); e) return e;
        }

        bool mount_committed = false;
        struct Guard {
            PgfsDaemon* s;
            bool& committed;
            explicit Guard(PgfsDaemon* p, bool& c) : s(p), committed(c) {
                s->in_sync_slowpath_++;
                s->remounting_atomic_.store(true, std::memory_order_release);
            }
            ~Guard() {
                if (!committed) {
                    s->mounted_ = false;
                    s->writable_ = false;
                    s->mounted_atomic_.store(false, std::memory_order_release);
                    s->writable_atomic_.store(false, std::memory_order_release);
                    s->set_paxos_epoch_state(0, 0, false);
                    s->close_storage_objects();
                }
                s->remounting_atomic_.store(false, std::memory_order_release);
                s->in_sync_slowpath_--;
                for (auto& w : s->workers_) w->kick();
            }
        } guard(this, mount_committed);

        const bool was_mounted = mounted_;
        mounted_ = false;
        mounted_atomic_.store(false, std::memory_order_release);
        int close_err = close_workers_sync();
        drain_all_inflight();
        if (close_err) {
            close_storage_objects();
            return close_err;
        }
        if (was_mounted && writable_) {
            if (int ferr = flush_and_release_writable_mount("remount-teardown"); ferr != 0) {
                close_storage_objects();
                return ferr;
            }
        }
        close_storage_objects();
        fail_grow_waiters(EIO);
        grow_unsupported_ = false; grow_retry_after_ms_ = 0;
        meta_flushed_write_seq_.store(meta_dirty_write_seq_.load(std::memory_order_relaxed), std::memory_order_release);
        dirty_pages_.clear(); inflight_dirty_pages_.clear(); deferred_frees_.clear(); unzeroed_extents_.clear();
        truncated_inodes_.clear(); startup_retained_inos_.clear();
        fenced_ = false; fenced_atomic_.store(false, std::memory_order_release);
        set_paxos_epoch_state(
            want_rw ? paxos_won_epoch : 0,
            (want_rw && paxos_won_epoch > 0 && cfg_.lease_ms > 0) ? (paxos_acq_ms + (int64_t)cfg_.lease_ms) : 0,
            true
        );
        meta_unsynced_ = false; update_meta_sync_flag();
        min_journal_blks_ = 0; min_seqno_ = 0;
        my_epoch_ = 0; my_owner_id_ = 0;
        last_seqno_ = durable_seqno_ = inflight_max_seqno_ = 0;
        cur_blk_idx_ = cur_blk_gen_ = cur_blk_used_ = 0;
        memset(cur_blk_buf_, 0, kPageSize);

        {
            std::unique_lock<std::shared_mutex> lk(ns_mu_);
            disk_name_ = dname;
            meta_uuid_ = target_meta_uuid;
            data_uuid_ = target_data_uuid;
        }
        writable_ = want_rw;
        writable_atomic_.store(want_rw, std::memory_order_release);

        // Direct mounts use the consensus epoch in place of MDS claim objects. For fresh mounts
        // where meta_obj does not exist yet, claim epoch 1 BEFORE creating
        // meta_obj so two concurrent initializers cannot both bypass fencing.
        RawstorObjectSpec mspec {}, dspec {};
        LeaseBlock old_lb {};
        LeaseState old_lease_state = LeaseState::Empty;
        bool has_old = false;
        bool saw_contended_claim = false;
        uint64_t prev_lease_epoch = 0;
        uint64_t target_epoch = 0;
        std::vector<LeaseOwner> pending_unfenced;

        auto collect_unfenced = [&](const LeaseBlock& lb) -> int {
            auto add_owner = [&](uint64_t ep, uint64_t oid) -> bool {
                if (oid == 0) return true;
                for (const auto& existing : pending_unfenced) {
                    if (existing.epoch == ep && existing.owner_id == oid) return true;
                }
                if (pending_unfenced.size() >= kMaxUnfencedOwners) return false;
                pending_unfenced.push_back({ ep, oid });
                return true;
            };
            for (uint32_t i = 0; i < lb.unfenced_count; ++i) {
                if (!add_owner(lb.unfenced[i].epoch, lb.unfenced[i].owner_id)) return EIO;
            }
            if (!add_owner(lb.epoch, lb.owner_id)) return EIO;
            return 0;
        };

        auto acquire_epoch_claim = [&](uint64_t start_epoch) -> int {
            if (paxos_coord_) {
                target_epoch = paxos_won_epoch;
                return target_epoch < start_epoch ? ESTALE : renew_claim_sync(target_epoch);
            }
            target_epoch = std::max<uint64_t>(start_epoch, 1);
            for (int race_round = 0; race_round < 64; ++race_round) {
                int cerr = rs_create(claim_uuid_for_epoch(target_epoch), kPageSize, kPageSize);
                if (cerr == 0) return 0;
                if (cerr != EEXIST) return cerr;

                // Another contender claimed this epoch (or an earlier mount
                // failed/crashed after creating it). Fail closed without
                // disturbing the active claimant unless external fencing (or
                // explicit unsafe timed takeover for local testing) is set.
                saw_contended_claim = true;
                if (int ferr = require_fence_policy("contended RW mount"); ferr != 0) return ferr;

                // Advance past any number of retained historical claims in
                // O(log N) via exponential probing + binary search so repeated
                // failed takeovers can never permanently exhaust claim discovery.
                uint64_t lo = target_epoch;
                if (meta_obj_) {
                    LeaseBlock cur_lb {}; LeaseState cur_st = LeaseState::Empty;
                    if (read_lease_sync(cur_lb, cur_st) == 0 && cur_st == LeaseState::Valid &&
                        cur_lb.epoch > lo) {
                        lo = cur_lb.epoch;
                    }
                }
                RawstorObjectSpec probe {};
                uint64_t step = 1;
                uint64_t hi = lo + step;
                for (;;) {
                    int serr = rs_spec(claim_uuid_for_epoch(hi), probe);
                    if (serr == ENOENT) break;
                    if (serr != 0) return serr;
                    lo = hi;
                    if (step < (1ULL << 30)) step <<= 1;
                    if (UINT64_MAX - lo <= step) return EOVERFLOW;
                    hi = lo + step;
                }
                while (lo + 1 < hi) {
                    uint64_t mid = lo + (hi - lo) / 2;
                    int serr = rs_spec(claim_uuid_for_epoch(mid), probe);
                    if (serr == 0) lo = mid;
                    else if (serr == ENOENT) hi = mid;
                    else return serr;
                }
                target_epoch = hi;
            }
            return EBUSY;
        };

        if (want_rw) my_owner_id_ = paxos_coord_ ? cfg_.host_id : random_u64();
        if (paxos_won_epoch) {
            if (int e = renew_claim_sync(paxos_won_epoch); e) return e;
        }
        std::vector<LeaseOwner> fenced_owners;
        auto already_fenced = [&](uint64_t ep, uint64_t oid) {
            for (const auto& f : fenced_owners)
                if (f.epoch == ep && f.owner_id == oid) return true;
            return false;
        };
        auto fence_owner = [&](uint64_t ep, uint64_t oid, uint64_t new_ep, bool contended) -> int {
            if (int ferr = run_external_fence_cmd(ep, oid, new_ep, my_owner_id_, contended); ferr != 0)
                return ferr;
            fenced_owners.push_back({ ep, oid });
            return 0;
        };

        int err = rs_spec(meta_uuid_, mspec);
        if (err == ENOENT) {
            if (!want_rw) return ENOENT;
            if ((err = acquire_epoch_claim(1)) != 0) return err;
            if ((err = verify_claim_active_sync(target_epoch)) != 0) {
                fprintf(stderr, "[rawstor-pgfsd] fresh-init claim epoch=%llu superseded before meta creation\n",
                        (unsigned long long)target_epoch);
                return err;
            }
            int cerr = rs_create(meta_uuid_, kMetaInitSize, kMetaChunkSize);
            if (cerr == 0) {
                meta_alloc_size_ = kMetaInitSize;
            } else if (cerr == EEXIST) {
                saw_contended_claim = true;
                if ((err = require_fence_policy("contended meta_obj creation")) != 0) return err;
                if ((err = rs_spec(meta_uuid_, mspec)) != 0) return err;
                meta_alloc_size_ = mspec.size;
            } else return cerr;

            if ((err = rs_open(meta_uuid_, false, &meta_obj_)) != 0) return err;
        } else if (err == 0) {
            meta_alloc_size_ = mspec.size;
            if ((err = rs_open(meta_uuid_, !want_rw, &meta_obj_)) != 0) return err;
            if ((err = read_lease_sync(old_lb, old_lease_state)) != 0) return err;
            if (old_lease_state == LeaseState::Corrupt) {
                fprintf(stderr, "[rawstor-pgfsd] corrupt lease block on disk '%s'\n", disk_name_.c_str());
                return EIO;
            }
            has_old = (old_lease_state == LeaseState::Valid);
            if (has_old) {
                min_journal_blks_ = old_lb.min_journal_blks;
                min_seqno_ = old_lb.min_seqno;
                if (want_rw) {
                    if ((err = collect_unfenced(old_lb)) != 0) {
                        fprintf(stderr, "[rawstor-pgfsd] unfenced owner list overflow on disk '%s'\n", disk_name_.c_str());
                        return err;
                    }
                }
            }
            if (want_rw) {
                prev_lease_epoch = has_old ? old_lb.epoch : 0;
                if (!pending_unfenced.empty()) {
                    if ((err = require_fence_policy("active takeover")) != 0) return err;
                    // Fence known active/unfenced owners BEFORE creating our MDS
                    // epoch claim so a failed fence hook cannot revoke the live
                    // owner's claim authority.
                    if (!paxos_coord_ && !cfg_.fence_cmd.empty()) {
                        for (const auto& u : pending_unfenced) {
                            if ((err = fence_owner(u.epoch, u.owner_id, prev_lease_epoch + 1, false)) != 0)
                                return err;
                        }
                    }
                }
                if ((err = acquire_epoch_claim(prev_lease_epoch + 1)) != 0) return err;
            }
        } else {
            return err;
        }

        if (want_rw) {
            // Verify our claim is still the highest epoch BEFORE re-reading
            // LeaseBlock for authoritative owner discovery. Because historical
            // epoch claim objects are never deleted, once claim(target_epoch)
            // exists no lower epoch can pass verify_claim_active_sync() or
            // begin admitting new writes.
            if ((err = verify_claim_active_sync(target_epoch)) != 0) {
                fprintf(stderr, "[rawstor-pgfsd] claim epoch=%llu superseded before owner discovery\n",
                        (unsigned long long)target_epoch);
                return err;
            }

            // Re-read LeaseBlock AFTER acquiring claim(target_epoch) so any
            // competing writer that mounted between our initial read and our
            // claim creation is discovered and merged into pending_unfenced.
            LeaseBlock post_lb {}; LeaseState post_state = LeaseState::Empty;
            if ((err = read_lease_sync(post_lb, post_state)) != 0) return err;
            if (post_state == LeaseState::Corrupt) {
                fprintf(stderr, "[rawstor-pgfsd] corrupt lease block on post-claim read for disk '%s'\n",
                        disk_name_.c_str());
                return EIO;
            }
            if (post_state == LeaseState::Valid) {
                if (post_lb.epoch >= target_epoch) {
                    fprintf(stderr,
                            "[rawstor-pgfsd] claim epoch=%llu behind durable LeaseBlock epoch=%llu on disk '%s'\n",
                            (unsigned long long)target_epoch, (unsigned long long)post_lb.epoch,
                            disk_name_.c_str());
                    return ESTALE;
                }
                if ((err = collect_unfenced(post_lb)) != 0) {
                    fprintf(stderr, "[rawstor-pgfsd] unfenced owner list overflow on disk '%s'\n",
                            disk_name_.c_str());
                    return err;
                }
                if (!has_old || post_lb.epoch >= old_lb.epoch) {
                    old_lb = post_lb;
                    has_old = true;
                }
                prev_lease_epoch = std::max(prev_lease_epoch, post_lb.epoch);
                min_journal_blks_ = std::max(min_journal_blks_, post_lb.min_journal_blks);
                min_seqno_ = std::max(min_seqno_, post_lb.min_seqno);
            }

            const bool needs_fence = !pending_unfenced.empty() || saw_contended_claim;
            if (needs_fence) {
                if ((err = require_fence_policy("fenced takeover")) != 0) return err;
            }

            my_epoch_ = target_epoch;

            // Fence any newly discovered owners (or contended claim) observed
            // after acquiring claim(target_epoch), without re-invoking the hook
            // for owners already fenced pre-claim.
            if (needs_fence && !(paxos_coord_ && !cfg_.fence_cmd.empty())) {
                if (!cfg_.fence_cmd.empty()) {
                    bool ran_post_fence = false;
                    for (const auto& u : pending_unfenced) {
                        if (already_fenced(u.epoch, u.owner_id)) continue;
                        if ((err = fence_owner(u.epoch, u.owner_id, my_epoch_, saw_contended_claim)) != 0)
                            return err;
                        ran_post_fence = true;
                    }
                    if (saw_contended_claim && !ran_post_fence) {
                        if ((err = run_external_fence_cmd(prev_lease_epoch, 0,
                                                          my_epoch_, my_owner_id_, true)) != 0)
                            return err;
                    }
                } else {
                    fprintf(stderr,
                            "[rawstor-pgfsd] WARNING: --allow-unsafe-timed-takeover active without --fence-cmd; "
                            "timed wait cannot fence already-accepted storage writes on OSTs\n");
                }
            }

            if ((err = verify_claim_active_sync(my_epoch_)) != 0) {
                fprintf(stderr, "[rawstor-pgfsd] claim epoch=%llu superseded before lease write\n",
                        (unsigned long long)my_epoch_);
                return err;
            }
            // Re-check LeaseBlock immediately before replacing it to ensure no
            // concurrent writer updated LeaseBlock to an epoch or owner we did
            // not fence.
            LeaseBlock prewrite_lb {}; LeaseState prewrite_state = LeaseState::Empty;
            if ((err = read_lease_sync(prewrite_lb, prewrite_state)) != 0) return err;
            if (prewrite_state == LeaseState::Corrupt) return EIO;
            if (prewrite_state == LeaseState::Valid) {
                if (prewrite_lb.epoch >= my_epoch_) return ESTALE;
                if (prewrite_lb.owner_id != 0) {
                    bool seen = false;
                    for (const auto& u : pending_unfenced) {
                        if (u.epoch == prewrite_lb.epoch && u.owner_id == prewrite_lb.owner_id) {
                            seen = true;
                            break;
                        }
                    }
                    if (!seen) {
                        fprintf(stderr,
                                "[rawstor-pgfsd] LeaseBlock changed to unfenced owner epoch=%llu owner=0x%llx before lease write\n",
                                (unsigned long long)prewrite_lb.epoch, (unsigned long long)prewrite_lb.owner_id);
                        return ESTALE;
                    }
                }
            }

            // Preserve BOTH the longest outstanding lease duration AND the
            // pending_unfenced owner list in LeaseBlock throughout the takeover
            // wait so a crash mid-wait or chained takeover never forgets an
            // unfenced prior owner or shortens its lease window.
            const uint64_t eff_lease_ms = std::max({cfg_.lease_ms, prev_paxos_lease_ms, has_old ? old_lb.lease_ms : uint64_t(0)});
            if ((err = write_lease_sync(my_epoch_, my_owner_id_, eff_lease_ms,
                                        min_journal_blks_, min_seqno_, pending_unfenced)) != 0) return err;

            if (needs_fence && eff_lease_ms > 0) {
                const uint64_t wait_ms = eff_lease_ms * 2 + 300;
                fprintf(stderr,
                        "[rawstor-pgfsd] fence takeover epoch=%llu owner=0x%llx "
                        "(prev_epoch=%llu prev_owner=0x%llx unfenced=%zu eff_lease=%llums contended=%d); waiting %llu ms\n",
                        (unsigned long long)my_epoch_, (unsigned long long)my_owner_id_,
                        (unsigned long long)prev_lease_epoch,
                        (unsigned long long)(has_old ? old_lb.owner_id : 0),
                        pending_unfenced.size(), (unsigned long long)eff_lease_ms,
                        saw_contended_claim ? 1 : 0, (unsigned long long)wait_ms);
                sleep_monotonic_ms(wait_ms);
            }

            // Re-verify BOTH MDS claim authority and LeaseBlock before clearing
            // unfenced owners, shortening lease_ms, formatting, or admitting writes.
            LeaseBlock verify_lb {};
            if ((err = check_owned_lease_sync(&verify_lb, false)) != 0) {
                fprintf(stderr,
                        "[rawstor-pgfsd] takeover superseded during wait "
                        "(expected epoch=%llu owner=0x%llx, saw epoch=%llu owner=0x%llx, err=%d)\n",
                        (unsigned long long)my_epoch_, (unsigned long long)my_owner_id_,
                        (unsigned long long)verify_lb.epoch, (unsigned long long)verify_lb.owner_id, err);
                return err;
            }

            // Only after external fencing (when configured) and the full takeover
            // wait have completed and been re-verified may we clear pending_unfenced
            // and record our own lease_ms.
            if (eff_lease_ms != cfg_.lease_ms || !pending_unfenced.empty()) {
                if ((err = write_lease_sync(my_epoch_, my_owner_id_, cfg_.lease_ms,
                                            min_journal_blks_, min_seqno_, {})) != 0) return err;
                if ((err = verify_claim_active_sync(my_epoch_)) != 0) return err;
            }

            int64_t t_now = now_mono_ms();
            lease_valid_until_ms_ = t_now + (int64_t)cfg_.lease_ms;
            lease_valid_until_atomic_.store(lease_valid_until_ms_, std::memory_order_release);
            last_lease_check_ms_ = t_now;
        }

        auto replay_truncated_tails = [&]() -> int {
            std::vector<std::pair<uint64_t, uint64_t>> to_zero;
            {
                std::shared_lock<std::shared_mutex> lk(ns_mu_);
                for (uint64_t ino_id : truncated_inodes_) {
                    auto it = inodes_.find(ino_id);
                    if (it != inodes_.end() && !it->second->is_dir &&
                        (!it->second->unlinked || it->second->open_fds > 0)) {
                        to_zero.emplace_back(ino_id, it->second->logical_size);
                    }
                }
            }
            for (const auto& kv : to_zero) {
                if (int ze = zero_inode_tail_sync(kv.first, kv.second); ze != 0) return ze;
            }
            truncated_inodes_.clear();
            return 0;
        };

        auto ensure_data_obj_created = [&](uint64_t init_sz) -> int {
            int cerr = rs_create(data_uuid_, init_sz, kDataChunkSize);
            if (cerr == 0) { data_alloc_size_ = init_sz; return 0; }
            if (cerr != EEXIST) return cerr;
            if (int serr = rs_spec(data_uuid_, dspec); serr != 0) return serr;
            data_alloc_size_ = dspec.size;
            return 0;
        };

        auto ensure_disk_root_dir = [&](bool flush_now) -> int {
            const std::string root_disk = "/" + disk_name_;
            bool has_root = false;
            { std::shared_lock<std::shared_mutex> lk(ns_mu_); has_root = path_to_ino_.count(root_disk) != 0; }
            if (has_root) return 0;
            std::vector<uint8_t> rpl;
            put_u64(rpl, next_ino_++); put_u32(rpl, 0700); put_str(rpl, root_disk);
            if (int jerr = append_journal_mem(JOP_MKDIR, rpl); jerr != 0) return jerr;
            apply_journal_record(JOP_MKDIR, rpl.data(), rpl.size(), ReplayMode::None);
            return flush_now ? flush_meta_sync(true) : 0;
        };

        auto queue_replayed_unzeroed = [&]() {
            for (const auto& kv : unzeroed_extents_)
                schedule_deferred_free(kv.first, kv.second, last_seqno_);
            unzeroed_extents_.clear();
        };

        Superblock existing_sb {}; SuperblockState sb_state = SuperblockState::Empty;
        if ((err = read_superblock_sync(existing_sb, sb_state)) != 0) return err;
        if (sb_state == SuperblockState::Corrupt) {
            fprintf(stderr, "[rawstor-pgfsd] corrupt superblock on disk '%s'; refusing destructive reformat\n",
                    disk_name_.c_str());
            return EIO;
        }

        if (sb_state == SuperblockState::Empty) {
            if (!want_rw) return ENOENT;

            // Inspect the first journal page to distinguish a genuinely fresh
            // disk from an interrupted format (valid block 0) or corruption.
            uint8_t jpage0[kPageSize];
            if ((err = rs_pread_sync(meta_obj_, jpage0, kPageSize, kJournalOff)) != 0) return err;
            const bool j0_empty = page_all_zero(jpage0, kPageSize);
            bool j0_valid = false;
            if (!j0_empty) {
                JournalBlockHeader bh {};
                memcpy(&bh, jpage0, sizeof(bh));
                j0_valid = (bh.magic == kJBlkMagic && bh.block_idx == 0 &&
                            bh.used_bytes > 0 && bh.used_bytes <= kPageSize - sizeof(JournalBlockHeader) &&
                            calc_jblk_checksum(jpage0, bh.used_bytes) == bh.checksum);
                if (!j0_valid) {
                    fprintf(stderr, "[rawstor-pgfsd] corrupt journal block 0 with empty superblock on disk '%s'\n",
                            disk_name_.c_str());
                    return EIO;
                }
            } else {
                // Reject empty superblock + empty block 0 if any later journal
                // block is non-zero or LeaseBlock recorded a non-zero watermark.
                if (min_journal_blks_ > 0 || min_seqno_ > 0) {
                    fprintf(stderr, "[rawstor-pgfsd] empty superblock/journal block 0 contradicts durable watermark on disk '%s'\n",
                            disk_name_.c_str());
                    return EIO;
                }
                if ((err = verify_journal_tail_zero_sync(0, 1)) != 0) return err;
            }

            // Ensure data_obj exists and initialize data_alloc_size_ BEFORE
            // seeding/replaying the free-extent pool so the initial data object
            // capacity is immediately available for allocation.
            const uint64_t init_data_sz = std::max(kDataChunkSize, align_up(cfg_.data_init_mb << 20, kDataChunkSize));
            int derr = rs_spec(data_uuid_, dspec);
            if (j0_valid) {
                if (derr == 0) {
                    data_alloc_size_ = dspec.size;
                    if ((err = refresh_meta_from_storage(true, true)) != 0) return err;
                    if (rs_spec(data_uuid_, dspec) == 0 && dspec.size > data_alloc_size_) {
                        free_pool_release(data_alloc_size_, dspec.size - data_alloc_size_);
                        data_alloc_size_ = dspec.size;
                    }
                } else if (derr == ENOENT) {
                    if ((err = refresh_meta_from_storage(true, true)) != 0) return err;
                    bool has_extents = false;
                    {
                        std::shared_lock<std::shared_mutex> lk(ns_mu_);
                        for (const auto& kv : inodes_) {
                            if (!kv.second->extents.empty()) { has_extents = true; break; }
                        }
                    }
                    if (has_extents) {
                        fprintf(stderr, "[rawstor-pgfsd] disk '%s' has journal extents but missing data object %s\n",
                                disk_name_.c_str(), data_uuid_.c_str());
                        return ENOENT;
                    }
                    if ((err = ensure_data_obj_created(init_data_sz)) != 0) return err;
                    free_pool_release(0, data_alloc_size_);
                } else {
                    return derr;
                }
            } else {
                if (derr == ENOENT) {
                    if ((err = ensure_data_obj_created(init_data_sz)) != 0) return err;
                } else if (derr == 0) {
                    data_alloc_size_ = dspec.size;
                } else {
                    return derr;
                }
                reset_namespace();
                last_seqno_ = cur_blk_idx_ = cur_blk_gen_ = cur_blk_used_ = 0;
                memset(cur_blk_buf_, 0, kPageSize);
            }

            if ((err = rs_open(data_uuid_, false, &data_obj_)) != 0) return err;
            queue_replayed_unzeroed();
            if ((err = replay_truncated_tails()) != 0) return err;

            // Re-verify claim & lease (refreshing lease_valid_until_ms_) before
            // mutating metadata so long preparation succeeds while still owned.
            if ((err = check_owned_lease_sync(nullptr, true)) != 0) return err;
            if ((err = ensure_disk_root_dir(true)) != 0) return err;
            if ((err = check_owned_lease_sync(nullptr, true)) != 0) return err;

            uint8_t sb_page[kPageSize] {};
            Superblock sb { kSuperMagic, 2, (uint32_t)kExtentUnit, {}, {}, 0 };
            strncpy(sb.disk_name, disk_name_.c_str(), sizeof(sb.disk_name) - 1);
            strncpy(sb.data_uuid, data_uuid_.c_str(), sizeof(sb.data_uuid) - 1);
            sb.checksum = XXH3_64bits(&sb, sizeof(sb) - sizeof(sb.checksum));
            memcpy(sb_page, &sb, sizeof(sb));
            if ((err = rs_pwrite_sync(meta_obj_, sb_page, kPageSize, 0, true)) != 0) return err;
            if ((err = rs_flush_sync(meta_obj_)) != 0) return err;
        } else {
            // Established filesystem: data_obj MUST already exist.
            if ((err = rs_spec(data_uuid_, dspec)) != 0) {
                fprintf(stderr, "[rawstor-pgfsd] established disk '%s' missing data object %s: %s\n",
                        disk_name_.c_str(), data_uuid_.c_str(), strerror(err));
                return err;
            }
            data_alloc_size_ = dspec.size;

            if ((err = refresh_meta_from_storage(true, true)) != 0) return err;
            if (rs_spec(data_uuid_, dspec) == 0 && dspec.size > data_alloc_size_) {
                free_pool_release(data_alloc_size_, dspec.size - data_alloc_size_);
                data_alloc_size_ = dspec.size;
            }
            if ((err = rs_open(data_uuid_, !want_rw, &data_obj_)) != 0) return err;
            if (want_rw) {
                if ((err = verify_claim_active_sync(my_epoch_)) != 0) return err;
                if ((err = replay_truncated_tails()) != 0) return err;
                if ((err = ensure_disk_root_dir(false)) != 0) return err;
                queue_replayed_unzeroed();
                std::vector<uint8_t> pl; put_u64(pl, my_epoch_); put_u64(pl, my_owner_id_);
                if (paxos_won_epoch > 0) put_u64(pl, paxos_won_epoch);
                if ((err = append_journal_mem(JOP_FENCE, pl)) != 0 || (err = flush_meta_sync(true)) != 0) return err;
            }
        }

        // Persist updated durable journal watermark once our epoch is durably
        // active and verified. Historical epoch claim objects are intentionally
        // retained so a delayed mount can never recreate and authorize an
        // obsolete epoch.
        if (want_rw) {
            if ((err = verify_claim_active_sync(my_epoch_)) != 0) return err;
            min_journal_blks_ = current_durable_journal_blks();
            min_seqno_ = std::max(min_seqno_, durable_seqno_);
            if ((err = write_lease_sync(my_epoch_, my_owner_id_, cfg_.lease_ms,
                                        min_journal_blks_, min_seqno_, {})) != 0) return err;
            if ((err = verify_claim_active_sync(my_epoch_)) != 0) return err;
        }

        if (want_rw && (err = write_system_manifest_if_configured()) != 0) return err;
        if (want_rw && paxos_coord_ && (err = check_owned_lease_sync(nullptr, true)) != 0)
            return err;
        mount_committed = true;
        mounted_ = true;
        data_alloc_size_atomic_.store(data_alloc_size_, std::memory_order_release);
        data_gen_.fetch_add(1, std::memory_order_release);
        mounted_atomic_.store(true, std::memory_order_release);
        paxos_cv_.notify_all();
        fprintf(stderr, "[rawstor-pgfsd] mounted v3 (%zu workers, 2-object extent-FS) disk='%s' data=%lluMiB rw=%d epoch=%llu seqno=%llu inodes=%zu\n",
                workers_.size(), disk_name_.c_str(), (unsigned long long)(data_alloc_size_ >> 20),
                writable_ ? 1 : 0, (unsigned long long)my_epoch_, (unsigned long long)last_seqno_, inodes_.size());
        return 0;
    }

    // ---- Meta Task Queue & Metadata RPCs ----
    bool has_pending_meta_tasks() { std::lock_guard<std::mutex> lk(meta_q_mu_); return !meta_q_.empty(); }
    static int meta_q_cb(ssize_t, void* d) {
        auto* s = static_cast<PgfsDaemon*>(d);
        uint64_t v = 0; while (read(s->meta_efd_, &v, sizeof(v)) > 0) {}
        s->arm_meta_q_poll();
        return 0;
    }
    void arm_meta_q_poll() { if (meta_efd_ >= 0 && !stop_) rawio_poll(queue_, meta_efd_, POLLIN, meta_q_cb, this); }

    void complete_meta_task(MetaTask* t, int err, int64_t ret = 0) {
        t->err = err; t->ret = ret; t->worker->post_meta_done(t);
    }

    void drain_meta_tasks() {
        if (in_sync_slowpath_ > 0) return;
        std::deque<MetaTask*> batch;
        { std::lock_guard<std::mutex> lk(meta_q_mu_); batch.swap(meta_q_); }
        for (MetaTask* t : batch) handle_meta_task(t);
    }

    std::pair<OpenFd*, Inode*> lookup_fd_shared(int fd, uint64_t req_instance_id) {
        if (req_instance_id != instance_id_) return { nullptr, nullptr };
        auto fit = fds_.find(fd);
        if (fit == fds_.end()) return { nullptr, nullptr };
        auto iit = inodes_.find(fit->second.ino);
        return iit != inodes_.end() ? std::make_pair(&fit->second, iit->second.get()) : std::make_pair(nullptr, nullptr);
    }

    Inode* writable_inode_shared(const PgfsReqHeader& req) {
        auto [ofd, ino] = lookup_fd_shared(req.fd, req.instance_id);
        return ofd && ofd->writable() ? ino : nullptr;
    }

    void handle_meta_task(MetaTask* t) {
        if (t->kind == MetaTask::META_SYNC_ONLY) {
            if (int e = verify_lease_before_write(); e != 0) { complete_meta_task(t, e, -1); return; }
            flush_meta_async(t->do_sync, [this, t](int e) { complete_meta_task(t, e, e ? -1 : 0); });
            return;
        }
        if (t->kind == MetaTask::RO_REFRESH_ONLY) {
            int e = writable_ ? 0 : refresh_meta_from_storage(false);
            complete_meta_task(t, e, e ? -1 : 0);
            return;
        }
        if (t->kind == MetaTask::PREPARE_WRITE) {
            if (int e = verify_lease_before_write(); e != 0) { complete_meta_task(t, e, -1); return; }
            OpenFd* ofd = nullptr; Inode* ino = nullptr;
            { std::shared_lock<std::shared_mutex> lk(ns_mu_); std::tie(ofd, ino) = lookup_fd_shared(t->req.fd, t->req.instance_id); }
            if (!ino || !ofd->writable()) { complete_meta_task(t, EBADF, -1); return; }
            if (ino->is_dir) { complete_meta_task(t, EISDIR, -1); return; }
            bool is_seq = (t->req.op == PGFS_OP_WRITE);
            int64_t off = is_seq ? ((ofd->flags & O_APPEND) ? (int64_t)ino->logical_size : ofd->cursor) : t->req.offset;
            if (off < 0) { complete_meta_task(t, EINVAL, -1); return; }

            bool meta_changed = false;
            uint64_t need_grow = 0;
            if (int e = ensure_extents_for_range(ino, (uint64_t)off, t->req.payload_len, meta_changed, &need_grow); e != 0) {
                if (e == EAGAIN) {
                    maybe_kick_pregrow(need_grow);
                    if (grow_state_ != GrowState::Idle) {
                        grow_meta_waiters_.push_back(t);
                        return;
                    }
                    e = ENOSPC;
                }
                complete_meta_task(t, e, -1); return;
            }
            uint64_t new_end = (uint64_t)off + t->req.payload_len;
            if (new_end > ino->logical_size) {
                if (int ze = ensure_tail_zeroed(ino); ze != 0) { complete_meta_task(t, ze, -1); return; }
                std::vector<uint8_t> pl; put_u64(pl, ino->ino); put_u64(pl, new_end);
                if (int e = append_journal_mem(JOP_SET_SIZE, pl); e != 0) { complete_meta_task(t, e, -1); return; }
                { std::unique_lock<std::shared_mutex> lk(ns_mu_); ino->logical_size = new_end; ino->mtime_sec = time(nullptr); }
                meta_changed = true;
            }
            { std::shared_lock<std::shared_mutex> lk(ns_mu_); map_range_to_segs(ino, (uint64_t)off, t->req.payload_len, t->segs); }
            bool do_sync = (ofd->flags & (O_DSYNC | O_SYNC)) != 0;
            t->ino_id = ino->ino;
            t->req.offset = off; t->do_sync = do_sync;
            if (meta_changed || (do_sync && meta_needs_sync()))
                flush_meta_async(do_sync, [this, t](int e) { complete_meta_task(t, e, e ? -1 : 0); });
            else complete_meta_task(t, 0, 0);
            return;
        }
        dispatch_meta_rpc(t->conn_id, t->req, t->path1, t->path2,
                          [this, t](int e, int64_t r, std::vector<uint8_t> out) {
                              t->out = std::move(out); complete_meta_task(t, e, r);
                          });
    }

    void maybe_reclaim_inode_locked(uint64_t ino_id, uint64_t req_seqno) {
        auto iit = inodes_.find(ino_id);
        if (iit == inodes_.end() || !iit->second->unlinked || iit->second->open_fds > 0) return;
        for (const auto& e : iit->second->extents) schedule_deferred_free(e.phys_off, e.len, req_seqno);
        inodes_.erase(iit);
    }

    void close_fd_locked(std::unordered_map<int, OpenFd>::iterator fit) {
        uint64_t ino_id = fit->second.ino;
        fds_.erase(fit);
        if (auto iit = inodes_.find(ino_id); iit != inodes_.end()) {
            if (--iit->second->open_fds <= 0) { iit->second->open_fds = 0; maybe_reclaim_inode_locked(ino_id, last_seqno_); }
        }
    }

    void cleanup_connection(uint64_t conn_id) {
        std::unique_lock<std::shared_mutex> lk(ns_mu_);
        for (auto it = fds_.begin(); it != fds_.end(); ) {
            if (it->second.conn_id == conn_id) close_fd_locked(it++); else ++it;
        }
    }

    void dispatch_meta_rpc(uint64_t conn_id, const PgfsReqHeader& req,
                           const std::string& path1, const std::string& path2,
                           std::function<void(int, int64_t, std::vector<uint8_t>)> done) {
        auto fail = [&](int e) { done(e, -1, {}); };
        if (!mounted_) return fail(ENODEV);

        switch (req.op) {
            case PGFS_OP_FSYNC: {
                if (fenced_) return fail(EIO);
                {
                    std::shared_lock<std::shared_mutex> lk(ns_mu_);
                    if (!lookup_fd_shared(req.fd, req.instance_id).second) { lk.unlock(); return fail(EBADF); }
                }
                if (!writable_) return done(0, 0, {});
                if (int e = verify_lease_before_write(); e) return fail(e);
                bool is_dir = false;
                uint64_t need_mask = 0;
                {
                    std::shared_lock<std::shared_mutex> lk(ns_mu_);
                    auto* ino = lookup_fd_shared(req.fd, req.instance_id).second;
                    if (!ino) { lk.unlock(); return fail(EBADF); }
                    is_dir = ino->is_dir;
                    if (!is_dir) need_mask = compute_inode_flush_mask_shared(ino);
                }
                const auto start = now_mono_ns();
                int err = 0;
                if (!is_dir) {
                    uint64_t worker_mask = need_mask & ~kDirtyMetaBit;
                    if (worker_mask != 0)
                        err = barrier_workers_sync(Barrier::Flush, worker_mask);
                    if (!err && (need_mask & kDirtyMetaBit)) {
                        uint64_t target_seq = meta_dirty_write_seq_.load(std::memory_order_acquire);
                        if (meta_flushed_write_seq_.load(std::memory_order_relaxed) < target_seq) {
                            for (size_t i = 0; i < retiring_data_objs_.size(); ++i) {
                                err = rs_flush_sync(retiring_data_objs_[i]);
                                if (err) break;
                            }
                            if (!err && data_obj_) err = rs_flush_sync(data_obj_);
                            if (!err) meta_flushed_write_seq_.store(target_seq, std::memory_order_release);
                        }
                    }
                }
                if (!err && meta_needs_sync()) err = flush_meta_sync(true);
                if (!err && fenced_) err = EIO;
                stats_.fsync_cnt.fetch_add(1, std::memory_order_relaxed);
                stats_.fsync_ns.fetch_add(now_mono_ns() - start, std::memory_order_relaxed);
                done(err, err ? -1 : 0, {});
                return;
            }
            case PGFS_OP_STAT:
            case PGFS_OP_ACCESS: {
                if (int e = maybe_ro_refresh(50); e) return fail(e);
                std::string p = normalize_path(path1);
                PgfsStat st {}; bool found = false;
                for (int pass = 0; pass < 2 && !found; ++pass) {
                    if (pass == 1) {
                        if (writable_) break;
                        if (int e = refresh_meta_from_storage(false); e) return fail(e);
                    }
                    std::shared_lock<std::shared_mutex> lk(ns_mu_);
                    if (auto* n = find_path_shared(p)) { fill_stat(n, st); found = true; }
                }
                if (!found) return fail(ENOENT);
                std::vector<uint8_t> out;
                if (req.op == PGFS_OP_STAT) { out.resize(sizeof(st)); memcpy(out.data(), &st, sizeof(st)); }
                done(0, 0, std::move(out));
                return;
            }
            case PGFS_OP_FSTAT: {
                if (int e = maybe_ro_refresh(50); e) return fail(e);
                PgfsStat st {}; bool found = false;
                { std::shared_lock<std::shared_mutex> lk(ns_mu_); if (auto [o, n] = lookup_fd_shared(req.fd, req.instance_id); n) { fill_stat(n, st); found = true; } }
                if (!found) return fail(EBADF);
                std::vector<uint8_t> out(sizeof(st)); memcpy(out.data(), &st, sizeof(st));
                done(0, 0, std::move(out));
                return;
            }
            case PGFS_OP_LSEEK: {
                if (req.arg1 == SEEK_END && !writable_) {
                    if (int e = refresh_meta_from_storage(false); e) return fail(e);
                }
                int64_t pos = 0; int err = 0;
                {
                    std::unique_lock<std::shared_mutex> lk(ns_mu_);
                    auto [ofd, ino] = lookup_fd_shared(req.fd, req.instance_id);
                    if (!ino) err = EBADF;
                    else if (req.arg1 == SEEK_SET) pos = req.offset;
                    else if (req.arg1 == SEEK_CUR) pos = ofd->cursor + req.offset;
                    else if (req.arg1 == SEEK_END) pos = (int64_t)ino->logical_size + req.offset;
                    else err = EINVAL;
                    if (!err && pos < 0) err = EINVAL;
                    if (!err) ofd->cursor = pos;
                }
                done(err, err ? -1 : pos, {});
                return;
            }
            case PGFS_OP_MKDIR: {
                if (int e = verify_lease_before_write(); e) return fail(e);
                std::string p = normalize_path(path1);
                int err = 0;
                {
                    std::shared_lock<std::shared_mutex> lk(ns_mu_);
                    if (path_to_ino_.count(p)) err = EEXIST;
                    else {
                        auto* par = find_path_shared(parent_of(p));
                        if (!par || !par->is_dir) err = ENOENT;
                    }
                }
                if (err) return fail(err);
                std::vector<uint8_t> pl;
                put_u64(pl, next_ino_++); put_u32(pl, (uint32_t)(req.arg1 ? req.arg1 : 0700)); put_str(pl, p);
                if (int e = append_journal_mem(JOP_MKDIR, pl); e) return fail(e);
                apply_journal_record(JOP_MKDIR, pl.data(), pl.size(), ReplayMode::None);
                flush_meta_async(true, [done](int e) { done(e, e ? -1 : 0, {}); });
                return;
            }
            case PGFS_OP_RMDIR: {
                if (int e = verify_lease_before_write(); e) return fail(e);
                std::string p = normalize_path(path1);
                int err = 0;
                {
                    std::shared_lock<std::shared_mutex> lk(ns_mu_);
                    auto* n = find_path_shared(p);
                    if (!n) err = ENOENT;
                    else if (!n->is_dir) err = ENOTDIR;
                    else {
                        std::string pref = (p == "/") ? "/" : (p + "/");
                        for (const auto& kv : path_to_ino_) {
                            if (kv.first != p && kv.first.rfind(pref, 0) == 0) {
                                err = ENOTEMPTY;
                                break;
                            }
                        }
                    }
                }
                if (err) return fail(err);
                std::vector<uint8_t> pl; put_str(pl, p);
                if (int e = append_journal_mem(JOP_RMDIR, pl); e) return fail(e);
                apply_journal_record(JOP_RMDIR, pl.data(), pl.size(), ReplayMode::None);
                flush_meta_async(true, [done](int e) { done(e, e ? -1 : 0, {}); });
                return;
            }
            case PGFS_OP_LISTDIR: {
                if (int e = maybe_ro_refresh(10); e) return fail(e);
                std::string p = normalize_path(path1);
                std::vector<uint8_t> out;
                int err = ENOENT;
                for (int pass = 0; pass < 2; ++pass) {
                    if (pass == 1) {
                        if (writable_ || err != ENOENT) break;
                        if (int e = refresh_meta_from_storage(false); e) return fail(e);
                        out.clear();
                    }
                    std::shared_lock<std::shared_mutex> lk(ns_mu_);
                    auto* n = find_path_shared(p);
                    if (!n) { err = ENOENT; continue; }
                    if (!n->is_dir) { err = ENOTDIR; break; }
                    auto push = [&](uint64_t ino, uint8_t dt, const std::string& name) {
                        PgfsDirEntryHeader dh { ino, dt, 0, (uint16_t)name.size() };
                        size_t pos = out.size(); out.resize(pos + sizeof(dh) + name.size());
                        memcpy(out.data() + pos, &dh, sizeof(dh));
                        memcpy(out.data() + pos + sizeof(dh), name.data(), name.size());
                    };
                    push(n->ino, DT_DIR, ".");
                    auto* par = find_path_shared(parent_of(p));
                    push(par ? par->ino : 1, DT_DIR, "..");
                    std::string pref = (p == "/") ? "/" : (p + "/");
                    for (const auto& kv : path_to_ino_) {
                        if (kv.first.size() > pref.size() && kv.first.rfind(pref, 0) == 0) {
                            std::string rest = kv.first.substr(pref.size());
                            if (rest.find('/') == std::string::npos) {
                                const Inode* ch = inodes_[kv.second].get();
                                push(ch->ino, ch->is_dir ? DT_DIR : DT_REG, rest);
                            }
                        }
                    }
                    err = 0; break;
                }
                done(err, err ? -1 : 0, std::move(out));
                return;
            }
            case PGFS_OP_OPEN: {
                if (int e = maybe_ro_refresh(50); e) return fail(e);
                std::string p = normalize_path(path1);
                int oflags = req.arg1;
                if ((oflags & O_ACCMODE) == O_ACCMODE) return fail(EINVAL);
                uint32_t omode = (uint32_t)(req.offset ? req.offset : 0600);
                uint64_t target_ino = 0;
                for (int pass = 0; pass < 2 && !target_ino; ++pass) {
                    if (pass == 1) {
                        if (writable_) break;
                        if (int e = refresh_meta_from_storage(false); e) return fail(e);
                    }
                    std::shared_lock<std::shared_mutex> lk(ns_mu_);
                    if (auto it = path_to_ino_.find(p); it != path_to_ino_.end()) target_ino = it->second;
                }
                bool created = false;
                if (!target_ino) {
                    if (!(oflags & O_CREAT)) return fail(ENOENT);
                    if (int e = verify_lease_before_write(); e) return fail(e);
                    int perr = 0;
                    {
                        std::shared_lock<std::shared_mutex> lk(ns_mu_);
                        auto* par = find_path_shared(parent_of(p));
                        if (!par || !par->is_dir) perr = ENOENT;
                    }
                    if (perr) return fail(perr);
                    target_ino = next_ino_++;
                    std::vector<uint8_t> pl; put_u64(pl, target_ino); put_u32(pl, omode); put_str(pl, p);
                    if (int e = append_journal_mem(JOP_CREATE, pl); e) return fail(e);
                    apply_journal_record(JOP_CREATE, pl.data(), pl.size(), ReplayMode::None);
                    created = true;
                } else {
                    if ((oflags & O_CREAT) && (oflags & O_EXCL)) return fail(EEXIST);
                    bool is_dir = false;
                    { std::shared_lock<std::shared_mutex> lk(ns_mu_); is_dir = inodes_[target_ino]->is_dir; }
                    if (is_dir) { if ((oflags & O_ACCMODE) != O_RDONLY) return fail(EISDIR); }
                    else if ((oflags & O_TRUNC) && ((oflags & O_ACCMODE) != O_RDONLY)) {
                        if (int e = verify_lease_before_write(); e) return fail(e);
                        std::vector<uint8_t> pl; put_u64(pl, target_ino); put_u64(pl, 0);
                        if (int e = append_journal_mem(JOP_EXTENT_TRUNC, pl); e) return fail(e);
                        {
                            std::unique_lock<std::shared_mutex> lk(ns_mu_);
                            Inode* t = inodes_[target_ino].get();
                            truncate_inode_extents_locked(t, 0, ReplayMode::None, last_seqno_);
                            t->logical_size = 0;
                        }
                        in_sync_slowpath_++;
                        int ferr = flush_meta_sync(true);
                        if (ferr == 0) barrier_workers_sync(Barrier::Drain);
                        in_sync_slowpath_--;
                        if (ferr != 0) return fail(ferr);
                    }
                }
                int new_fd = 0;
                {
                    std::unique_lock<std::shared_mutex> lk(ns_mu_);
                    new_fd = next_fd_++;
                    fds_[new_fd] = OpenFd{ target_ino, oflags, 0, conn_id };
                    inodes_[target_ino]->open_fds++;
                }
                if (created) flush_meta_async(false, [this, done, new_fd](int e) {
                    if (e != 0) {
                        std::unique_lock<std::shared_mutex> lk(ns_mu_);
                        if (auto fit = fds_.find(new_fd); fit != fds_.end()) close_fd_locked(fit);
                    }
                    done(e, e ? -1 : new_fd, {});
                });
                else done(0, new_fd, {});
                return;
            }
            case PGFS_OP_CLOSE: {
                int err = 0;
                {
                    std::unique_lock<std::shared_mutex> lk(ns_mu_);
                    if (req.instance_id != instance_id_) err = EBADF;
                    else if (auto fit = fds_.find(req.fd); fit == fds_.end()) err = EBADF;
                    else close_fd_locked(fit);
                }
                done(err, err ? -1 : 0, {});
                return;
            }
            case PGFS_OP_FALLOCATE: {
                if (int e = verify_lease_before_write(); e) return fail(e);
                if (req.offset < 0) return fail(EINVAL);
                Inode* ino = nullptr;
                { std::shared_lock<std::shared_mutex> lk(ns_mu_); ino = writable_inode_shared(req); }
                if (!ino) return fail(EBADF);
                if (ino->is_dir) return fail(EISDIR);
                uint64_t off = (uint64_t)req.offset, len = req.len, end = off + len;
                if (req.arg1 & FALLOC_FL_PUNCH_HOLE) {
                    if (off < ino->logical_size) {
                        if (int e = ensure_data_obj_ready(); e) return fail(e);
                        std::vector<IoSeg> segs;
                        { std::shared_lock<std::shared_mutex> lk(ns_mu_); map_range_to_segs(ino, off, (size_t)std::min(len, ino->logical_size - off), segs); }
                        for (const auto& s : segs) {
                            if (s.phys_off != UINT64_MAX) {
                                mark_meta_inode_dirty(ino);
                                if (int ze = rs_write_zeroes_sync(data_obj_, s.len, s.phys_off, true, false); ze != 0)
                                    return fail(ze);
                            }
                        }
                    }
                    done(0, 0, {}); return;
                }
                bool changed = false;
                // On thin/log-structured RawStor backends, physical extent
                // preallocation has no benefit and causes unnecessary data_obj
                // growth; keep fallocate metadata-only (holes read as zeroes).
                if (!(req.arg1 & FALLOC_FL_KEEP_SIZE) && end > ino->logical_size) {
                    if (int ze = ensure_tail_zeroed(ino); ze != 0) return fail(ze);
                    std::vector<uint8_t> pl; put_u64(pl, ino->ino); put_u64(pl, end);
                    if (int e = append_journal_mem(JOP_SET_SIZE, pl); e) return fail(e);
                    { std::unique_lock<std::shared_mutex> lk(ns_mu_); ino->logical_size = end; }
                    changed = true;
                }
                if (changed) flush_meta_async(false, [done](int e) { done(e, e ? -1 : 0, {}); });
                else done(0, 0, {});
                return;
            }
            case PGFS_OP_FTRUNCATE:
            case PGFS_OP_TRUNCATE: {
                if (int e = verify_lease_before_write(); e) return fail(e);
                Inode* ino = nullptr;
                {
                    std::shared_lock<std::shared_mutex> lk(ns_mu_);
                    ino = (req.op == PGFS_OP_FTRUNCATE) ? writable_inode_shared(req)
                                                        : find_path_shared(normalize_path(path1));
                }
                if (!ino) return fail(req.op == PGFS_OP_FTRUNCATE ? EBADF : ENOENT);
                if (ino->is_dir) return fail(EISDIR);
                if (req.offset < 0) return fail(EINVAL);
                uint64_t new_len = (uint64_t)req.offset;
                uint64_t ino_id = ino->ino;
                if (new_len < ino->logical_size) {
                    // Crash-consistent ordering: durably journal the shorter
                    // logical_size FIRST, drain any in-flight worker writes
                    // mapped against pre-truncate extents/sizes, and only then
                    // zero the retained extent tail. Keeping in_sync_slowpath_
                    // raised across flush + drain + tail zeroing also prevents
                    // queued PREPARE_WRITE/extend RPCs from racing ahead.
                    const bool need_tail_zero = align_up(new_len, kExtentUnit) > new_len;
                    std::vector<uint8_t> pl; put_u64(pl, ino_id); put_u64(pl, new_len);
                    if (int e = append_journal_mem(JOP_EXTENT_TRUNC, pl); e) return fail(e);
                    {
                        std::unique_lock<std::shared_mutex> lk(ns_mu_);
                        truncate_inode_extents_locked(ino, new_len, ReplayMode::None, last_seqno_);
                        ino->logical_size = new_len;
                        ino->mtime_sec = time(nullptr);
                        if (need_tail_zero) ino->tail_needs_zero = true;
                    }
                    in_sync_slowpath_++;
                    int err = flush_meta_sync(true);
                    if (err == 0) {
                        barrier_workers_sync(Barrier::Drain);
                        if (need_tail_zero) err = zero_inode_tail_sync(ino_id, new_len);
                    }
                    in_sync_slowpath_--;
                    if (err != 0) return fail(err);
                    done(0, 0, {});
                    return;
                } else if (new_len > ino->logical_size) {
                    if (int ze = ensure_tail_zeroed(ino, req.op == PGFS_OP_FTRUNCATE ? EBADF : ENOENT); ze != 0)
                        return fail(ze);
                    std::vector<uint8_t> pl; put_u64(pl, ino_id); put_u64(pl, new_len);
                    if (int e = append_journal_mem(JOP_SET_SIZE, pl); e) return fail(e);
                    { std::unique_lock<std::shared_mutex> lk(ns_mu_); ino->logical_size = new_len; }
                }
                flush_meta_async(false, [done](int e) { done(e, e ? -1 : 0, {}); });
                return;
            }
            case PGFS_OP_UNLINK: {
                if (int e = verify_lease_before_write(); e) return fail(e);
                std::string p = normalize_path(path1); uint64_t ino_id = 0;
                int err = 0;
                {
                    std::shared_lock<std::shared_mutex> lk(ns_mu_);
                    auto* n = find_path_shared(p);
                    if (!n) err = ENOENT;
                    else if (n->is_dir) err = EISDIR;
                    else ino_id = n->ino;
                }
                if (err) return fail(err);
                std::vector<uint8_t> pl; put_str(pl, p);
                if (int e = append_journal_mem(JOP_UNLINK, pl); e) return fail(e);
                uint64_t unlink_seqno = last_seqno_;
                apply_journal_record(JOP_UNLINK, pl.data(), pl.size(), ReplayMode::None);
                { std::unique_lock<std::shared_mutex> lk(ns_mu_); maybe_reclaim_inode_locked(ino_id, unlink_seqno); }
                flush_meta_async(true, [done](int e) { done(e, e ? -1 : 0, {}); });
                return;
            }
            case PGFS_OP_RENAME: {
                if (int e = verify_lease_before_write(); e) return fail(e);
                std::string p1 = normalize_path(path1), p2 = normalize_path(path2);
                uint64_t victim = 0;
                int err = 0;
                bool noop = false;
                {
                    std::shared_lock<std::shared_mutex> lk(ns_mu_);
                    auto it1 = path_to_ino_.find(p1);
                    if (it1 == path_to_ino_.end()) {
                        err = ENOENT;
                    } else if (p1 == p2) {
                        noop = true;
                    } else {
                        const Inode* src = find_inode_shared(it1->second);
                        auto* dst_par = find_path_shared(parent_of(p2));
                        if (!src) {
                            err = ENOENT;
                        } else if (!dst_par) {
                            err = ENOENT;
                        } else if (!dst_par->is_dir) {
                            err = ENOTDIR;
                        } else if (src->is_dir && p2.rfind(p1 == "/" ? "/" : (p1 + "/"), 0) == 0) {
                            err = EINVAL;
                        } else if (auto it2 = path_to_ino_.find(p2); it2 != path_to_ino_.end() && it2->second != it1->second) {
                            const Inode* dst = find_inode_shared(it2->second);
                            if (dst) {
                                if (!src->is_dir && dst->is_dir) {
                                    err = EISDIR;
                                } else if (src->is_dir && !dst->is_dir) {
                                    err = ENOTDIR;
                                } else if (src->is_dir && dst->is_dir) {
                                    std::string pref = (p2 == "/") ? "/" : (p2 + "/");
                                    for (const auto& kv : path_to_ino_) {
                                        if (kv.first != p2 && kv.first.rfind(pref, 0) == 0) {
                                            err = ENOTEMPTY;
                                            break;
                                        }
                                    }
                                }
                            }
                            if (!err) victim = it2->second;
                        }
                    }
                }
                if (err) return fail(err);
                if (noop) { done(0, 0, {}); return; }
                std::vector<uint8_t> pl; put_str(pl, p1); put_str(pl, p2);
                if (int e = append_journal_mem(JOP_RENAME, pl); e) return fail(e);
                uint64_t rename_seqno = last_seqno_;
                apply_journal_record(JOP_RENAME, pl.data(), pl.size(), ReplayMode::None);
                if (victim) { std::unique_lock<std::shared_mutex> lk(ns_mu_); maybe_reclaim_inode_locked(victim, rename_seqno); }
                flush_meta_async(true, [done](int e) { done(e, e ? -1 : 0, {}); });
                return;
            }
            case PGFS_OP_CHMOD: {
                if (int e = verify_lease_before_write(); e) return fail(e);
                std::string p = normalize_path(path1);
                bool exists = false;
                { std::shared_lock<std::shared_mutex> lk(ns_mu_); exists = path_to_ino_.count(p) != 0; }
                if (!exists) return fail(ENOENT);
                std::vector<uint8_t> pl; put_str(pl, p); put_u32(pl, (uint32_t)req.arg1);
                if (int e = append_journal_mem(JOP_CHMOD, pl); e) return fail(e);
                apply_journal_record(JOP_CHMOD, pl.data(), pl.size(), ReplayMode::None);
                flush_meta_async(false, [done](int e) { done(e, e ? -1 : 0, {}); });
                return;
            }
            default: fail(ENOSYS); return;
        }
    }

    // ---- AF_UNIX Socket Loop (CLI, MOUNT/REMOUNT, LISTDIR, SHM_ATTACH) ----
    static int stop_cb(ssize_t, void* d) {
        auto* s = static_cast<PgfsDaemon*>(d);
        uint64_t v = 0; while (read(s->stop_efd_, &v, sizeof(v)) > 0) {}
        s->stop_ = true; return 0;
    }
    void arm_stop_poll() { if (stop_efd_ >= 0 && !stop_) rawio_poll(queue_, stop_efd_, POLLIN, stop_cb, this); }

    static int accept_cb(ssize_t, void* d) {
        auto* s = static_cast<PgfsDaemon*>(d);
        if (s->stop_ || s->listen_fd_ < 0) return 0;
        const uid_t my_uid = geteuid();
        for (;;) {
            int cfd = accept4(s->listen_fd_, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
            if (cfd < 0) { if (errno == EINTR) continue; break; }
            struct ucred cred {};
            socklen_t cred_len = sizeof(cred);
            if (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &cred_len) < 0 ||
                cred_len != sizeof(cred) || cred.uid != my_uid) {
                fprintf(stderr, "[rawstor-pgfsd] rejected unauthorized peer uid=%u (expected %u)\n",
                        (unsigned)cred.uid, (unsigned)my_uid);
                close(cfd);
                continue;
            }
            auto* c = new ClientConn(); c->fd = cfd; c->conn_id = s->next_conn_id_++; c->in_buf.reserve(16384);
            s->all_conns_.push_back(c); s->arm_conn_read(c);
        }
        s->arm_accept_poll();
        return 0;
    }
    void arm_accept_poll() { if (listen_fd_ >= 0 && !stop_) rawio_poll(queue_, listen_fd_, POLLIN, accept_cb, this); }

    void schedule_conn_read(ClientConn* c) { if (!c->deferred) { c->deferred = true; deferred_read_conns_.push_back(c); } }

    void drain_deferred_conns() {
        while (!deferred_read_conns_.empty() && in_sync_slowpath_ == 0 && !stop_) {
            ClientConn* c = deferred_read_conns_.front(); deferred_read_conns_.pop_front();
            c->deferred = false;
            if (c->closed) try_reap_conn(c); else if (!c->handling) pump_conn_read(c);
        }
    }

    void detach_shm_client(ShmClient* sc) {
        std::atomic<bool> done{false};
        sc->worker->detach_client_async(sc, &done);
        in_sync_slowpath_++;
        while (!done.load(std::memory_order_acquire)) {
            std::deque<MetaTask*> batch;
            { std::lock_guard<std::mutex> lk(meta_q_mu_); batch.swap(meta_q_); }
            std::deque<MetaTask*> keep;
            for (MetaTask* t : batch) {
                if (t->sc == sc || stop_) complete_meta_task(t, ECANCELED, -1);
                else keep.push_back(t);
            }
            if (!keep.empty()) {
                std::lock_guard<std::mutex> lk(meta_q_mu_);
                while (!keep.empty()) {
                    meta_q_.push_front(keep.back());
                    keep.pop_back();
                }
            }
            rawio_wait_timeout(queue_, 5);
        }
        in_sync_slowpath_--;
    }

    void try_reap_conn(ClientConn* c) {
        if (!c->closed || c->read_armed || c->write_armed || c->handling || c->deferred) return;
        if (in_sync_slowpath_ > 0) {
            schedule_conn_read(c);
            return;
        }
        if (c->shm) {
            ShmClient* sc = c->shm; c->shm = nullptr;
            detach_shm_client_pumped(sc);
            munmap(sc->slot, sizeof(PgfsShmSlot)); close(sc->shm_fd); delete sc;
        }
        cleanup_connection(c->conn_id);
        if (c->fd >= 0) { close(c->fd); c->fd = -1; }
        all_conns_.erase(std::remove(all_conns_.begin(), all_conns_.end(), c), all_conns_.end());
        delete c;
    }

    void mark_conn_closed(ClientConn* c) {
        if (c->closed) return;
        c->closed = true;
        if (c->fd >= 0) shutdown(c->fd, SHUT_RDWR);
        try_reap_conn(c);
    }

    static int conn_poll_cb(ssize_t, void* d, bool is_write) {
        auto* pair = static_cast<std::pair<PgfsDaemon*, ClientConn*>*>(d);
        auto [s, c] = *pair; delete pair;
        if (is_write) c->write_armed = false; else c->read_armed = false;
        if (c->closed || s->stop_) {
            if (is_write) { c->write_buf.clear(); c->write_pos = 0; c->handling = false; }
            s->try_reap_conn(c);
            return 0;
        }
        if (is_write) s->pump_conn_write(c); else s->schedule_conn_read(c);
        return 0;
    }
    static int conn_read_cb(ssize_t r, void* d)  { return conn_poll_cb(r, d, false); }
    static int conn_write_cb(ssize_t r, void* d) { return conn_poll_cb(r, d, true); }

    void arm_conn_read(ClientConn* c) {
        if (c->closed || c->read_armed || c->handling || stop_) return;
        c->read_armed = true;
        auto* p = new std::pair<PgfsDaemon*, ClientConn*>(this, c);
        if (rawio_poll(queue_, c->fd, POLLIN, conn_read_cb, p) != 0) { c->read_armed = false; delete p; mark_conn_closed(c); }
    }
    void arm_conn_write(ClientConn* c) {
        if (c->write_armed) return;
        if (c->closed || stop_) { c->write_buf.clear(); c->write_pos = 0; c->handling = false; try_reap_conn(c); return; }
        c->write_armed = true;
        auto* p = new std::pair<PgfsDaemon*, ClientConn*>(this, c);
        if (rawio_poll(queue_, c->fd, POLLOUT, conn_write_cb, p) != 0) {
            c->write_armed = false; delete p;
            c->write_buf.clear(); c->write_pos = 0; c->handling = false;
            mark_conn_closed(c);
        }
    }

    void pump_conn_write(ClientConn* c) {
        while (c->write_pos < c->write_buf.size()) {
            ssize_t n = send(c->fd, c->write_buf.data() + c->write_pos,
                             c->write_buf.size() - c->write_pos, MSG_DONTWAIT | MSG_NOSIGNAL);
            if (n < 0) {
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) { arm_conn_write(c); return; }
                c->write_buf.clear(); c->write_pos = 0; c->handling = false;
                mark_conn_closed(c); return;
            }
            if (n == 0) {
                c->write_buf.clear(); c->write_pos = 0; c->handling = false;
                mark_conn_closed(c); return;
            }
            c->write_pos += (size_t)n;
        }
        c->write_buf.clear(); c->write_pos = 0; c->handling = false;
        if (c->closed) try_reap_conn(c); else schedule_conn_read(c);
    }

    void finish_conn(ClientConn* c, int err, int64_t ret = 0) {
        if (c->closed) { c->handling = false; try_reap_conn(c); return; }
        c->resp = { PGFS_RESP_MAGIC, err, ret, instance_id_, (uint32_t)c->out.size(), 0 };
        struct iovec iov[2] = { { &c->resp, sizeof(c->resp) }, { c->out.data(), c->out.size() } };
        struct msghdr msg {}; msg.msg_iov = iov; msg.msg_iovlen = c->out.empty() ? 1 : 2;
        size_t total = sizeof(c->resp) + c->out.size();
        ssize_t n = sendmsg(c->fd, &msg, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (n == (ssize_t)total) { c->out.clear(); c->handling = false; schedule_conn_read(c); return; }
        if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            c->out.clear(); c->handling = false; mark_conn_closed(c); return;
        }
        c->write_buf.resize(total);
        memcpy(c->write_buf.data(), &c->resp, sizeof(c->resp));
        if (!c->out.empty()) memcpy(c->write_buf.data() + sizeof(c->resp), c->out.data(), c->out.size());
        c->out.clear(); c->write_pos = (n > 0) ? (size_t)n : 0;
        pump_conn_write(c);
    }

    void handle_shm_attach(ClientConn* c, int rfd) {
        if (rfd < 0 || c->shm || c->req.len != sizeof(PgfsShmSlot)) {
            if (rfd >= 0) close(rfd);
            finish_conn(c, EINVAL, -1);
            return;
        }
        struct stat st {};
        int seals = fcntl(rfd, F_GET_SEALS);
        if (fstat(rfd, &st) < 0 || !S_ISREG(st.st_mode) ||
            st.st_size < (off_t)sizeof(PgfsShmSlot) ||
            seals < 0 || (seals & F_SEAL_SHRINK) == 0) {
            close(rfd);
            finish_conn(c, EINVAL, -1);
            return;
        }
        void* p = mmap(nullptr, sizeof(PgfsShmSlot), PROT_READ | PROT_WRITE, MAP_SHARED, rfd, 0);
        if (p == MAP_FAILED) { close(rfd); finish_conn(c, errno, -1); return; }
        size_t widx = (size_t)(c->conn_id % workers_.size());
        DataWorker* w = workers_[widx].get();
        c->shm = new ShmClient{ c->conn_id, rfd, static_cast<PgfsShmSlot*>(p), w, false, false, 0 };
        w->attach_client(c->shm);

        PgfsRespHeader resp { PGFS_RESP_MAGIC, 0, (int64_t)widx, instance_id_, 0, 0 };
        struct iovec iov { &resp, sizeof(resp) };
        union { char buf[CMSG_SPACE(sizeof(int))]; struct cmsghdr align; } cmsg_u {};
        struct msghdr msg {}; msg.msg_iov = &iov; msg.msg_iovlen = 1;
        msg.msg_control = cmsg_u.buf; msg.msg_controllen = sizeof(cmsg_u.buf);
        struct cmsghdr* cm = CMSG_FIRSTHDR(&msg);
        cm->cmsg_level = SOL_SOCKET; cm->cmsg_type = SCM_RIGHTS; cm->cmsg_len = CMSG_LEN(sizeof(int));
        int efd = w->wakeup_efd(); memcpy(CMSG_DATA(cm), &efd, sizeof(int));
        ssize_t n; do { n = sendmsg(c->fd, &msg, MSG_NOSIGNAL); } while (n < 0 && errno == EINTR);
        c->handling = false;
        if (n != (ssize_t)sizeof(resp)) { mark_conn_closed(c); return; }
        schedule_conn_read(c);
    }

    void pump_conn_read(ClientConn* c) {
        if (c->closed || c->handling) return;
        if (in_sync_slowpath_ > 0) { schedule_conn_read(c); return; }
        int pending_fd = -1;
        for (;;) {
            size_t avail = c->in_buf.size() - c->in_pos;
            if (avail >= sizeof(PgfsReqHeader)) {
                PgfsReqHeader hdr {}; memcpy(&hdr, c->in_buf.data() + c->in_pos, sizeof(hdr));
                if (hdr.magic != PGFS_REQ_MAGIC || hdr.path1_len > 65536 || hdr.path2_len > 65536 || hdr.payload_len > (64U << 20)) {
                    if (pending_fd >= 0) close(pending_fd);
                    mark_conn_closed(c);
                    return;
                }
                size_t need = sizeof(hdr) + hdr.path1_len + hdr.path2_len + hdr.payload_len;
                if (avail >= need) {
                    const uint8_t* p = c->in_buf.data() + c->in_pos + sizeof(hdr);
                    c->req = hdr;
                    c->path1.assign((const char*)p, hdr.path1_len); p += hdr.path1_len;
                    c->path2.assign((const char*)p, hdr.path2_len); p += hdr.path2_len;
                    c->payload.assign(p, p + hdr.payload_len);
                    c->in_pos += need;
                    if (c->in_pos == c->in_buf.size()) { c->in_buf.clear(); c->in_pos = 0; }
                    else if (c->in_pos > 65536) { c->in_buf.erase(c->in_buf.begin(), c->in_buf.begin() + (ptrdiff_t)c->in_pos); c->in_pos = 0; }
                    c->out.clear(); c->handling = true;
                    if (hdr.op == PGFS_OP_SHM_ATTACH) { handle_shm_attach(c, pending_fd); return; }
                    if (pending_fd >= 0) close(pending_fd);
                    handle_af_unix_request(c);
                    return;
                }
            }
            size_t old_sz = c->in_buf.size(), want = 16384;
            if (avail >= sizeof(PgfsReqHeader)) {
                PgfsReqHeader hdr {}; memcpy(&hdr, c->in_buf.data() + c->in_pos, sizeof(hdr));
                if (hdr.magic == PGFS_REQ_MAGIC && hdr.path1_len <= 65536 && hdr.path2_len <= 65536 && hdr.payload_len <= (64U << 20)) {
                    size_t need = sizeof(hdr) + hdr.path1_len + hdr.path2_len + hdr.payload_len;
                    if (need > avail) want = std::max(want, need - avail);
                }
            }
            c->in_buf.resize(old_sz + want);
            struct iovec iov { c->in_buf.data() + old_sz, want };
            union { char buf[CMSG_SPACE(sizeof(int))]; struct cmsghdr align; } cmsg_u {};
            struct msghdr msg {}; msg.msg_iov = &iov; msg.msg_iovlen = 1;
            msg.msg_control = cmsg_u.buf; msg.msg_controllen = sizeof(cmsg_u.buf);
            ssize_t n = recvmsg(c->fd, &msg, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
            if (n <= 0) {
                c->in_buf.resize(old_sz);
                if (n < 0 && errno == EINTR) continue;
                if (pending_fd >= 0) close(pending_fd);
                if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) arm_conn_read(c); else mark_conn_closed(c);
                return;
            }
            c->in_buf.resize(old_sz + (size_t)n);
            for (struct cmsghdr* cm = CMSG_FIRSTHDR(&msg); cm; cm = CMSG_NXTHDR(&msg, cm)) {
                if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS && cm->cmsg_len >= CMSG_LEN(sizeof(int))) {
                    if (pending_fd >= 0) close(pending_fd);
                    memcpy(&pending_fd, CMSG_DATA(cm), sizeof(int));
                }
            }
        }
    }

    // AF_UNIX handler (CLI cp-in / MOUNT / REMOUNT / UMOUNT / LISTDIR / fallback)
    void handle_af_unix_request(ClientConn* c) {
        const auto& req = c->req;
        if (req.op == PGFS_OP_PING) { finish_conn(c, 0, 0); return; }
        if (req.op == PGFS_OP_MOUNT || req.op == PGFS_OP_REMOUNT) {
            int e = do_mount(c->path1, req.arg1, req.op == PGFS_OP_REMOUNT);
            finish_conn(c, e, e ? -1 : 0); return;
        }
        if (req.op == PGFS_OP_UMOUNT) {
            int uerr = 0;
            if (!(req.arg1 & PGFS_MNT_TOOL)) {
                const bool was_mounted = mounted_;
                mounted_ = false;
                mounted_atomic_.store(false, std::memory_order_release);
                uerr = close_workers_sync();
                drain_all_inflight();
                if (was_mounted && !uerr) {
                    uerr = flush_and_release_writable_mount("unmount");
                }
                close_storage_objects();
                set_paxos_epoch_state(0, 0, false);
                writable_ = false;
                writable_atomic_.store(false, std::memory_order_release);
            }
            finish_conn(c, uerr, uerr ? -1 : 0); return;
        }
        if (!mounted_) { finish_conn(c, ENODEV, -1); return; }

        if (req.op == PGFS_OP_PREAD || req.op == PGFS_OP_READ) {
            if (!writable_) {
                if (int rerr = refresh_meta_from_storage(false); rerr != 0) {
                    finish_conn(c, rerr, -1); return;
                }
            }
            bool seq = (req.op == PGFS_OP_READ);
            uint64_t ino_id = 0, pre_extent_gen = 0;
            size_t to_read = 0;
            std::vector<IoSeg> segs;
            int err = 0;
            {
                std::shared_lock<std::shared_mutex> lk(ns_mu_);
                auto [o, n] = lookup_fd_shared(req.fd, req.instance_id);
                if (!n || !o->readable()) err = EBADF;
                else if (n->is_dir) err = EISDIR;
                else if (n->reclaimed) err = ESTALE;
                else {
                    int64_t off = seq ? o->cursor : req.offset;
                    if (off < 0) err = EINVAL;
                    else if (req.len > 0 && (uint64_t)off < n->logical_size) {
                        ino_id = n->ino;
                        pre_extent_gen = n->extent_gen;
                        to_read = (size_t)std::min<uint64_t>(req.len, n->logical_size - (uint64_t)off);
                        map_range_to_segs(n, (uint64_t)off, to_read, segs);
                    }
                }
            }
            if (err) { finish_conn(c, err, -1); return; }
            if (to_read == 0) { finish_conn(c, 0, 0); return; }
            if (int e = ensure_data_obj_ready(); e) { finish_conn(c, e, -1); return; }
            c->out.resize(to_read);
            bool read_phys = false;
            for (const auto& s : segs) {
                if (s.phys_off == UINT64_MAX) memset(c->out.data() + s.buf_off, 0, s.len);
                else {
                    read_phys = true;
                    if (int e = rs_pread_sync(data_obj_, c->out.data() + s.buf_off, s.len, s.phys_off); e) {
                        c->out.clear(); finish_conn(c, e, -1); return;
                    }
                }
            }
            if (!writable_ && read_phys) {
                if (int rerr = refresh_meta_from_storage(false); rerr != 0) {
                    c->out.clear(); finish_conn(c, rerr, -1); return;
                }
                bool stale = false;
                {
                    std::shared_lock<std::shared_mutex> lk(ns_mu_);
                    auto* post = find_inode_shared(ino_id);
                    stale = (!post || post->reclaimed || post->extent_gen != pre_extent_gen);
                }
                if (stale) { c->out.clear(); finish_conn(c, ESTALE, -1); return; }
            }
            if (seq) { std::unique_lock<std::shared_mutex> lk(ns_mu_); if (auto* o = find_fd_shared(req.fd, req.instance_id)) o->cursor += (int64_t)to_read; }
            finish_conn(c, 0, (int64_t)to_read); return;
        }
        if (req.op == PGFS_OP_PWRITE || req.op == PGFS_OP_WRITE) {
            if (int e = verify_lease_before_write(); e) { finish_conn(c, e, -1); return; }
            OpenFd ofd {}; Inode* ino = nullptr;
            { std::shared_lock<std::shared_mutex> lk(ns_mu_); auto [o, n] = lookup_fd_shared(req.fd, req.instance_id); if (n) { ofd = *o; ino = n; } }
            if (!ino || !ofd.writable()) { finish_conn(c, EBADF, -1); return; }
            if (ino->is_dir) { finish_conn(c, EISDIR, -1); return; }
            bool seq = (req.op == PGFS_OP_WRITE);
            int64_t off = seq ? ((ofd.flags & O_APPEND) ? (int64_t)ino->logical_size : ofd.cursor) : req.offset;
            if (off < 0) { finish_conn(c, EINVAL, -1); return; }
            size_t wlen = c->payload.size();
            if (wlen == 0) { finish_conn(c, 0, 0); return; }
            if (int e = ensure_data_obj_ready(); e) { finish_conn(c, e, -1); return; }
            bool meta_changed = false;
            uint64_t need_grow = 0;
            if (int e = ensure_extents_for_range(ino, (uint64_t)off, wlen, meta_changed, &need_grow); e) {
                if (e == EAGAIN) {
                    maybe_kick_pregrow(need_grow);
                    if (grow_state_ != GrowState::Idle) {
                        grow_conn_waiters_.push_back(c);
                        return;
                    }
                    e = ENOSPC;
                }
                finish_conn(c, e, -1); return;
            }
            uint64_t new_end = (uint64_t)off + wlen;
            if (new_end > ino->logical_size) {
                if (int ze = ensure_tail_zeroed(ino); ze != 0) { finish_conn(c, ze, -1); return; }
                std::vector<uint8_t> pl; put_u64(pl, ino->ino); put_u64(pl, new_end);
                if (int e = append_journal_mem(JOP_SET_SIZE, pl); e) { finish_conn(c, e, -1); return; }
                { std::unique_lock<std::shared_mutex> lk(ns_mu_); ino->logical_size = new_end; ino->mtime_sec = time(nullptr); }
                meta_changed = true;
            }
            std::vector<IoSeg> segs;
            { std::shared_lock<std::shared_mutex> lk(ns_mu_); map_range_to_segs(ino, (uint64_t)off, wlen, segs); }
            bool do_sync = (ofd.flags & (O_DSYNC | O_SYNC)) != 0;
            for (const auto& s : segs) {
                if (!do_sync) mark_meta_inode_dirty(ino);
                if (int e = rs_pwrite_sync(data_obj_, c->payload.data() + s.buf_off, s.len, s.phys_off, do_sync); e) {
                    finish_conn(c, e, -1); return;
                }
            }
            if (meta_changed || (do_sync && meta_needs_sync()))
                if (int e = flush_meta_sync(do_sync); e) { finish_conn(c, e, -1); return; }
            if (seq) { std::unique_lock<std::shared_mutex> lk(ns_mu_); if (auto* o = find_fd_shared(req.fd, req.instance_id)) o->cursor = (int64_t)new_end; }
            finish_conn(c, 0, (int64_t)wlen); return;
        }
        dispatch_meta_rpc(c->conn_id, req, c->path1, c->path2,
                          [this, c](int e, int64_t r, std::vector<uint8_t> out) {
                              c->out = std::move(out); finish_conn(c, e, r);
                          });
    }

    Config cfg_;
    OpStats stats_;
    bool rawstor_inited_ = false;
    int listen_fd_ = -1, stop_efd_ = -1, meta_efd_ = -1;
    bool stop_ = false;
    RawIOQueue* queue_ = nullptr;
    std::vector<std::unique_ptr<DataWorker>> workers_;
    uint64_t next_conn_id_ = 1;
    std::vector<ClientConn*> all_conns_;

    mutable std::shared_mutex ns_mu_;
    std::atomic<bool> mounted_atomic_{false}, remounting_atomic_{false}, writable_atomic_{false};
    std::atomic<bool> fenced_atomic_{false}, meta_needs_sync_atomic_{false};
    std::atomic<uint64_t> data_gen_{0};
    std::atomic<uint64_t> data_alloc_size_atomic_{0};
    std::atomic<int64_t> lease_valid_until_atomic_{0};

    enum class GrowState { Idle, Resizing, Opening, FlushingMeta };
    GrowState grow_state_ = GrowState::Idle;
    uint64_t grow_target_size_ = 0, grow_old_size_ = 0;
    RawstorObject* grow_new_obj_ = nullptr;
    bool grow_unsupported_ = false;
    int64_t grow_retry_after_ms_ = 0;
    int async_close_inflight_ = 0;
    std::vector<RawstorObject*> retiring_data_objs_;
    std::deque<MetaTask*> grow_meta_waiters_, ready_grow_meta_;
    std::deque<ClientConn*> grow_conn_waiters_, ready_grow_conns_;

    void mark_meta_inode_dirty(Inode* ino) {
        uint64_t seq = meta_dirty_write_seq_.fetch_add(1, std::memory_order_release) + 1;
        ino->dirty_seq[kMetaDirtySlot].store(seq, std::memory_order_release);
        ino->dirty_mask.fetch_or(kDirtyMetaBit, std::memory_order_release);
    }

    bool mounted_ = false, writable_ = false, fenced_ = false, data_needs_reopen_ = false;
    std::atomic<uint64_t> meta_dirty_write_seq_{0};
    std::atomic<uint64_t> meta_flushed_write_seq_{0};
    std::string disk_name_, meta_uuid_, data_uuid_;
    RawstorObject* meta_obj_ = nullptr;
    RawstorObject* data_obj_ = nullptr;
    uint64_t meta_alloc_size_ = 0, data_alloc_size_ = 0;

    uint64_t my_epoch_ = 0, my_owner_id_ = 0;
    uint64_t min_journal_blks_ = 0, min_seqno_ = 0;
    uint64_t observed_paxos_epoch_ = 0;
    std::unique_ptr<pgfs::CasPaxosAcceptorServer> paxos_server_;
    std::unique_ptr<pgfs::CasPaxosCoordinator> paxos_coord_;
    std::thread paxos_renew_thr_;
    std::mutex paxos_state_mu_;
    std::condition_variable paxos_cv_;
    uint64_t paxos_mount_gen_ = 0;
    std::atomic<bool> paxos_stop_{false}, paxos_fenced_atomic_{false};
    std::atomic<uint64_t> paxos_active_epoch_{0};
    std::atomic<int64_t> paxos_lease_until_ms_{0};
    int64_t lease_valid_until_ms_ = 0, last_lease_check_ms_ = 0, lease_check_start_ms_ = 0, last_ro_refresh_ms_ = 0;
    bool lease_check_inflight_ = false;
    uint8_t lease_read_buf_[kPageSize] {};

    uint64_t last_seqno_ = 0, durable_seqno_ = 0, inflight_max_seqno_ = 0, cur_blk_idx_ = 0, cur_blk_gen_ = 0;
    uint32_t cur_blk_used_ = 0;
    uint8_t cur_blk_buf_[kPageSize] {};

    std::map<uint64_t, std::array<uint8_t, kPageSize>> dirty_pages_;
    std::map<uint64_t, std::array<uint8_t, kPageSize>> inflight_dirty_pages_;
    bool meta_flush_inflight_ = false, meta_cur_was_sync_ = false, meta_next_need_sync_ = false, meta_unsynced_ = false;
    std::vector<uint8_t> meta_write_buf_;
    std::vector<std::function<void(int)>> meta_waiters_cur_, meta_waiters_next_;

    int discard_inflight_ = 0, in_sync_slowpath_ = 0;
    std::deque<ClientConn*> deferred_read_conns_;
    std::mutex meta_q_mu_;
    std::deque<MetaTask*> meta_q_;

    uint64_t instance_id_ = random_u64();
    uint64_t next_ino_ = 2;
    int next_fd_ = 10;
    std::map<uint64_t, uint64_t> free_extents_;
    uint64_t free_bytes_ = 0;
    std::map<uint64_t, uint64_t> unzeroed_extents_;
    std::unordered_set<uint64_t> truncated_inodes_;
    std::unordered_set<uint64_t> startup_retained_inos_;
    std::deque<DeferredFree> deferred_frees_;
    std::unordered_map<uint64_t, std::unique_ptr<Inode>> inodes_;
    std::unordered_map<std::string, uint64_t> path_to_ino_;
    std::unordered_map<int, OpenFd> fds_;
};

// ============================================================================
// DataWorker Implementation
// ============================================================================
int DataWorker::wakeup_cb(ssize_t, void* d) {
    auto* s = static_cast<DataWorker*>(d);
    s->wakeup_armed_ = false;
    uint64_t v = 0; while (read(s->wakeup_efd_, &v, sizeof(v)) > 0) {}
    s->arm_wakeup();
    return 0;
}

void DataWorker::arm_wakeup() {
    if (!wakeup_armed_ && wakeup_efd_ >= 0 && !stop_.load(std::memory_order_relaxed)) {
        wakeup_armed_ = true;
        if (rawio_poll(queue_, wakeup_efd_, POLLIN, wakeup_cb, this) != 0) wakeup_armed_ = false;
    }
}

int DataWorker::flush_data_obj_sync() {
    if (close_error_ || !data_obj_) return close_error_;
    uint64_t target_seq = dirty_write_seq_.load(std::memory_order_acquire);
    if (target_seq <= flushed_write_seq_.load(std::memory_order_relaxed)) return 0;
    SyncRes sr;
    int rc = rawstor_object_flush(data_obj_, sync_cb_status, &sr);
    if (rc != 0) return -rc;
    while (!sr.done) rawio_wait_timeout(queue_, 5);
    if (sr.error == 0) {
        uint64_t cur = flushed_write_seq_.load(std::memory_order_relaxed);
        if (target_seq > cur) flushed_write_seq_.store(target_seq, std::memory_order_release);
    }
    return sr.error;
}

int DataWorker::close_data_obj_sync() {
    while (inflight_ > 0) rawio_wait_timeout(queue_, 5);
    if (!data_obj_) return close_error_;
    RawstorObject* h = data_obj_; data_obj_ = nullptr;
    local_data_size_ = 0;
    uint64_t target_seq = dirty_write_seq_.load(std::memory_order_acquire);
    SyncRes sr;
    int rc = rawstor_object_close(h, sync_cb_status, &sr);
    if (rc == 0)
        while (!sr.done) rawio_wait_timeout(queue_, 5);
    int err = rc ? -rc : sr.error;
    // A failed close during resize must still be visible to the next fsync.
    if (err != 0) {
        if (!close_error_) {
            close_error_ = err;
            close_error_atomic_.store(err, std::memory_order_release);
        }
    } else {
        uint64_t cur = flushed_write_seq_.load(std::memory_order_relaxed);
        if (target_seq > cur) flushed_write_seq_.store(target_seq, std::memory_order_release);
    }
    return close_error_;
}

static uint64_t max_seg_end(const std::vector<IoSeg>& segs) {
    uint64_t mx = 0;
    for (const auto& s : segs)
        if (s.phys_off != UINT64_MAX) mx = std::max(mx, s.phys_off + s.len);
    return mx;
}

int DataWorker::ensure_data_obj(uint64_t need_end) {
    uint64_t gen = daemon_->data_gen();
    if (data_obj_ && local_data_gen_ == gen && need_end <= local_data_size_) return 0;
    if (!daemon_->is_mounted()) return ENODEV;
    if (int e = close_data_obj_sync(); e) return e;
    uint64_t known_size = daemon_->data_alloc_size();
    std::string uri = daemon_->data_target_uri();
    SyncRes sr;
    int rc = rawstor_target_open(queue_, uri.c_str(), daemon_->is_writable() ? 0 : RAWSTOR_READONLY,
                                 &data_obj_, sync_cb_status, &sr);
    if (rc != 0) return -rc;
    while (!sr.done) rawio_wait_timeout(queue_, 5);
    if (sr.error != 0) { data_obj_ = nullptr; local_data_size_ = 0; return sr.error; }
    local_data_gen_ = gen;
    local_data_size_ = known_size;
    return 0;
}

int DataWorker::check_writable(bool check_lease) const {
    if (daemon_->is_fenced()) return EIO;
    if (!daemon_->is_writable()) return EROFS;
    if (check_lease && !daemon_->is_write_lease_valid(now_mono_ms()))
        return EIO;
    return 0;
}

void DataWorker::finish_shm(ShmClient* sc, int err, int64_t ret, uint32_t out_len) {
    sc->inflight = false;
    last_active_ns_ = now_mono_ns();
    PgfsShmSlot* slot = sc->slot;
    slot->resp = { PGFS_RESP_MAGIC, err, ret, daemon_->instance_id(), out_len, 0 };
    __atomic_store_n(&slot->state, PGFS_SHM_RESP, __ATOMIC_SEQ_CST);
    if (__atomic_load_n(&slot->client_sleeping, __ATOMIC_SEQ_CST) != 0)
        syscall(SYS_futex, &slot->state, FUTEX_WAKE, 1, NULL, NULL, 0);
}

void DataWorker::start_shm_read_segs(ShmClient* sc, int fd, bool is_seq, uint64_t ino_id, uint64_t pre_extent_gen,
                                     size_t to_read, const std::vector<IoSeg>& segs) {
    const bool verify_ro = !daemon_->is_writable();
    struct Ctx;
    struct SegCb { Ctx* ctx; size_t expected; };
    struct Ctx {
        DataWorker* w; ShmClient* sc; int fd; uint64_t ino_id, pre_extent_gen; size_t total_len;
        bool seq, verify_ro; int remaining; int first_err;
        std::vector<SegCb> seg_cbs;
        void finish(int err) {
            w->daemon_->stats().pread_cnt.fetch_add(1, std::memory_order_relaxed);
            w->daemon_->stats().pread_ns.fetch_add((uint64_t)(now_mono_ns() - sc->req_start_ns), std::memory_order_relaxed);
            if (err) {
                memset(sc->slot->data, 0, total_len);
                w->finish_shm(sc, err, -1, 0);
            } else {
                if (seq) { std::shared_lock<std::shared_mutex> lk(w->daemon_->ns_mu()); if (auto* o = w->daemon_->find_fd_shared(fd, w->daemon_->instance_id())) o->cursor += (int64_t)total_len; }
                w->finish_shm(sc, 0, (int64_t)total_len, (uint32_t)total_len);
            }
            delete this;
        }
        void part_done(int err) {
            if (err && !first_err) first_err = err;
            if (--remaining != 0) return;
            if (first_err || !verify_ro) { finish(first_err); return; }
            auto* mt = new MetaTask{ MetaTask::RO_REFRESH_ONLY, w, sc, 0, 0, {}, {}, {}, false, 0, 0, {}, {},
                                     [this](MetaTask* t) {
                                         int rerr = t->err;
                                         if (rerr == 0) {
                                             std::shared_lock<std::shared_mutex> lk(w->daemon_->ns_mu());
                                             auto* ino = w->daemon_->find_inode_shared(ino_id);
                                             if (!ino || ino->reclaimed || ino->extent_gen != pre_extent_gen)
                                                 rerr = ESTALE;
                                         }
                                         finish(rerr);
                                     } };
            w->daemon_->submit_meta_task(mt);
        }
    };
    int io_cnt = 0;
    for (const auto& s : segs) {
        if (s.phys_off == UINT64_MAX) memset(sc->slot->data + s.buf_off, 0, s.len); else io_cnt++;
    }
    if (io_cnt == 0) {
        if (is_seq) { std::shared_lock<std::shared_mutex> lk(daemon_->ns_mu()); if (auto* o = daemon_->find_fd_shared(fd, daemon_->instance_id())) o->cursor += (int64_t)to_read; }
        finish_shm(sc, 0, (int64_t)to_read, (uint32_t)to_read); return;
    }
    auto* ctx = new Ctx{ this, sc, fd, ino_id, pre_extent_gen, to_read, is_seq, verify_ro, io_cnt, 0, {} };
    ctx->seg_cbs.reserve((size_t)io_cnt);
    auto cb = [](size_t n, int err, void* d) -> int {
        auto* scb = static_cast<SegCb*>(d);
        auto* c = scb->ctx;
        c->w->inflight_--;
        c->part_done(err ? err : (n == scb->expected ? 0 : EIO));
        return 0;
    };
    for (const auto& s : segs) {
        if (s.phys_off == UINT64_MAX) continue;
        ctx->seg_cbs.push_back({ ctx, s.len });
        inflight_++;
        if (int rc = rawstor_object_pread(data_obj_, sc->slot->data + s.buf_off, s.len, s.phys_off, cb, &ctx->seg_cbs.back()); rc != 0) {
            inflight_--; ctx->part_done(-rc);
        }
    }
}

void DataWorker::start_shm_write_segs(ShmClient* sc, int fd, uint64_t ino_id, bool is_seq, int64_t new_end, size_t wlen,
                                      bool do_sync, bool wait_meta, const std::vector<IoSeg>& segs) {
    struct Ctx;
    struct SegCb { Ctx* ctx; size_t expected; };
    struct Ctx {
        DataWorker* w; ShmClient* sc; int fd; int64_t write_end; size_t total_len;
        bool seq, do_sync; int remaining; int first_err;
        std::vector<SegCb> seg_cbs;
        void part_done(int err) {
            if (err && !first_err) first_err = err;
            if (--remaining != 0) return;
            uint64_t dt = (uint64_t)(now_mono_ns() - sc->req_start_ns);
            auto& st = w->daemon_->stats();
            (do_sync ? st.pwrite_sync_cnt : st.pwrite_cnt).fetch_add(1, std::memory_order_relaxed);
            (do_sync ? st.pwrite_sync_ns  : st.pwrite_ns ).fetch_add(dt, std::memory_order_relaxed);
            if (first_err) w->finish_shm(sc, first_err, -1, 0);
            else {
                if (seq) { std::shared_lock<std::shared_mutex> lk(w->daemon_->ns_mu()); if (auto* o = w->daemon_->find_fd_shared(fd, w->daemon_->instance_id())) o->cursor = write_end; }
                w->finish_shm(sc, 0, (int64_t)total_len, 0);
            }
            delete this;
        }
    };
    auto* ctx = new Ctx{ this, sc, fd, new_end, wlen, is_seq, do_sync, (int)segs.size() + (wait_meta ? 1 : 0), 0, {} };
    ctx->seg_cbs.reserve(segs.size());
    auto cb = [](size_t n, int err, void* d) -> int {
        auto* scb = static_cast<SegCb*>(d);
        auto* c = scb->ctx;
        c->w->inflight_--;
        c->w->inflight_writes_--;
        c->part_done(err ? err : (n == scb->expected ? 0 : EIO));
        return 0;
    };
    if (!do_sync && !segs.empty()) {
        uint64_t seq = dirty_write_seq_.fetch_add(1, std::memory_order_release) + 1;
        std::shared_lock<std::shared_mutex> lk(daemon_->ns_mu());
        if (auto* ino = daemon_->find_inode_shared(ino_id)) {
            ino->dirty_seq[(size_t)id_].store(seq, std::memory_order_release);
            ino->dirty_mask.fetch_or(1ULL << id_, std::memory_order_release);
        }
    }
    for (const auto& s : segs) {
        ctx->seg_cbs.push_back({ ctx, s.len });
        inflight_++;
        inflight_writes_++;
        if (int e = check_writable(true); e) {
            inflight_--;
            inflight_writes_--;
            ctx->part_done(e);
            continue;
        }
        if (int rc = rawstor_object_pwrite(data_obj_, sc->slot->data + s.buf_off, s.len, s.phys_off, do_sync, cb, &ctx->seg_cbs.back()); rc != 0) {
            inflight_--;
            inflight_writes_--;
            ctx->part_done(-rc);
        }
    }
    if (wait_meta) {
        auto* mt = new MetaTask{ MetaTask::META_SYNC_ONLY, this, sc, 0, 0, {}, {}, {}, do_sync, 0, 0, {}, {},
                                 [ctx](MetaTask* t) { ctx->part_done(t->err); } };
        daemon_->submit_meta_task(mt);
    }
}

void DataWorker::try_shm_read(ShmClient* sc, const PgfsReqHeader& req, bool allow_ro_refresh) {
    // On read-only replicas, always refresh incremental journal state before
    // mapping extents so a primary truncate + regrow cannot leave stale extent
    // mappings visible to replica readers.
    if (allow_ro_refresh && !daemon_->is_writable()) {
        auto* mt = new MetaTask{ MetaTask::RO_REFRESH_ONLY, this, sc, 0, 0, req, {}, {}, false, 0, 0, {}, {},
                                 [this, sc, req](MetaTask* t) {
                                     if (t->err != 0) { finish_shm(sc, t->err, -1, 0); return; }
                                     try_shm_read(sc, req, false);
                                 } };
        daemon_->submit_meta_task(mt);
        return;
    }
    bool is_seq = (req.op == PGFS_OP_READ);
    std::vector<IoSeg> segs;
    size_t to_read = 0;
    uint64_t ino_id = 0, pre_extent_gen = 0;
    int err = 0;
    {
        std::shared_lock<std::shared_mutex> lk(daemon_->ns_mu());
        auto* ofd = daemon_->find_fd_shared(req.fd, req.instance_id);
        auto* ino = ofd ? daemon_->find_inode_shared(ofd->ino) : nullptr;
        if (!ino || !ofd->readable()) err = EBADF;
        else if (ino->is_dir) err = EISDIR;
        else if (ino->reclaimed) err = ESTALE;
        else {
            int64_t off = is_seq ? ofd->cursor : req.offset;
            if (off < 0) err = EINVAL;
            else if ((uint64_t)off < ino->logical_size) {
                ino_id = ino->ino;
                pre_extent_gen = ino->extent_gen;
                to_read = (size_t)std::min<uint64_t>(req.len, ino->logical_size - (uint64_t)off);
                map_range_to_segs(ino, (uint64_t)off, to_read, segs);
            }
        }
    }
    if (err) { finish_shm(sc, err, -1, 0); return; }
    if (to_read == 0) { finish_shm(sc, 0, 0, 0); return; }
    if (int derr = ensure_data_obj(max_seg_end(segs)); derr) { finish_shm(sc, derr, -1, 0); return; }
    start_shm_read_segs(sc, req.fd, is_seq, ino_id, pre_extent_gen, to_read, segs);
}

void DataWorker::dispatch_shm_req(ShmClient* sc) {
    sc->req_start_ns = now_mono_ns();
    // Snapshot the header once from shared memory and validate all lengths before use.
    const PgfsReqHeader req = sc->slot->req;
    if (req.magic != PGFS_REQ_MAGIC ||
        req.path1_len > PGFS_SHM_DATA_CAP ||
        req.path2_len > PGFS_SHM_DATA_CAP ||
        req.payload_len > PGFS_SHM_DATA_CAP ||
        (uint64_t)req.path1_len + (uint64_t)req.path2_len + (uint64_t)req.payload_len > PGFS_SHM_DATA_CAP) {
        finish_shm(sc, EINVAL, -1, 0);
        return;
    }
    if ((req.op == PGFS_OP_PREAD || req.op == PGFS_OP_READ) && req.len > PGFS_SHM_DATA_CAP) {
        finish_shm(sc, EINVAL, -1, 0);
        return;
    }
    if (req.op == PGFS_OP_PING) { finish_shm(sc, 0, 0, 0); return; }
    if (!daemon_->is_mounted()) { finish_shm(sc, ENODEV, -1, 0); return; }

    // Fast read-only namespace lookups on RW primary
    if ((req.op == PGFS_OP_STAT || req.op == PGFS_OP_FSTAT || req.op == PGFS_OP_ACCESS) && daemon_->is_writable()) {
        PgfsStat st {}; bool found = false;
        {
            std::shared_lock<std::shared_mutex> lk(daemon_->ns_mu());
            Inode* n = (req.op == PGFS_OP_FSTAT)
                           ? (daemon_->find_fd_shared(req.fd, req.instance_id) ? daemon_->find_inode_shared(daemon_->find_fd_shared(req.fd, req.instance_id)->ino) : nullptr)
                           : daemon_->find_path_shared(normalize_path(std::string((const char*)sc->slot->data, req.path1_len)));
            if (n) { fill_stat(n, st); found = true; }
        }
        daemon_->stats().fast_stat_cnt.fetch_add(1, std::memory_order_relaxed);
        if (!found) { finish_shm(sc, req.op == PGFS_OP_FSTAT ? EBADF : ENOENT, -1, 0); return; }
        uint32_t olen = (req.op == PGFS_OP_ACCESS) ? 0 : (uint32_t)sizeof(st);
        if (olen) memcpy(sc->slot->data, &st, olen);
        finish_shm(sc, 0, 0, olen);
        return;
    }
    if (req.op == PGFS_OP_LSEEK && (req.arg1 != SEEK_END || daemon_->is_writable())) {
        int64_t pos = 0; int err = 0;
        {
            std::shared_lock<std::shared_mutex> lk(daemon_->ns_mu());
            auto* ofd = daemon_->find_fd_shared(req.fd, req.instance_id);
            auto* ino = ofd ? daemon_->find_inode_shared(ofd->ino) : nullptr;
            if (!ino) err = EBADF;
            else if (req.arg1 == SEEK_SET) pos = req.offset;
            else if (req.arg1 == SEEK_CUR) pos = ofd->cursor + req.offset;
            else if (req.arg1 == SEEK_END) pos = (int64_t)ino->logical_size + req.offset;
            else err = EINVAL;
            if (!err && pos < 0) err = EINVAL;
            if (!err) ofd->cursor = pos;
        }
        daemon_->stats().fast_stat_cnt.fetch_add(1, std::memory_order_relaxed);
        finish_shm(sc, err, err ? -1 : pos, 0);
        return;
    }

    if (req.op == PGFS_OP_PREAD || req.op == PGFS_OP_READ) {
        if (req.len == 0) { finish_shm(sc, 0, 0, 0); return; }
        try_shm_read(sc, req, true);
        return;
    }

    if (req.op == PGFS_OP_FSYNC) {
        if (daemon_->is_fenced()) { finish_shm(sc, EIO, -1, 0); return; }
        bool found = false, is_dir = false;
        uint64_t need_mask = 0;
        {
            std::shared_lock<std::shared_mutex> lk(daemon_->ns_mu());
            auto* ofd = daemon_->find_fd_shared(req.fd, req.instance_id);
            auto* ino = ofd ? daemon_->find_inode_shared(ofd->ino) : nullptr;
            if (ino) {
                found = true;
                is_dir = ino->is_dir;
                if (!is_dir && daemon_->is_writable())
                    need_mask = daemon_->compute_inode_flush_mask_shared(ino);
            }
        }
        if (!found) { finish_shm(sc, EBADF, -1, 0); return; }
        if (!daemon_->is_writable()) { finish_shm(sc, 0, 0, 0); return; }

        const uint64_t my_bit = 1ULL << id_;
        if (check_writable(true) == 0 && !daemon_->meta_needs_sync() &&
            (need_mask & ~my_bit) == 0) {
            if (is_dir || (need_mask & my_bit) == 0) {
                int err = daemon_->is_fenced() ? EIO : 0;
                daemon_->stats().fsync_cnt.fetch_add(1, std::memory_order_relaxed);
                daemon_->stats().fsync_ns.fetch_add((uint64_t)(now_mono_ns() - sc->req_start_ns), std::memory_order_relaxed);
                finish_shm(sc, err, err ? -1 : 0, 0);
                return;
            }
            if (close_error_ != 0) {
                daemon_->stats().fsync_cnt.fetch_add(1, std::memory_order_relaxed);
                daemon_->stats().fsync_ns.fetch_add((uint64_t)(now_mono_ns() - sc->req_start_ns), std::memory_order_relaxed);
                finish_shm(sc, close_error_, -1, 0);
                return;
            }
            if (!data_obj_) {
                int err = daemon_->is_fenced() ? EIO : 0;
                daemon_->stats().fsync_cnt.fetch_add(1, std::memory_order_relaxed);
                daemon_->stats().fsync_ns.fetch_add((uint64_t)(now_mono_ns() - sc->req_start_ns), std::memory_order_relaxed);
                finish_shm(sc, err, err ? -1 : 0, 0);
                return;
            }
            uint64_t target_seq = dirty_write_seq_.load(std::memory_order_acquire);
            struct FlushCtx { DataWorker* w; ShmClient* sc; uint64_t target_seq; };
            auto* fctx = new FlushCtx{ this, sc, target_seq };
            auto cb = [](ssize_t res, void* d) -> int {
                auto* c = static_cast<FlushCtx*>(d);
                DataWorker* w = c->w;
                ShmClient* client = c->sc;
                uint64_t tseq = c->target_seq;
                delete c;
                w->inflight_--;
                int err = res < 0 ? (int)(-res) : 0;
                if (err == 0) {
                    uint64_t cur = w->flushed_write_seq_.load(std::memory_order_relaxed);
                    if (tseq > cur) w->flushed_write_seq_.store(tseq, std::memory_order_release);
                    if (w->daemon_->is_fenced()) err = EIO;
                }
                w->daemon_->stats().fsync_cnt.fetch_add(1, std::memory_order_relaxed);
                w->daemon_->stats().fsync_ns.fetch_add((uint64_t)(now_mono_ns() - client->req_start_ns), std::memory_order_relaxed);
                w->finish_shm(client, err, err ? -1 : 0, 0);
                return 0;
            };
            inflight_++;
            if (int rc = rawstor_object_flush(data_obj_, cb, fctx); rc != 0) {
                inflight_--;
                delete fctx;
                daemon_->stats().fsync_cnt.fetch_add(1, std::memory_order_relaxed);
                daemon_->stats().fsync_ns.fetch_add((uint64_t)(now_mono_ns() - sc->req_start_ns), std::memory_order_relaxed);
                finish_shm(sc, -rc, -1, 0);
            }
            return;
        }
    }

    if (req.op == PGFS_OP_PWRITE || req.op == PGFS_OP_WRITE) {
        if (int werr = check_writable(false); werr) { finish_shm(sc, werr, -1, 0); return; }
        size_t wlen = req.payload_len;
        if (wlen == 0) { finish_shm(sc, 0, 0, 0); return; }

        bool is_seq = (req.op == PGFS_OP_WRITE);
        if (check_writable(true) == 0) {
            std::vector<IoSeg> segs;
            int64_t off = 0; uint64_t ino_id = 0; bool do_sync = false, fast_ok = false; int err = 0;
            {
                std::shared_lock<std::shared_mutex> lk(daemon_->ns_mu());
                auto* ofd = daemon_->find_fd_shared(req.fd, req.instance_id);
                auto* ino = ofd ? daemon_->find_inode_shared(ofd->ino) : nullptr;
                if (!ino || !ofd->writable()) err = EBADF;
                else if (ino->is_dir) err = EISDIR;
                else {
                    ino_id = ino->ino;
                    off = is_seq ? ((ofd->flags & O_APPEND) ? (int64_t)ino->logical_size : ofd->cursor) : req.offset;
                    if (off < 0) err = EINVAL;
                    else {
                        do_sync = (ofd->flags & (O_DSYNC | O_SYNC)) != 0;
                        if (!ino->tail_needs_zero && (uint64_t)off + wlen <= ino->logical_size) {
                            map_range_to_segs(ino, (uint64_t)off, wlen, segs);
                            fast_ok = std::all_of(segs.begin(), segs.end(), [](const IoSeg& s) { return s.phys_off != UINT64_MAX; });
                        }
                    }
                }
            }
            if (err) { finish_shm(sc, err, -1, 0); return; }
            if (fast_ok) {
                if (int derr = ensure_data_obj(max_seg_end(segs)); derr) { finish_shm(sc, derr, -1, 0); return; }
                // Re-check fence & lease after potentially blocking ensure_data_obj().
                if (int werr = check_writable(false); werr) { finish_shm(sc, werr, -1, 0); return; }
                if (check_writable(true) == 0) {
                    start_shm_write_segs(sc, req.fd, ino_id, is_seq, off + (int64_t)wlen, wlen, do_sync,
                                         do_sync && daemon_->meta_needs_sync(), segs);
                    return;
                }
            }
        }
        auto* mt = new MetaTask{ MetaTask::PREPARE_WRITE, this, sc, sc->conn_id, 0, req, {}, {}, false, 0, 0, {}, {},
                                 [this, sc, is_seq, wlen](MetaTask* t) {
                                     if (t->err) { finish_shm(sc, t->err, -1, 0); return; }
                                     if (int werr = check_writable(false); werr) { finish_shm(sc, werr, -1, 0); return; }
                                     if (int d = ensure_data_obj(max_seg_end(t->segs)); d) { finish_shm(sc, d, -1, 0); return; }
                                     if (int werr = check_writable(true); werr) { finish_shm(sc, werr, -1, 0); return; }
                                     start_shm_write_segs(sc, t->req.fd, t->ino_id, is_seq, t->req.offset + (int64_t)wlen,
                                                          wlen, t->do_sync, false, t->segs);
                                 } };
        daemon_->submit_meta_task(mt);
        return;
    }

    // Forward remaining metadata ops to Meta Thread
    const uint8_t* p = sc->slot->data;
    std::string p1(req.path1_len ? (const char*)p : "", req.path1_len);
    std::string p2(req.path2_len ? (const char*)(p + req.path1_len) : "", req.path2_len);
    auto* mt = new MetaTask{ MetaTask::FULL_RPC, this, sc, sc->conn_id, 0, req, std::move(p1), std::move(p2), false, 0, 0, {}, {},
                             [this, sc](MetaTask* t) {
                                 uint32_t olen = (!t->out.empty() && t->out.size() <= PGFS_SHM_DATA_CAP) ? (uint32_t)t->out.size() : 0;
                                 if (olen) memcpy(sc->slot->data, t->out.data(), olen);
                                 finish_shm(sc, t->err, t->ret, olen);
                             } };
    daemon_->submit_meta_task(mt);
}

void DataWorker::run() {
    int rc = create_io_queue(&queue_);
    if (rc != 0) fprintf(stderr, "[worker %d] rawio_queue_create failed: %d\n", id_, rc);
    {
        std::lock_guard<std::mutex> lk(start_mu_);
        start_ok_ = (rc == 0);
        start_done_ = true;
    }
    start_cv_.notify_one();
    if (rc != 0) return;
    arm_wakeup();
    const int64_t spin_ns = (int64_t)daemon_->cfg().spin_us * 1000LL;

    while (!stop_.load(std::memory_order_acquire)) {
        std::deque<ShmClient*> attaches;
        std::deque<DetachReq> detaches;
        std::deque<BarrierReq> barriers;
        std::deque<MetaTask*> done_tasks;
        {
            std::lock_guard<std::mutex> lk(mu_);
            attaches.swap(pending_attach_); detaches.swap(pending_detach_);
            barriers.swap(pending_barriers_); done_tasks.swap(meta_done_);
        }
        for (auto* sc : attaches) clients_.push_back(sc);
        for (auto& d : detaches) { d.sc->detaching = true; waiting_detach_.push_back(d); }
        for (auto* t : done_tasks) {
            last_active_ns_ = now_mono_ns();
            auto fn = std::move(t->on_done); fn(t); delete t;
        }
        for (auto& b : barriers) {
            if (b.action == Barrier::Flush) {
                while (inflight_writes_ > 0) rawio_wait_timeout(queue_, 5);
            } else {
                while (inflight_ > 0) rawio_wait_timeout(queue_, 5);
            }
            int err = 0;
            if (b.action == Barrier::Flush) err = flush_data_obj_sync();
            if (b.action == Barrier::Close) {
                err = close_data_obj_sync();
                close_error_ = 0;
                close_error_atomic_.store(0, std::memory_order_release);
            }
            b.result->store(err, std::memory_order_release);
            if (b.remaining && b.remaining->fetch_sub(1, std::memory_order_acq_rel) == 1)
                daemon_->wake_meta();
        }
        if (daemon_->is_fenced() && data_obj_) {
            close_data_obj_sync();
        }
        for (auto it = waiting_detach_.begin(); it != waiting_detach_.end(); ) {
            if (!it->sc->inflight) {
                clients_.erase(std::remove(clients_.begin(), clients_.end(), it->sc), clients_.end());
                it->done->store(true, std::memory_order_release);
                it = waiting_detach_.erase(it);
            } else ++it;
        }

        bool did_work = false;
        if (!daemon_->is_remounting()) {
            for (auto* sc : clients_) {
                if (!sc->inflight && !sc->detaching &&
                    __atomic_load_n(&sc->slot->state, __ATOMIC_ACQUIRE) == PGFS_SHM_REQ) {
                    sc->inflight = true; did_work = true; last_active_ns_ = now_mono_ns();
                    dispatch_shm_req(sc);
                }
            }
        }
        if (did_work || (now_mono_ns() - last_active_ns_) < spin_ns) {
            rawio_wait_timeout(queue_, 0);
            continue;
        }

        for (auto* sc : clients_) __atomic_store_n(&sc->slot->worker_sleeping, 1, __ATOMIC_SEQ_CST);
        bool woke = false;
        if (!daemon_->is_remounting()) {
            for (auto* sc : clients_)
                if (!sc->inflight && !sc->detaching && __atomic_load_n(&sc->slot->state, __ATOMIC_SEQ_CST) == PGFS_SHM_REQ) {
                    woke = true; break;
                }
        }
        if (!woke) {
            std::lock_guard<std::mutex> lk(mu_);
            woke = !pending_attach_.empty() || !pending_detach_.empty() || !pending_barriers_.empty() || !meta_done_.empty();
        }
        if (!woke && !stop_.load(std::memory_order_acquire)) rawio_wait_timeout(queue_, 50);
        for (auto* sc : clients_) __atomic_store_n(&sc->slot->worker_sleeping, 0, __ATOMIC_RELAXED);
    }

    close_data_obj_sync();
    if (queue_) { rawio_queue_delete(queue_); queue_ = nullptr; }
}

} // namespace

int main(int argc, char** argv) {
    signal(SIGPIPE, SIG_IGN);
    struct rlimit rl {};
    if (getrlimit(RLIMIT_NOFILE, &rl) == 0) {
        rlim_t target = (rl.rlim_max != RLIM_INFINITY && rl.rlim_max < 65536) ? rl.rlim_max : 65536;
        if (rl.rlim_cur < target) { rl.rlim_cur = target; setrlimit(RLIMIT_NOFILE, &rl); }
    }

    Config cfg;
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--mds") == 0 && i + 1 < argc) {
            cfg.mds_uri = argv[++i];
            cfg.mds_explicit = true;
        } else if (strcmp(argv[i], "--direct") == 0 && i + 1 < argc) {
            cfg.direct_osts_csv = argv[++i];
            cfg.direct_osts = split_csv(cfg.direct_osts_csv);
            if (cfg.direct_osts.empty()) return 2;
            cfg.mds_uri.clear();
        } else if (strcmp(argv[i], "--ost-ids") == 0 && i + 1 < argc) {
            cfg.direct_ost_ids = split_csv(argv[++i]);
        } else if (strcmp(argv[i], "--write-manifest") == 0 && i + 1 < argc) {
            cfg.write_manifest_path = argv[++i];
        } else if (strcmp(argv[i], "--host-id") == 0 && i + 1 < argc) {
            if (!parse_strict_u64(argv[++i], cfg.host_id) || cfg.host_id == 0) {
                fprintf(stderr, "Invalid --host-id (must be positive integer)\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--paxos-bind") == 0 && i + 1 < argc) {
            cfg.paxos_bind = argv[++i];
        } else if (strcmp(argv[i], "--paxos-peers") == 0 && i + 1 < argc) {
            cfg.paxos_peers = split_csv(argv[++i]);
            if (cfg.paxos_peers.empty()) return 2;
        } else if (strcmp(argv[i], "--paxos-state") == 0 && i + 1 < argc) {
            cfg.paxos_state_path = argv[++i];
        } else if (strcmp(argv[i], "--paxos-ca") == 0 && i + 1 < argc) {
            cfg.paxos_ca = argv[++i];
        } else if (strcmp(argv[i], "--paxos-cert") == 0 && i + 1 < argc) {
            cfg.paxos_cert = argv[++i];
        } else if (strcmp(argv[i], "--paxos-key") == 0 && i + 1 < argc) {
            cfg.paxos_key = argv[++i];
        } else if (strcmp(argv[i], "--sock") == 0 && i + 1 < argc) {
            cfg.sock_path = argv[++i];
        } else if (strcmp(argv[i], "--disk") == 0 && i + 1 < argc) {
            cfg.default_disk = argv[++i];
        } else if (strcmp(argv[i], "--width") == 0 && i + 1 < argc) {
            uint64_t v = 0;
            if (!parse_strict_u64(argv[++i], v) || v == 0 || v > 255) {
                fprintf(stderr, "Invalid --width\n");
                return 2;
            }
            cfg.width = (unsigned int)v;
        } else if (strcmp(argv[i], "--workers") == 0 && i + 1 < argc) {
            uint64_t v = 0;
            if (!parse_strict_u64(argv[++i], v) || v == 0 || v > 64) {
                fprintf(stderr, "Invalid --workers\n");
                return 2;
            }
            cfg.workers = (unsigned int)v;
        } else if (strcmp(argv[i], "--data-init-mb") == 0 && i + 1 < argc) {
            if (!parse_strict_u64(argv[++i], cfg.data_init_mb) || cfg.data_init_mb == 0) {
                fprintf(stderr, "Invalid --data-init-mb\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--lease-ms") == 0 && i + 1 < argc) {
            if (!parse_strict_u64(argv[++i], cfg.lease_ms)) {
                fprintf(stderr, "Invalid --lease-ms\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--spin-us") == 0 && i + 1 < argc) {
            if (!parse_strict_u64(argv[++i], cfg.spin_us)) {
                fprintf(stderr, "Invalid --spin-us\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--reclaim-delay-ms") == 0 && i + 1 < argc) {
            if (!parse_strict_u64(argv[++i], cfg.reclaim_delay_ms)) return 2;
        } else if (strcmp(argv[i], "--fence-cmd") == 0 && i + 1 < argc) {
            cfg.fence_cmd = argv[++i];
        } else if (strcmp(argv[i], "--allow-unsafe-timed-takeover") == 0) {
            cfg.allow_unsafe_timed_takeover = true;
        } else if (strcmp(argv[i], "--tls") == 0) {
            cfg.insecure = false;
        } else {
            fprintf(stderr, "Usage: rawstor-pgfsd (--mds mds://... | --direct ost://...) --sock /path.sock [--ost-ids id1,...] [--write-manifest file] [--host-id N --paxos-bind h:p --paxos-peers h1:p1,... --paxos-state file] [--paxos-ca file --paxos-cert file --paxos-key file] [--fence-cmd /abs/path] [--disk pg1] [--width 1] [--workers 8] [--data-init-mb 512] [--lease-ms 1000] [--spin-us 40]\n");
            return 2;
        }
    }
    if (cfg.lease_ms < 200 || cfg.lease_ms > 3600000) {
        fprintf(stderr, "Invalid --lease-ms %llu: must be 200..3600000 ms\n", (unsigned long long)cfg.lease_ms);
        return 2;
    }
    if (!cfg.fence_cmd.empty() && cfg.fence_cmd[0] != '/') {
        fprintf(stderr, "Invalid --fence-cmd '%s': must be an absolute executable path\n", cfg.fence_cmd.c_str());
        return 2;
    }

    if (cfg.mds_explicit && !cfg.direct_osts.empty()) {
        fprintf(stderr, "--mds and --direct are mutually exclusive\n");
        return 2;
    }
    if (!cfg.paxos_peers.empty() && !cfg.mds_explicit && cfg.direct_osts.empty()) {
        cfg.mds_uri.clear();
    }
    if (cfg.data_init_mb > ((UINT64_MAX - kDataChunkSize) >> 20) ||
        cfg.sock_path.size() >= sizeof(sockaddr_un::sun_path)) return 2;
    if (cfg.direct_osts.size() > 255) {
        fprintf(stderr, "--direct accepts at most 255 OSTs\n");
        return 2;
    }
    if (!cfg.write_manifest_path.empty() && !cfg.direct_osts.empty() &&
        cfg.direct_ost_ids.size() != cfg.direct_osts.size()) {
        fprintf(stderr, "--write-manifest requires --ost-ids count (%zu) == --direct count (%zu)\n",
                cfg.direct_ost_ids.size(), cfg.direct_osts.size());
        return 2;
    }
    if (!cfg.paxos_peers.empty()) {
        std::unordered_set<std::string> seen;
        for (const auto& p : cfg.paxos_peers) {
            std::string host;
            uint16_t port;
            if (!pgfs::detail::parse_host_port(p, host, port)) return 2;
            if (!seen.insert(p).second) {
                fprintf(stderr, "Duplicate entry in --paxos-peers: %s\n", p.c_str());
                return 2;
            }
        }
    }
    if (!cfg.direct_osts.empty() || !cfg.paxos_peers.empty() || !cfg.paxos_bind.empty() ||
        !cfg.paxos_state_path.empty() || !cfg.paxos_ca.empty() || !cfg.paxos_cert.empty() ||
        !cfg.paxos_key.empty()) {
        if (!cfg.host_id || cfg.host_id > cfg.paxos_peers.size() ||
            cfg.paxos_peers[cfg.host_id - 1] != cfg.paxos_bind ||
            cfg.paxos_state_path.empty() || cfg.paxos_ca.empty() ||
            cfg.paxos_cert.empty() || cfg.paxos_key.empty()) {
            fprintf(stderr, "CASPaxos requires ordered peers, matching --host-id and --paxos-bind, "
                            "--paxos-state, --paxos-ca, --paxos-cert, --paxos-key\n");
            return 2;
        }
    }

    unlink(cfg.sock_path.c_str());
    int lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (lfd < 0) { perror("socket"); return 1; }
    struct sockaddr_un addr {}; addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, cfg.sock_path.c_str(), sizeof(addr.sun_path) - 1);
    mode_t old_umask = umask(0077);
    int bind_rc = bind(lfd, (struct sockaddr*)&addr, sizeof(addr));
    umask(old_umask);
    if (bind_rc < 0 || listen(lfd, 512) < 0) {
        perror("bind/listen"); close(lfd); return 1;
    }
    if (chmod(cfg.sock_path.c_str(), 0600) < 0) {
        perror("chmod"); close(lfd); unlink(cfg.sock_path.c_str()); return 1;
    }

    PgfsDaemon daemon(cfg);
    if (!daemon.init(lfd)) { close(lfd); unlink(cfg.sock_path.c_str()); return 1; }
    signal(SIGINT, sig_handler);
    signal(SIGTERM, sig_handler);

    fprintf(stderr, "[rawstor-pgfsd] v3 listening on %s (%s=%s width=%u workers=%u data_init=%lluMiB lease=%llums spin=%lluus)\n",
            cfg.sock_path.c_str(),
            cfg.direct_osts.empty() ? "mds" : "direct",
            cfg.direct_osts.empty() ? cfg.mds_uri.c_str() : cfg.direct_osts_csv.c_str(),
            cfg.width, cfg.workers,
            (unsigned long long)cfg.data_init_mb, (unsigned long long)cfg.lease_ms, (unsigned long long)cfg.spin_us);

    daemon.run_loop();
    unlink(cfg.sock_path.c_str());
    return 0;
}
