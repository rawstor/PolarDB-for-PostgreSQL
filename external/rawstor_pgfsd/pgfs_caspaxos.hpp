#ifndef RAWSTOR_PGFS_CASPAXOS_HPP
#define RAWSTOR_PGFS_CASPAXOS_HPP

#include <rawstd/caspaxos.hpp>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>
#include <memory>
#include <xxhash.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <condition_variable>
#include <coroutine>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <mutex>
#include <optional>
#include <string>
#include <system_error>
#include <thread>
#include <type_traits>
#include <vector>

namespace pgfs {

constexpr uint32_t kClusterStateMagic = 0x50435331U; // "PCS1"
constexpr uint32_t kPaxosRpcMagic     = 0x50585231U; // "PXR1"

struct PolarClusterState {
    uint32_t magic = kClusterStateMagic;
    uint32_t version = 1;
    uint64_t epoch = 0;
    uint64_t primary_hostid = 0;
    uint64_t lease_duration_ms = 0;
    uint64_t lease_seq = 0;
    uint64_t bootstrap_gen = 0;
    char     meta_uuid[40] = {};
    char     data_uuid[40] = {};
    char     ost_list[512] = {};
};

struct PaxosDiskRecord {
    uint32_t magic;
    uint32_t reserved;
    uint64_t promised_counter;
    uint64_t promised_proposer;
    uint64_t accepted_counter;
    uint64_t accepted_proposer;
    PolarClusterState value;
    uint64_t checksum;
};

enum PaxosRpcOp : uint32_t {
    PAXOS_OP_PREPARE = 1,
    PAXOS_OP_ACCEPT  = 2,
};

struct PaxosReqMsg {
    uint32_t magic;
    uint32_t op;
    uint64_t ballot_counter;
    uint64_t ballot_proposer;
    uint64_t next_counter;
    uint64_t next_proposer;
    PolarClusterState value;
};

struct PaxosRespMsg {
    uint32_t magic;
    uint32_t ok;
    uint64_t promised_counter;
    uint64_t promised_proposer;
    uint64_t accepted_counter;
    uint64_t accepted_proposer;
    PolarClusterState value;
};

static_assert(std::is_trivially_copyable_v<PolarClusterState>);
static_assert(std::is_trivially_copyable_v<PaxosDiskRecord>);
static_assert(std::is_trivially_copyable_v<PaxosReqMsg>);
static_assert(std::is_trivially_copyable_v<PaxosRespMsg>);

namespace detail {

inline int64_t mono_ms() {
    struct timespec ts {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<int64_t>(ts.tv_sec) * 1000LL +
           static_cast<int64_t>(ts.tv_nsec) / 1000000LL;
}

inline bool validate_cluster_state(const PolarClusterState& st) {
    if (st.magic != kClusterStateMagic &&
        !(st.magic == 0 && st.epoch == 0 && st.primary_hostid == 0)) {
        return false;
    }
    if (st.meta_uuid[sizeof(st.meta_uuid) - 1] != '\0' ||
        st.data_uuid[sizeof(st.data_uuid) - 1] != '\0' ||
        st.ost_list[sizeof(st.ost_list) - 1] != '\0') {
        return false;
    }
    return true;
}

using Context = std::shared_ptr<SSL_CTX>;
using Session = std::unique_ptr<SSL, decltype(&SSL_free)>;

// A certificate must identify exactly one member, even if a CA signed
// a leaf containing multiple DNS names.
inline bool single_dns_name(X509* cert) {
    if (!cert) return false;
    auto* names = static_cast<GENERAL_NAMES*>(
        X509_get_ext_d2i(cert, NID_subject_alt_name, nullptr, nullptr));
    if (!names) return false;
    int count = 0;
    for (int i = 0; i < sk_GENERAL_NAME_num(names); ++i)
        if (sk_GENERAL_NAME_value(names, i)->type == GEN_DNS) ++count;
    GENERAL_NAMES_free(names);
    return count == 1;
}

// One outstanding RPC per TLS connection. Bind the server to its position in the
// ordered quorum and the client to the proposer named in the ballot.
inline bool matches_member(X509* cert, uint64_t id) {
    std::string name = "pgfs-" + std::to_string(id);
    return cert && X509_check_host(cert, name.c_str(), name.size(),
        X509_CHECK_FLAG_NO_WILDCARDS | X509_CHECK_FLAG_NEVER_CHECK_SUBJECT, nullptr) == 1;
}

inline Context make_context(const std::string& ca, const std::string& cert,
                            const std::string& key, uint64_t id) {
    Context ctx(SSL_CTX_new(TLS_method()), SSL_CTX_free);
    if (!ctx || !SSL_CTX_set_min_proto_version(ctx.get(), TLS1_3_VERSION) ||
        !SSL_CTX_load_verify_locations(ctx.get(), ca.c_str(), nullptr) ||
        !SSL_CTX_use_certificate_chain_file(ctx.get(), cert.c_str()) ||
        !SSL_CTX_use_PrivateKey_file(ctx.get(), key.c_str(), SSL_FILETYPE_PEM) ||
        !SSL_CTX_check_private_key(ctx.get()) ||
        !single_dns_name(SSL_CTX_get0_certificate(ctx.get())) ||
        !matches_member(SSL_CTX_get0_certificate(ctx.get()), id)) return {};
    SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT,
        [](int ok, X509_STORE_CTX* chain) -> int {
            if (!ok || X509_STORE_CTX_get_error_depth(chain) != 0) return ok;
            return single_dns_name(X509_STORE_CTX_get_current_cert(chain));
        });
    SSL_CTX_set_num_tickets(ctx.get(), 0);
    return ctx;
}

inline bool transfer(SSL* tls, void* buf, size_t len, bool write,
                     const std::atomic<bool>& stop) {
    auto* p = static_cast<uint8_t*>(buf);
    const int64_t deadline = mono_ms() + 1500;
    while (len && !stop.load(std::memory_order_acquire)) {
        int64_t rem = deadline - mono_ms();
        if (rem <= 0) return false;
        ERR_clear_error();
        int n = write ? SSL_write(tls, p, len) : SSL_read(tls, p, len);
        if (n > 0) { p += n; len -= n; continue; }
        int e = SSL_get_error(tls, n);
        if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) return false;
        pollfd fd{SSL_get_fd(tls), short(e == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT), 0};
        if (poll(&fd, 1, std::min<int64_t>(rem, 50)) < 0 && errno != EINTR) return false;
    }
    return len == 0;
}

inline bool parse_host_port(const std::string& addr, std::string& host, uint16_t& port) {
    std::string port_str;
    if (!addr.empty() && addr.front() == '[') {
        auto rb = addr.find(']');
        if (rb == std::string::npos || rb + 2 >= addr.size() || addr[rb + 1] != ':') {
            return false;
        }
        host = addr.substr(1, rb - 1);
        port_str = addr.substr(rb + 2);
    } else {
        auto col = addr.rfind(':');
        if (col == std::string::npos || col == 0 || col + 1 >= addr.size()) {
            return false;
        }
        host = addr.substr(0, col);
        port_str = addr.substr(col + 1);
    }
    if (host.empty() || port_str.empty() || port_str[0] < '0' || port_str[0] > '9') {
        return false;
    }
    errno = 0;
    char* end = nullptr;
    unsigned long pv = std::strtoul(port_str.c_str(), &end, 10);
    if (errno != 0 || end == nullptr || *end != '\0' || pv == 0 || pv > 65535) {
        return false;
    }
    port = static_cast<uint16_t>(pv);
    return true;
}

inline bool resolve_sockaddr(
    const std::string& addr, struct sockaddr_storage& out_ss, socklen_t& out_len
) {
    std::string host;
    uint16_t port = 0;
    if (!parse_host_port(addr, host, port)) {
        errno = EINVAL;
        return false;
    }
    char port_buf[16];
    snprintf(port_buf, sizeof(port_buf), "%u", static_cast<unsigned>(port));
    struct addrinfo hints {};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo* res = nullptr;
    int gai = getaddrinfo(host.c_str(), port_buf, &hints, &res);
    if (gai != 0 || res == nullptr) {
        errno = EHOSTUNREACH;
        return false;
    }
    memcpy(&out_ss, res->ai_addr, res->ai_addrlen);
    out_len = res->ai_addrlen;
    freeaddrinfo(res);
    return true;
}

inline uint64_t record_checksum(const PaxosDiskRecord& rec) {
    return XXH3_64bits(&rec, sizeof(rec) - sizeof(rec.checksum));
}

} // namespace detail

/*
 * Durable local CASPaxos acceptor backed by rawstd::caspaxos::Acceptor<PolarClusterState>.
 * Persists every accepted/promised state atomically (write + fsync + rename + dir fsync)
 * before replying.
 */
class CasPaxosAcceptorServer {
public:
    CasPaxosAcceptorServer(
        std::string bind_addr, std::string state_path,
        detail::Context tls,
        std::vector<std::string> allowed_peers = {}
    )
        : bind_addr_(std::move(bind_addr)),
          state_path_(std::move(state_path)),
          tls_(std::move(tls)),
          allowed_peers_(std::move(allowed_peers)) {}

    ~CasPaxosAcceptorServer() { stop(); }

    bool start() {
        if (!tls_ || !load_state()) {
            return false;
        }
        if (allowed_peers_.empty() || allowed_peers_.size() > kMaxPendingConns) return false;
        struct sockaddr_storage ss {};
        socklen_t slen = 0;
        if (!detail::resolve_sockaddr(bind_addr_, ss, slen)) {
            fprintf(stderr, "[pgfs-caspaxos] invalid bind addr: %s\n", bind_addr_.c_str());
            return false;
        }
        lfd_ = socket(ss.ss_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (lfd_ < 0) { perror("paxos socket"); return false; }
        int one = 1;
        setsockopt(lfd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        setsockopt(lfd_, IPPROTO_TCP, TCP_DEFER_ACCEPT, &one, sizeof(one));
        if (bind(lfd_, reinterpret_cast<struct sockaddr*>(&ss), slen) < 0 ||
            listen(lfd_, 64) < 0) {
            perror("paxos bind/listen");
            close(lfd_); lfd_ = -1;
            return false;
        }
        const uint64_t init_epoch = acceptor_.value().epoch;
        const uint64_t init_owner = acceptor_.value().primary_hostid;
        for (size_t i = 0; i < allowed_peers_.size(); ++i)
            ready_.emplace_back(nullptr, SSL_free);
        for (size_t i = 0; i < allowed_peers_.size(); ++i)
            workers_.emplace_back([this, i] { worker_loop(i); });
        thr_ = std::thread([this] { run(); });
        fprintf(stderr, "[pgfs-caspaxos] acceptor listening on %s (state=%s epoch=%llu owner=%llu)\n",
                bind_addr_.c_str(), state_path_.c_str(),
                (unsigned long long)init_epoch,
                (unsigned long long)init_owner);
        return true;
    }

    void stop() {
        stop_.store(true, std::memory_order_release);
        if (thr_.joinable()) thr_.join();
        {
            std::lock_guard<std::mutex> lk(q_mu_);
            for (auto& tls : ready_) tls.reset();
        }
        q_cv_.notify_all();
        for (auto& w : workers_) {
            if (w.joinable()) w.join();
        }
        workers_.clear();
        ready_.clear();
        if (lfd_ >= 0) { close(lfd_); lfd_ = -1; }
    }

private:
    bool storage_failed_ = false;

    bool load_state() {
        if (state_path_.empty()) return false;
        int fd = open(state_path_.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0) {
            if (errno == ENOENT) return true;
            fprintf(stderr, "[pgfs-caspaxos] failed to open state %s: %s\n",
                    state_path_.c_str(), strerror(errno));
            return false;
        }
        struct stat st {};
        if (fstat(fd, &st) != 0 || st.st_size != static_cast<off_t>(sizeof(PaxosDiskRecord))) {
            fprintf(stderr, "[pgfs-caspaxos] corrupt state file size %s (size=%lld expected=%zu)\n",
                    state_path_.c_str(), (long long)st.st_size, sizeof(PaxosDiskRecord));
            close(fd);
            return false;
        }
        PaxosDiskRecord rec {};
        uint8_t* p = reinterpret_cast<uint8_t*>(&rec);
        size_t rem = sizeof(rec);
        while (rem > 0) {
            ssize_t n = read(fd, p, rem);
            if (n < 0) {
                if (errno == EINTR) continue;
                fprintf(stderr, "[pgfs-caspaxos] read error on %s: %s\n",
                        state_path_.c_str(), strerror(errno));
                close(fd);
                return false;
            }
            if (n == 0) {
                fprintf(stderr, "[pgfs-caspaxos] short read on %s\n", state_path_.c_str());
                close(fd);
                return false;
            }
            p += n;
            rem -= static_cast<size_t>(n);
        }
        close(fd);

        rawstd::caspaxos::Ballot promised{rec.promised_counter, rec.promised_proposer};
        rawstd::caspaxos::Ballot accepted{rec.accepted_counter, rec.accepted_proposer};
        if (rec.magic != kClusterStateMagic ||
            rec.checksum != detail::record_checksum(rec) ||
            !detail::validate_cluster_state(rec.value) ||
            promised < accepted) {
            fprintf(stderr, "[pgfs-caspaxos] corrupt state record in %s (refusing amnesia)\n",
                    state_path_.c_str());
            return false;
        }
        acceptor_ = rawstd::caspaxos::Acceptor<PolarClusterState>(
            promised, accepted, rec.value
        );
        return true;
    }

    bool persist_state(bool& renamed) {
        renamed = false;
        if (state_path_.empty()) return false;
        PaxosDiskRecord rec {};
        rec.magic = kClusterStateMagic;
        rec.promised_counter = acceptor_.promised().counter;
        rec.promised_proposer = acceptor_.promised().proposer;
        rec.accepted_counter = acceptor_.accepted().counter;
        rec.accepted_proposer = acceptor_.accepted().proposer;
        rec.value = acceptor_.value();
        rec.checksum = detail::record_checksum(rec);

        std::string tmp = state_path_ + ".tmp.XXXXXX";
        int fd = mkostemp(tmp.data(), O_CLOEXEC);
        if (fd < 0) return false;
        (void)fchmod(fd, 0600);
        const uint8_t* p = reinterpret_cast<const uint8_t*>(&rec);
        size_t rem = sizeof(rec);
        int saved_err = 0;
        while (rem > 0) {
            ssize_t w = write(fd, p, rem);
            if (w < 0) {
                if (errno == EINTR) continue;
                saved_err = errno;
                break;
            }
            if (w == 0) { saved_err = EIO; break; }
            p += w;
            rem -= static_cast<size_t>(w);
        }
        if (saved_err == 0 && fsync(fd) != 0) saved_err = errno;
        if (close(fd) != 0 && saved_err == 0) saved_err = errno;
        if (saved_err != 0) {
            unlink(tmp.c_str());
            errno = saved_err;
            return false;
        }
        if (rename(tmp.c_str(), state_path_.c_str()) != 0) {
            saved_err = errno;
            unlink(tmp.c_str());
            errno = saved_err;
            return false;
        }
        renamed = true;
        // Persist the directory entry so the atomic rename survives power loss.
        size_t slash = state_path_.rfind('/');
        std::string dir = (slash == std::string::npos)
                              ? "."
                              : (slash == 0 ? "/" : state_path_.substr(0, slash));
        int dfd = open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dfd < 0) return false;
        bool dir_ok = (fsync(dfd) == 0);
        saved_err = dir_ok ? 0 : errno;
        close(dfd);
        if (!dir_ok) {
            errno = saved_err;
            return false;
        }
        return true;
    }

    bool handle_rpc(SSL* tls, size_t member) {
        PaxosReqMsg req {};
        if (!detail::transfer(tls, &req, sizeof(req), false, stop_) ||
            req.magic != kPaxosRpcMagic ||
            (req.op != PAXOS_OP_PREPARE && req.op != PAXOS_OP_ACCEPT) ||
            req.ballot_proposer != member ||
            (req.next_counter && req.next_proposer != req.ballot_proposer) ||
            (req.op == PAXOS_OP_ACCEPT && !detail::validate_cluster_state(req.value)))
            return false;
        PaxosRespMsg resp {};
        resp.magic = kPaxosRpcMagic;
        {
            std::lock_guard<std::mutex> lk(mu_);
            rawstd::caspaxos::Ballot b{req.ballot_counter, req.ballot_proposer};
            bool ok = false;
            if (!storage_failed_ && acceptor_.within_jump(b)) {
                auto saved = acceptor_;
                if (req.op == PAXOS_OP_PREPARE) {
                    ok = acceptor_.prepare(b);
                } else if (req.op == PAXOS_OP_ACCEPT) {
                    rawstd::caspaxos::Ballot next{req.next_counter, req.next_proposer};
                    if (next.counter == 0 || acceptor_.within_jump(next)) {
                        ok = acceptor_.accept(b, req.value, next);
                    }
                }
                if (ok) {
                    bool renamed = false;
                    if (!persist_state(renamed)) {
                        fprintf(stderr, "[pgfs-caspaxos] persist_state FAILED (%s renamed=%d): %s\n",
                                state_path_.c_str(), renamed ? 1 : 0, strerror(errno));
                        // Only roll back in-memory state if rename() did not already
                        // commit the new ballot on disk.
                        if (!renamed) {
                            acceptor_ = saved;
                        } else {
                            // Directory fsync failed after publication. Abstain
                            // until restart rather than rely on ambiguous state.
                            storage_failed_ = true;
                        }
                        ok = false;
                    }
                }
            }
            resp.ok = ok ? 1 : 0;
            resp.promised_counter = acceptor_.promised().counter;
            resp.promised_proposer = acceptor_.promised().proposer;
            resp.accepted_counter = acceptor_.accepted().counter;
            resp.accepted_proposer = acceptor_.accepted().proposer;
            resp.value = acceptor_.value();
        }
        return detail::transfer(tls, &resp, sizeof(resp), true, stop_);
    }

    // Each certificate identity has its own persistent lane. Idle and busy
    // authenticated sessions never compete with new TLS handshakes.
    void worker_loop(size_t index) {
        detail::Session tls(nullptr, SSL_free);
        while (!stop_.load()) {
            {
                std::unique_lock<std::mutex> lk(q_mu_);
                if (!tls) q_cv_.wait(lk, [&] { return stop_.load() || ready_[index]; });
                if (stop_.load()) return;
                if (ready_[index]) tls = std::move(ready_[index]);
            }
            if (!SSL_pending(tls.get())) {
                pollfd pfd{SSL_get_fd(tls.get()), POLLIN, 0};
                int n = poll(&pfd, 1, 25);
                if (!n || (n < 0 && errno == EINTR)) continue;
                if (n < 0) { tls.reset(); continue; }
            }
            if (!handle_rpc(tls.get(), index + 1)) tls.reset();
        }
    }

    struct Handshake {
        detail::Session tls;
        int64_t deadline;
        short events = POLLIN;
    };

    // Only authenticated sessions may occupy an RPC worker. Return true
    // while OpenSSL needs another readiness notification.
    bool advance(Handshake& h) {
        ERR_clear_error();
        int n = SSL_accept(h.tls.get());
        if (n != 1) {
            int err = SSL_get_error(h.tls.get(), n);
            if (err == SSL_ERROR_WANT_READ) h.events = POLLIN;
            else if (err == SSL_ERROR_WANT_WRITE) h.events = POLLOUT;
            else return false;
            return true;
        }
        auto* cert = SSL_get0_peer_certificate(h.tls.get());
        for (size_t i = 0; i < allowed_peers_.size(); ++i) {
            if (!detail::matches_member(cert, i + 1)) continue;
            {
                std::lock_guard<std::mutex> lk(q_mu_);
                ready_[i] = std::move(h.tls);
            }
            q_cv_.notify_all();
            break;
        }
        return false;
    }

    void run() {
        std::deque<Handshake> pending;
        while (!stop_.load(std::memory_order_acquire)) {
            pollfd fds[kMaxPendingConns + 1]{{lfd_, POLLIN, 0}};
            size_t count = 1;
            for (const auto& h : pending)
                fds[count++] = {SSL_get_fd(h.tls.get()), h.events, 0};
            if (poll(fds, count, 100) < 0) continue;
            for (size_t i = pending.size(); i > 0; --i) {
                auto& h = pending[i - 1];
                if (detail::mono_ms() >= h.deadline || (fds[i].revents && !advance(h)))
                    pending.erase(pending.begin() + (i - 1));
            }
            if (!(fds[0].revents & POLLIN)) continue;
            // Bound accept work per iteration so existing sessions make progress.
            for (size_t batch = 0; batch < 16 && !stop_.load(); ++batch) {
                int cfd = accept4(lfd_, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
                if (cfd < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) break;
                    if (errno == EMFILE || errno == ENFILE) {
                        usleep(50000);
                    }
                    break;
                }
                if (pending.size() >= kMaxPendingConns) { close(cfd); continue; }
                int one = 1;
                setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
                detail::Session tls(SSL_new(tls_.get()), SSL_free);
                if (!tls || !SSL_set_fd(tls.get(), cfd)) { close(cfd); continue; }
                // SSL_set_fd shares one socket BIO for both directions.
                BIO_set_close(SSL_get_rbio(tls.get()), BIO_CLOSE);
                SSL_set_accept_state(tls.get());
                pending.push_back({std::move(tls), detail::mono_ms() + 250});
            }
        }
    }

    static constexpr size_t kMaxPendingConns = 64;

    std::string bind_addr_;
    std::string state_path_;
    detail::Context tls_;
    std::vector<std::string> allowed_peers_;
    int lfd_ = -1;
    std::atomic<bool> stop_{false};
    std::thread thr_;
    std::mutex q_mu_;
    std::condition_variable q_cv_;
    std::deque<detail::Session> ready_;
    std::vector<std::thread> workers_;
    std::mutex mu_;
    rawstd::caspaxos::Acceptor<PolarClusterState> acceptor_;
};

/*
 * Coordinator driving rawstd::caspaxos::Proposer<PolarClusterState> over the
 * peer acceptors using concurrent multiplexed non-blocking TCP I/O for
 * linearizable Primary election, 1-RTT lease renewal, and atomic OST bootstrap
 * map updates.
 */
class CasPaxosCoordinator {
public:
    CasPaxosCoordinator(
        uint64_t host_id, std::vector<std::string> peers,
        detail::Context tls
    )
        : host_id_(host_id),
          peers_(std::move(peers)),
          tls_(std::move(tls)),
          endpoints_(peers_.size()),
          proposer_(host_id, peers_.size()) {
        // Resolve once, outside the lease and quorum deadlines.
        for (size_t i = 0; i < peers_.size(); ++i) {
            auto& e = endpoints_[i];
            if (!detail::resolve_sockaddr(peers_[i], e.addr, e.len))
                fprintf(stderr, "[pgfs-caspaxos] cannot resolve peer %s at startup\n", peers_[i].c_str());
        }
    }

    bool resolved() const {
        return std::all_of(endpoints_.begin(), endpoints_.end(),
                           [](const auto& e) { return e.len != 0; });
    }

    int read_state(PolarClusterState& out) {
        std::lock_guard<std::mutex> lk(mu_);
        return run_change(
            [](const PolarClusterState&) -> std::optional<PolarClusterState> {
                return std::nullopt;
            },
            out
        );
    }

    // Atomically claims Primary ownership. When `force` is true and
    // `expected_epoch > 0`, fails with EBUSY if another candidate already
    // advanced the epoch (preventing concurrent promote split-brain).
    int acquire_primary(uint64_t lease_ms, bool force, uint64_t expected_epoch,
                        const std::string& meta_uuid, const std::string& data_uuid,
                        const std::string& ost_list, PolarClusterState& out,
                        uint64_t* prev_lease_ms, bool allow_takeover) {
        if (meta_uuid.size() >= sizeof(out.meta_uuid) ||
            data_uuid.size() >= sizeof(out.data_uuid) ||
            ost_list.size() >= sizeof(out.ost_list)) {
            return ENAMETOOLONG;
        }
        std::lock_guard<std::mutex> lk(mu_);
        bool won = false;
        uint64_t seen_prev_lease = 0;
        std::optional<PolarClusterState> proposed;
        int err = run_change(
            [&](const PolarClusterState& cur) -> std::optional<PolarClusterState> {
                // A retry can recover this call's own partially accepted
                // proposal. Only this host can propose its own owner ID.
                if (proposed && cur.epoch == proposed->epoch && cur.primary_hostid == host_id_ &&
                    cur.lease_seq == 1 && cur.bootstrap_gen == proposed->bootstrap_gen &&
                    meta_uuid == cur.meta_uuid && data_uuid == cur.data_uuid && ost_list == cur.ost_list) {
                    won = true;
                    return std::nullopt;
                }
                won = false;
                if (cur.epoch && (!allow_takeover || cur.epoch == UINT64_MAX)) return std::nullopt;
                if (cur.bootstrap_gen && (meta_uuid != cur.meta_uuid || data_uuid != cur.data_uuid ||
                                          ost_list != cur.ost_list)) return std::nullopt;
                if (force && expected_epoch > 0 && cur.epoch != expected_epoch) {
                    won = false;
                    return std::nullopt;
                }
                if (!force && cur.primary_hostid != 0 &&
                    cur.primary_hostid != host_id_) {
                    won = false;
                    return std::nullopt;
                }
                seen_prev_lease = cur.lease_duration_ms;
                PolarClusterState next = cur;
                next.magic = kClusterStateMagic;
                next.version = 1;
                next.epoch = cur.epoch + 1;
                next.primary_hostid = host_id_;
                next.lease_duration_ms = lease_ms;
                next.lease_seq = 1;
                if (cur.bootstrap_gen == 0) {
                    next.bootstrap_gen = cur.bootstrap_gen + 1;
                    memset(next.meta_uuid, 0, sizeof(next.meta_uuid));
                    memset(next.data_uuid, 0, sizeof(next.data_uuid));
                    memset(next.ost_list, 0, sizeof(next.ost_list));
                    memcpy(next.meta_uuid, meta_uuid.data(), meta_uuid.size());
                    memcpy(next.data_uuid, data_uuid.data(), data_uuid.size());
                    memcpy(next.ost_list, ost_list.data(), ost_list.size());
                }
                won = true;
                proposed = next;
                return next;
            },
            out
        );
        if (prev_lease_ms != nullptr) *prev_lease_ms = seen_prev_lease;
        if (err != 0) return err;
        if (!won || out.primary_hostid != host_id_) return EBUSY;
        return 0;
    }

    // 1-RTT lease renewal via rawstd::caspaxos next-ballot reservation.
    // Returns ESTALE if another Primary took over a higher epoch.
    int renew_lease(uint64_t my_epoch, PolarClusterState& out) {
        std::lock_guard<std::mutex> lk(mu_);
        bool ok = false;
        int err = run_change(
            [&](const PolarClusterState& cur) -> std::optional<PolarClusterState> {
                if (cur.epoch != my_epoch || cur.primary_hostid != host_id_) {
                    ok = false;
                    return std::nullopt;
                }
                PolarClusterState next = cur;
                next.lease_seq = cur.lease_seq + 1;
                ok = true;
                return next;
            },
            out
        );
        if (err != 0) return err;
        return (ok && out.epoch == my_epoch && out.primary_hostid == host_id_) ? 0 : ESTALE;
    }

private:
    struct Endpoint {
        sockaddr_storage addr{};
        socklen_t len = 0;
        detail::Session idle{nullptr, SSL_free};
    };

    struct TcpTransport {
        std::vector<Endpoint>& endpoints;
        const std::vector<std::string>& peers;
        SSL_CTX* context;

        struct Slot {
            size_t index = 0;
            PaxosReqMsg req {};
            PaxosRespMsg resp {};
            int err = 0;
            std::coroutine_handle<> coro;
        };
        std::vector<Slot*> pending;

        void run_batch() {
            const size_t n = pending.size();
            enum class Phase { CONNECT, SEND, RECV, DONE };
            struct Conn {
                Slot* slot = nullptr;
                int fd = -1;
                Phase phase = Phase::DONE;
                detail::Session tls{nullptr, SSL_free};
                short events = POLLOUT;
                size_t sent = 0;
                size_t recvd = 0;
            };
            std::vector<Conn> conns(n);
            int64_t deadline = detail::mono_ms() + 250;

            for (size_t i = 0; i < n; ++i) {
                conns[i].slot = pending[i];
                auto& e = endpoints[pending[i]->index];
                if (e.idle) {
                    // No pipelining: readable data before a request is unexpected
                    // (including EOF after an acceptor restart).
                    pollfd pfd{SSL_get_fd(e.idle.get()), POLLIN, 0};
                    if (!SSL_pending(e.idle.get()) && poll(&pfd, 1, 0) == 0) {
                        conns[i].fd = pfd.fd;
                        conns[i].tls = std::move(e.idle);
                        conns[i].phase = Phase::SEND;
                        continue;
                    }
                    e.idle.reset();
                }
                auto& ss = e.addr;
                socklen_t slen = e.len;
                int fd = socket(ss.ss_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
                if (fd < 0) {
                    pending[i]->err = errno;
                    continue;
                }
                int one = 1;
                setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
                auto& tls = conns[i].tls;
                tls.reset(SSL_new(context));
                std::string name = "pgfs-" + std::to_string(pending[i]->index + 1);
                if (!tls || !SSL_set_fd(tls.get(), fd) || !SSL_set1_host(tls.get(), name.c_str())) {
                    close(fd);
                    pending[i]->err = EIO;
                    continue;
                }
                BIO_set_close(SSL_get_rbio(tls.get()), BIO_CLOSE);
                SSL_set_hostflags(tls.get(), X509_CHECK_FLAG_NO_WILDCARDS | X509_CHECK_FLAG_NEVER_CHECK_SUBJECT);
                SSL_set_connect_state(tls.get());
                int rc = connect(fd, reinterpret_cast<struct sockaddr*>(&ss), slen);
                if (rc == 0) {
                    conns[i].fd = fd;
                    conns[i].phase = Phase::SEND;
                } else if (errno == EINPROGRESS) {
                    conns[i].fd = fd;
                    conns[i].phase = Phase::CONNECT;
                } else {
                    pending[i]->err = errno;
                }
            }

            std::vector<struct pollfd> pfds;
            std::vector<size_t> pfd_to_conn;
            size_t acks = 0;
            pfds.reserve(n);
            pfd_to_conn.reserve(n);

            while (true) {
                pfds.clear();
                pfd_to_conn.clear();
                for (size_t i = 0; i < n; ++i) {
                    if (conns[i].phase == Phase::DONE) continue;
                    short ev = conns[i].events;
                    pfds.push_back(pollfd{conns[i].fd, ev, 0});
                    pfd_to_conn.push_back(i);
                }
                if (pfds.empty()) break;

                int64_t rem = deadline - detail::mono_ms();
                if (rem <= 0) {
                    for (size_t idx : pfd_to_conn) {
                        conns[idx].slot->err = acks > n / 2 ? EAGAIN : ETIMEDOUT;
                        conns[idx].fd = -1;
                        conns[idx].phase = Phase::DONE;
                    }
                    break;
                }
                int pr = poll(pfds.data(), static_cast<nfds_t>(pfds.size()), static_cast<int>(rem));
                if (pr < 0) {
                    if (errno == EINTR) continue;
                    for (size_t idx : pfd_to_conn) {
                        conns[idx].slot->err = errno;
                        conns[idx].fd = -1;
                        conns[idx].phase = Phase::DONE;
                    }
                    break;
                }
                if (pr == 0) continue;

                for (size_t j = 0; j < pfds.size(); ++j) {
                    if (pfds[j].revents == 0) continue;
                    Conn& c = conns[pfd_to_conn[j]];
                    auto fail_conn = [&](int e) {
                        c.slot->err = e;
                        c.fd = -1;
                        c.phase = Phase::DONE;
                    };
                    if (c.phase == Phase::CONNECT) {
                        int err = 0;
                        socklen_t elen = sizeof(err);
                        if (getsockopt(c.fd, SOL_SOCKET, SO_ERROR, &err, &elen) < 0 || err != 0) {
                            fail_conn(err != 0 ? err : errno);
                            continue;
                        }
                        c.phase = Phase::SEND;
                    }
                    for (;;) {
                        bool sending = c.phase == Phase::SEND;
                        ERR_clear_error();
                        int bytes = sending
                            ? SSL_write(c.tls.get(), reinterpret_cast<char*>(&c.slot->req) + c.sent,
                                        sizeof(PaxosReqMsg) - c.sent)
                            : SSL_read(c.tls.get(), reinterpret_cast<char*>(&c.slot->resp) + c.recvd,
                                       sizeof(PaxosRespMsg) - c.recvd);
                        if (bytes <= 0) {
                            int e = SSL_get_error(c.tls.get(), bytes);
                            if (e == SSL_ERROR_WANT_READ) c.events = POLLIN;
                            else if (e == SSL_ERROR_WANT_WRITE) c.events = POLLOUT;
                            else fail_conn(EPROTO);
                            break;
                        }
                        if (sending) {
                            c.sent += bytes;
                            if (c.sent == sizeof(PaxosReqMsg)) c.phase = Phase::RECV;
                        } else {
                            c.recvd += bytes;
                            if (c.recvd == sizeof(PaxosRespMsg)) {
                                const auto& resp = c.slot->resp;
                                if (resp.magic == kPaxosRpcMagic && detail::validate_cluster_state(resp.value)) {
                                    if (resp.ok) ++acks;
                                    endpoints[c.slot->index].idle = std::move(c.tls);
                                }
                                c.fd = -1;
                                c.phase = Phase::DONE;
                                break;
                            }
                        }
                    }
                }
                // Let a returning peer finish its handshake and catch up
                // even when the warm majority answers almost immediately.
                // Bound the extra wait well below the minimum lease (200 ms).
                if (acks > n / 2) deadline = std::min(deadline, detail::mono_ms() + 8);
            }
        }

        struct BatchAwaitable {
            TcpTransport& transport;
            Slot slot;

            bool await_ready() const noexcept { return false; }
            bool await_suspend(std::coroutine_handle<> h) {
                slot.coro = h;
                transport.pending.push_back(&slot);
                if (transport.pending.size() < transport.peers.size()) {
                    return true;
                }
                transport.run_batch();
                std::vector<Slot*> done;
                done.swap(transport.pending);
                // Resume all previously suspended peers; return false to resume
                // this final peer inline.
                for (size_t i = 0; i + 1 < done.size(); ++i) {
                    done[i]->coro.resume();
                }
                return false;
            }
            void await_resume() const noexcept {}
        };

        rawstd::Task<rawstd::caspaxos::Reply<PolarClusterState>>
        rpc_one(size_t index, PaxosReqMsg req) {
            BatchAwaitable aw{*this, Slot{index, req, {}, 0, {}}};
            co_await aw;
            if (aw.slot.err != 0) {
                if (aw.slot.err != EAGAIN)
                    fprintf(stderr, "[pgfs-caspaxos] rpc_one(%zu=%s) op=%u failed: %s\n",
                            index, peers[index].c_str(), req.op, strerror(aw.slot.err));
                RAWSTD_THROW_SYSTEM_ERROR(aw.slot.err);
            }
            const PaxosRespMsg& resp = aw.slot.resp;
            if (resp.magic != kPaxosRpcMagic || !detail::validate_cluster_state(resp.value)) {
                fprintf(stderr, "[pgfs-caspaxos] rpc_one(%zu=%s) op=%u invalid reply (magic=0x%x)\n",
                        index, peers[index].c_str(), req.op, resp.magic);
                RAWSTD_THROW_SYSTEM_ERROR(EIO);
            }
            rawstd::caspaxos::Acceptor<PolarClusterState> st(
                rawstd::caspaxos::Ballot{resp.promised_counter, resp.promised_proposer},
                rawstd::caspaxos::Ballot{resp.accepted_counter, resp.accepted_proposer},
                resp.value
            );
            co_return rawstd::caspaxos::Reply<PolarClusterState>{resp.ok != 0, std::move(st)};
        }

        rawstd::Task<rawstd::caspaxos::Reply<PolarClusterState>>
        prepare(size_t index, rawstd::caspaxos::Ballot ballot) {
            PaxosReqMsg req {};
            req.magic = kPaxosRpcMagic;
            req.op = PAXOS_OP_PREPARE;
            req.ballot_counter = ballot.counter;
            req.ballot_proposer = ballot.proposer;
            co_return co_await rpc_one(index, req);
        }

        rawstd::Task<rawstd::caspaxos::Reply<PolarClusterState>>
        accept(size_t index, rawstd::caspaxos::Ballot ballot,
               const PolarClusterState& value, rawstd::caspaxos::Ballot next) {
            PaxosReqMsg req {};
            req.magic = kPaxosRpcMagic;
            req.op = PAXOS_OP_ACCEPT;
            req.ballot_counter = ballot.counter;
            req.ballot_proposer = ballot.proposer;
            req.next_counter = next.counter;
            req.next_proposer = next.proposer;
            req.value = value;
            co_return co_await rpc_one(index, req);
        }

        rawstd::Task<void> backoff(size_t attempt) {
            usleep(rawstd::caspaxos::retry_delay_usec(attempt));
            co_return;
        }
    };

    template <typename Fn>
    int run_change(Fn&& fn, PolarClusterState& out) {
        TcpTransport transport{endpoints_, peers_, tls_.get(), {}};
        try {
            auto task = proposer_.change(transport, std::forward<Fn>(fn));
            out = task.get();
            return 0;
        } catch (const std::system_error& e) {
            return e.code().value();
        } catch (...) {
            return EIO;
        }
    }

    uint64_t host_id_;
    std::vector<std::string> peers_;
    detail::Context tls_;
    std::vector<Endpoint> endpoints_;
    rawstd::caspaxos::Proposer<PolarClusterState> proposer_;
    std::mutex mu_;
};

} // namespace pgfs

#endif // RAWSTOR_PGFS_CASPAXOS_HPP
