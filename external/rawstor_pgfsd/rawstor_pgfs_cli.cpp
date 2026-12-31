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

#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <string>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include <vector>

static int connect_daemon(const char* sock_path) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un addr {};
    addr.sun_family = AF_UNIX;
    strncpy(addr.sun_path, sock_path, sizeof(addr.sun_path) - 1);
    if (connect(fd, (struct sockaddr*)&addr, sizeof(addr)) < 0) { close(fd); return -1; }
    struct ucred cred {};
    socklen_t cred_len = sizeof(cred);
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &cred_len) < 0 ||
        cred_len != sizeof(cred) || cred.uid != geteuid()) {
        close(fd);
        errno = EACCES;
        return -1;
    }
    return fd;
}

static bool io_all(int fd, void* buf, size_t len, bool is_write) {
    uint8_t* p = (uint8_t*)buf;
    while (len > 0) {
        ssize_t n = is_write ? write(fd, p, len) : read(fd, p, len);
        if (n < 0) { if (errno == EINTR) continue; return false; }
        if (n == 0) return false;
        p += n; len -= (size_t)n;
    }
    return true;
}

static bool rpc(int sfd, uint16_t op, int32_t fd, int32_t arg1, int64_t offset,
                uint32_t len, const std::string& p1, const std::string& p2,
                const void* payload, uint32_t payload_len,
                PgfsRespHeader& resp, std::vector<uint8_t>& out,
                uint64_t instance_id = 0) {
    memset(&resp, 0, sizeof(resp));
    out.clear();
    PgfsReqHeader req {};
    req.magic = PGFS_REQ_MAGIC; req.op = op; req.fd = fd; req.arg1 = arg1;
    req.offset = offset; req.instance_id = instance_id; req.len = len;
    req.path1_len = (uint32_t)p1.size(); req.path2_len = (uint32_t)p2.size(); req.payload_len = payload_len;
    if (!io_all(sfd, &req, sizeof(req), true)) { resp.err = EIO; return false; }
    if (!p1.empty() && !io_all(sfd, (void*)p1.data(), p1.size(), true)) { resp.err = EIO; return false; }
    if (!p2.empty() && !io_all(sfd, (void*)p2.data(), p2.size(), true)) { resp.err = EIO; return false; }
    if (payload_len > 0 && !io_all(sfd, (void*)payload, payload_len, true)) { resp.err = EIO; return false; }
    if (!io_all(sfd, &resp, sizeof(resp), false) || resp.magic != PGFS_RESP_MAGIC) { resp.err = EPROTO; return false; }
    out.resize(resp.payload_len);
    if (resp.payload_len > 0 && !io_all(sfd, out.data(), resp.payload_len, false)) { resp.err = EIO; return false; }
    return true;
}

static bool confirm_remote_dir(int sfd, const std::string& remote_dir) {
    PgfsRespHeader resp {};
    std::vector<uint8_t> out;
    if (!rpc(sfd, PGFS_OP_STAT, -1, 0, 0, 0, remote_dir, "", nullptr, 0, resp, out) ||
        resp.err != 0 || out.size() < sizeof(PgfsStat)) {
        return false;
    }
    PgfsStat st {};
    memcpy(&st, out.data(), sizeof(st));
    return S_ISDIR(st.st_mode);
}

static int copy_file_in(int sfd, const std::string& local_path, const std::string& remote_path) {
    int lfd = open(local_path.c_str(), O_RDONLY);
    struct stat st {};
    if (lfd < 0 || fstat(lfd, &st) < 0) {
        fprintf(stderr, "local %s: %s\n", local_path.c_str(), strerror(errno));
        if (lfd >= 0) close(lfd);
        return 1;
    }
    PgfsRespHeader resp {};
    std::vector<uint8_t> out;
    if (!rpc(sfd, PGFS_OP_OPEN, -1, O_RDWR | O_CREAT | O_TRUNC, 0600, 0,
             remote_path, "", nullptr, 0, resp, out) || resp.err != 0) {
        fprintf(stderr, "remote open %s: %s\n", remote_path.c_str(), strerror(resp.err));
        close(lfd); return 1;
    }
    int rfd = (int)resp.ret;
    uint64_t inst = resp.instance_id;
    std::vector<uint8_t> buf(256 * 1024);
    int64_t off = 0;
    bool wrote_end = false;
    for (;;) {
        ssize_t n = read(lfd, buf.data(), buf.size());
        if (n < 0) {
            if (errno == EINTR) continue;
            fprintf(stderr, "read %s: %s\n", local_path.c_str(), strerror(errno));
            close(lfd); return 1;
        }
        if (n == 0) break;
        bool non_zero = false;
        for (ssize_t i = 0; i < n; ++i) if (buf[(size_t)i] != 0) { non_zero = true; break; }
        if (non_zero) {
            if (!rpc(sfd, PGFS_OP_PWRITE, rfd, 0, off, (uint32_t)n, "", "",
                     buf.data(), (uint32_t)n, resp, out, inst) || resp.err != 0) {
                fprintf(stderr, "remote pwrite %s: err=%d\n", remote_path.c_str(), resp.err);
                close(lfd); return 1;
            }
            if (off + n >= st.st_size) wrote_end = true;
        }
        off += n;
    }
    close(lfd);
    if (!wrote_end && st.st_size > 0 &&
        (!rpc(sfd, PGFS_OP_FTRUNCATE, rfd, 0, st.st_size, 0, "", "", nullptr, 0, resp, out, inst) || resp.err != 0)) {
        fprintf(stderr, "remote ftruncate %s: err=%d\n", remote_path.c_str(), resp.err);
        return 1;
    }
    if (!rpc(sfd, PGFS_OP_FSYNC, rfd, 0, 0, 0, "", "", nullptr, 0, resp, out, inst) || resp.err != 0) {
        fprintf(stderr, "remote fsync %s: err=%d\n", remote_path.c_str(), resp.err);
        return 1;
    }
    rpc(sfd, PGFS_OP_CLOSE, rfd, 0, 0, 0, "", "", nullptr, 0, resp, out, inst);
    return 0;
}

static int copy_dir_in(int sfd, const std::string& local_dir, const std::string& remote_dir) {
    PgfsRespHeader resp {};
    std::vector<uint8_t> out;
    bool ok = rpc(sfd, PGFS_OP_MKDIR, -1, 0700, 0, 0, remote_dir, "", nullptr, 0, resp, out);
    if (!ok) {
        fprintf(stderr, "remote mkdir %s: transport error (%s)\n", remote_dir.c_str(), strerror(resp.err));
        return 1;
    }
    if (resp.err == EEXIST) {
        if (!confirm_remote_dir(sfd, remote_dir)) {
            fprintf(stderr, "remote mkdir %s: exists and is not a directory\n", remote_dir.c_str());
            return 1;
        }
    } else if (resp.err != 0) {
        fprintf(stderr, "remote mkdir %s: %s\n", remote_dir.c_str(), strerror(resp.err));
        return 1;
    }
    DIR* d = opendir(local_dir.c_str());
    if (!d) { fprintf(stderr, "opendir %s: %s\n", local_dir.c_str(), strerror(errno)); return 1; }
    int rc = 0;
    for (;;) {
        errno = 0;
        struct dirent* ent = readdir(d);
        if (ent == nullptr) {
            if (errno != 0) {
                fprintf(stderr, "readdir %s: %s\n", local_dir.c_str(), strerror(errno));
                rc = 1;
            }
            break;
        }
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) continue;
        std::string lp = local_dir + "/" + ent->d_name, rp = remote_dir + "/" + ent->d_name;
        struct stat st {};
        if (lstat(lp.c_str(), &st) < 0) {
            fprintf(stderr, "lstat %s: %s\n", lp.c_str(), strerror(errno));
            rc = 1;
            break;
        }
        if (S_ISDIR(st.st_mode)) rc = copy_dir_in(sfd, lp, rp);
        else if (S_ISREG(st.st_mode)) rc = copy_file_in(sfd, lp, rp);
        else {
            fprintf(stderr, "unsupported file type for %s (mode=0%o)\n", lp.c_str(), (unsigned)st.st_mode);
            rc = 1;
        }
        if (rc != 0) break;
    }
    closedir(d);
    return rc;
}

int main(int argc, char** argv) {
    const char* sock = getenv("RAWSTOR_PGFSD_SOCK");
    if (!sock || !*sock) sock = PGFS_DEFAULT_SOCK;
    int argi = 1;
    if (argi + 1 < argc && strcmp(argv[argi], "-s") == 0) { sock = argv[argi + 1]; argi += 2; }
    if (argi >= argc) {
        fprintf(stderr, "Usage: rawstor-pgfs-cli [-s sock] <ping|mount|remount|mkdir|stat|ls|cp-in|rm> ...\n");
        return 2;
    }
    std::string cmd = argv[argi++];
    int sfd = connect_daemon(sock);
    if (sfd < 0) { fprintf(stderr, "connect %s: %s\n", sock, strerror(errno)); return 1; }

    PgfsRespHeader resp {};
    std::vector<uint8_t> out;
    auto fail = [&](const char* what, bool ok) {
        if (!ok) fprintf(stderr, "%s failed: transport error (%s)\n", what, strerror(resp.err ? resp.err : EIO));
        else fprintf(stderr, "%s failed: %s\n", what, strerror(resp.err));
        return 1;
    };

    if (cmd == "ping") {
        bool ok = rpc(sfd, PGFS_OP_PING, -1, 0, 0, 0, "", "", nullptr, 0, resp, out);
        if (!ok || resp.err) return fail("ping", ok);
        puts("PONG");
        return 0;
    }
    if (cmd == "mount") {
        std::string disk = (argi < argc) ? argv[argi++] : "pg1";
        int flags = PGFS_MNT_RDWR;
        if (argi < argc) {
            if (strcmp(argv[argi], "ro") == 0) flags = PGFS_MNT_RD;
            else if (strcmp(argv[argi], "rw") == 0) flags = PGFS_MNT_RDWR;
            else {
                fprintf(stderr, "Unknown mount flag: %s\n", argv[argi]);
                return 2;
            }
        }
        bool ok = rpc(sfd, PGFS_OP_MOUNT, -1, flags, 0, 0, disk, "", nullptr, 0, resp, out);
        return (!ok || resp.err) ? fail("mount", ok) : 0;
    }
    if (cmd == "remount") {
        std::string disk = (argi < argc) ? argv[argi++] : "pg1";
        int mode = PGFS_MNT_RDWR;
        bool mode_set = false;
        bool force = false;
        for (; argi < argc; ++argi) {
            if (strcmp(argv[argi], "ro") == 0) {
                if (mode_set && mode != PGFS_MNT_RD) {
                    fprintf(stderr, "Conflicting remount flags: ro and rw\n");
                    return 2;
                }
                mode = PGFS_MNT_RD;
                mode_set = true;
            } else if (strcmp(argv[argi], "rw") == 0) {
                if (mode_set && mode != PGFS_MNT_RDWR) {
                    fprintf(stderr, "Conflicting remount flags: ro and rw\n");
                    return 2;
                }
                mode = PGFS_MNT_RDWR;
                mode_set = true;
            } else if (strcmp(argv[argi], "force") == 0) {
                force = true;
            } else {
                fprintf(stderr, "Unknown remount flag: %s\n", argv[argi]);
                return 2;
            }
        }
        int flags = mode | (force ? PGFS_MNT_PAXOS_BYFORCE : 0);
        bool ok = rpc(sfd, PGFS_OP_REMOUNT, -1, flags, 0, 0, disk, "", nullptr, 0, resp, out);
        return (!ok || resp.err) ? fail("remount", ok) : 0;
    }
    if (cmd == "mkdir" && argi < argc) {
        bool ok = rpc(sfd, PGFS_OP_MKDIR, -1, 0700, 0, 0, argv[argi], "", nullptr, 0, resp, out);
        if (!ok) return fail("mkdir", false);
        if (resp.err == EEXIST) {
            if (!confirm_remote_dir(sfd, argv[argi])) {
                fprintf(stderr, "mkdir failed: %s exists and is not a directory\n", argv[argi]);
                return 1;
            }
            return 0;
        }
        return resp.err ? fail("mkdir", true) : 0;
    }
    if (cmd == "stat" && argi < argc) {
        bool ok = rpc(sfd, PGFS_OP_STAT, -1, 0, 0, 0, argv[argi], "", nullptr, 0, resp, out);
        if (!ok || resp.err || out.size() < sizeof(PgfsStat)) return fail("stat", ok);
        PgfsStat st {};
        memcpy(&st, out.data(), sizeof(st));
        printf("%s ino=%llu size=%llu mode=%o\n", S_ISDIR(st.st_mode) ? "dir" : "file",
               (unsigned long long)st.st_ino, (unsigned long long)st.st_size, st.st_mode & 0777);
        return 0;
    }
    if (cmd == "ls" && argi < argc) {
        bool ok = rpc(sfd, PGFS_OP_LISTDIR, -1, 0, 0, 0, argv[argi], "", nullptr, 0, resp, out);
        if (!ok || resp.err) return fail("ls", ok);
        for (size_t pos = 0; pos + sizeof(PgfsDirEntryHeader) <= out.size(); ) {
            PgfsDirEntryHeader hdr {};
            memcpy(&hdr, out.data() + pos, sizeof(hdr));
            pos += sizeof(hdr);
            if (pos + hdr.name_len > out.size()) break;
            printf("%.*s\n", (int)hdr.name_len, (const char*)out.data() + pos);
            pos += hdr.name_len;
        }
        return 0;
    }
    if (cmd == "cp-in" && argi + 1 < argc) {
        struct stat st {};
        if (lstat(argv[argi], &st) < 0) { fprintf(stderr, "lstat %s: %s\n", argv[argi], strerror(errno)); return 1; }
        if (S_ISDIR(st.st_mode)) return copy_dir_in(sfd, argv[argi], argv[argi + 1]);
        if (S_ISREG(st.st_mode)) return copy_file_in(sfd, argv[argi], argv[argi + 1]);
        fprintf(stderr, "unsupported file type for %s (mode=0%o)\n", argv[argi], (unsigned)st.st_mode);
        return 1;
    }
    if (cmd == "rm" && argi < argc) {
        bool ok = rpc(sfd, PGFS_OP_UNLINK, -1, 0, 0, 0, argv[argi], "", nullptr, 0, resp, out);
        return (!ok || resp.err) ? fail("rm", ok) : 0;
    }
    fprintf(stderr, "Unknown or incomplete command: %s\n", cmd.c_str());
    return 2;
}
