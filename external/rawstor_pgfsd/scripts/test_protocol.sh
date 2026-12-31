#!/usr/bin/env bash
# Copyright (c) 2026, RawStor
# Licensed under the Apache License, Version 2.0 (see http://www.apache.org/licenses/LICENSE-2.0).
# Protocol and concurrency regressions for rawstor-pgfsd:
#   1. Stale instance_id rejection (EBADF).
#   2. Post-reclaim RO reads fail closed with ESTALE (AF_UNIX & SHM).
#   3. RO->RW promotion + closing retained reclaimed FDs preserves reused extents.
#   4. Concurrent SHM fast-path pwrite vs ftruncate(1)/ftruncate(0)/O_TRUNC + extend.
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

WORK="$(make_workdir polardb_rawstor_proto)"
cleanup() {
    set +e
    stop_cluster
    rm -rf "$WORK"
}
trap cleanup EXIT

start_rawstor_cluster "$WORK" 18986
PSOCK="$WORK/p.sock"
RSOCK="$WORK/r.sock"
start_pgfsd 18986 "$PSOCK" pgp "$WORK/p.log" --workers 4 --lease-ms 1000 --reclaim-delay-ms 300 --allow-unsafe-timed-takeover
P_PID=$LAST_PGFSD_PID
start_pgfsd 18986 "$RSOCK" pgp "$WORK/r.log" --workers 4 --lease-ms 1000 --reclaim-delay-ms 300 --allow-unsafe-timed-takeover
for sock in "$PSOCK" "$RSOCK"; do
    for _ in $(seq 1 50); do [ -S "$sock" ] && break; sleep 0.1; done
    [ -S "$sock" ] || { echo "FAIL: $sock did not appear" >&2; cat "$WORK/p.log" "$WORK/r.log" >&2; exit 1; }
done

python3 - "$PSOCK" "$RSOCK" "$P_PID" <<'PY'
import errno, fcntl, mmap, os, socket, struct, sys, threading, time

PSOCK, RSOCK, P_PID = sys.argv[1], sys.argv[2], int(sys.argv[3])
REQ_MAGIC, RESP_MAGIC = 0x52504653, 0x52504654
REQ_FMT = "<IHHiiqQIIII"
RESP_FMT = "<IiqQII"
SHM_DATA_CAP = 256 * 1024
SHM_SLOT_SIZE = 16 + 48 + 32 + SHM_DATA_CAP

OP_MOUNT, OP_REMOUNT, OP_UMOUNT, OP_OPEN, OP_CLOSE = 1, 2, 3, 4, 5
OP_PREAD, OP_PWRITE, OP_FSTAT, OP_FSYNC, OP_UNLINK = 8, 9, 12, 14, 15
OP_FALLOCATE, OP_FTRUNCATE, OP_SHM_ATTACH = 17, 18, 25
MNT_RD, MNT_RDWR, MNT_FORCE = 0x10000, 0x20000, 0x40000

def recvall(s, n):
    buf = bytearray()
    while len(buf) < n:
        ch = s.recv(n - len(buf))
        assert ch, "EOF"
        buf += ch
    return bytes(buf)

def rpc(s, op, fd=0, arg1=0, offset=0, inst=0, length=0, p1=b"", p2=b"", payload=b"", fds=None):
    hdr = struct.pack(REQ_FMT, REQ_MAGIC, op, 0, fd, arg1, offset, inst, length, len(p1), len(p2), len(payload))
    msg = hdr + p1 + p2 + payload
    if fds:
        s.sendmsg([msg], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i" * len(fds), *fds))])
    else:
        s.sendall(msg)
    rhdr = recvall(s, struct.calcsize(RESP_FMT))
    magic, err, ret, rinst, plen, _ = struct.unpack(RESP_FMT, rhdr)
    assert magic == RESP_MAGIC, f"bad magic {magic:#x}"
    out = recvall(s, plen) if plen else b""
    return err, ret, rinst, out

def make_shm_client(sock_path):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(sock_path)
    mfd = os.memfd_create("pgfs-proto-test", os.MFD_ALLOW_SEALING)
    os.ftruncate(mfd, SHM_SLOT_SIZE)
    fcntl.fcntl(mfd, 1033, 1 | 2 | 4)
    mm = mmap.mmap(mfd, SHM_SLOT_SIZE, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE)
    msg = struct.pack(REQ_FMT, REQ_MAGIC, OP_SHM_ATTACH, 0, 0, 0, 0, 0, SHM_SLOT_SIZE, 0, 0, 0)
    s.sendmsg([msg], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", mfd))])
    data, anc, _, _ = s.recvmsg(struct.calcsize(RESP_FMT), socket.CMSG_SPACE(4))
    assert len(data) == struct.calcsize(RESP_FMT) and anc
    kfd = struct.unpack("i", anc[0][2][:4])[0]
    magic, err, _, inst, _, _ = struct.unpack(RESP_FMT, data)
    assert magic == RESP_MAGIC and err == 0
    return s, mfd, kfd, mm, inst

def shm_rpc(mm, kfd, op, fd=0, arg1=0, offset=0, inst=0, length=0, p1=b"", p2=b"", payload=b""):
    hdr = struct.pack(REQ_FMT, REQ_MAGIC, op, 0, fd, arg1, offset, inst, length, len(p1), len(p2), len(payload))
    mm[16:64] = hdr
    data = p1 + p2 + payload
    if data:
        mm[96:96 + len(data)] = data
    mm[0:4] = struct.pack("<I", 1)
    if struct.unpack("<I", mm[4:8])[0] != 0:
        os.write(kfd, struct.pack("<Q", 1))
    deadline = time.monotonic() + 5.0
    while True:
        st = struct.unpack("<I", mm[0:4])[0]
        if st == 2:
            break
        assert time.monotonic() < deadline, f"SHM timeout state={st}"
    magic, err, ret, rinst, plen, _ = struct.unpack(RESP_FMT, mm[64:96])
    assert magic == RESP_MAGIC
    out = bytes(mm[96:96 + plen]) if plen else b""
    mm[0:4] = struct.pack("<I", 0)
    return err, ret, rinst, out

ps = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); ps.connect(PSOCK)
rs_unix = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); rs_unix.connect(RSOCK)
assert rpc(ps, OP_MOUNT, arg1=MNT_RDWR, p1=b"pgp")[0] == 0
assert rpc(rs_unix, OP_MOUNT, arg1=MNT_RD, p1=b"pgp")[0] == 0

p1_s, p1_mfd, k_p1, mm_p1, pinst = make_shm_client(PSOCK)
p2_s, p2_mfd, k_p2, mm_p2, _ = make_shm_client(PSOCK)
rs_s, rs_mfd, k_r, mm_r, _ = make_shm_client(RSOCK)

# 1. Wrong instance_id rejected with EBADF
err, pfd, pinst, _ = rpc(ps, OP_OPEN, arg1=os.O_CREAT | os.O_RDWR | os.O_TRUNC, offset=0o600, p1=b"/pgp/old_file")
assert err == 0 and pinst != 0
pat_a = b"OLD_FILE_CONTENT_AAAA!" * 200
assert rpc(ps, OP_PWRITE, fd=pfd, inst=pinst, offset=0, payload=pat_a)[0] == 0
assert rpc(ps, OP_FSYNC, fd=pfd, inst=pinst)[0] == 0
assert rpc(ps, OP_PREAD, fd=pfd, inst=pinst ^ 1, offset=0, length=16)[0] == errno.EBADF
assert rpc(ps, OP_CLOSE, fd=pfd, inst=pinst ^ 1)[0] == errno.EBADF
assert rpc(ps, OP_CLOSE, fd=pfd, inst=pinst)[0] == 0
print("1. Wrong instance_id rejected with EBADF: OK")

# Access modes apply to both transports, including writes that extend EOF.
for call in (lambda *a, **kw: rpc(ps, *a, **kw),
             lambda *a, **kw: shm_rpc(mm_p1, k_p1, *a, **kw)):
    for mode in (os.O_RDONLY, os.O_WRONLY):
        err, fd, inst, _ = call(OP_OPEN, arg1=mode, p1=b"/pgp/old_file")
        assert err == 0
        if mode == os.O_RDONLY:
            for off in (0, len(pat_a)):
                assert call(OP_PWRITE, fd=fd, inst=inst, offset=off, payload=b"x")[0] == errno.EBADF
            assert call(OP_FTRUNCATE, fd=fd, inst=inst, offset=1)[0] == errno.EBADF
            assert call(OP_FALLOCATE, fd=fd, inst=inst, length=8192)[0] == errno.EBADF
        else:
            assert call(OP_PREAD, fd=fd, inst=inst, length=1)[0] == errno.EBADF
        assert call(OP_CLOSE, fd=fd, inst=inst)[0] == 0
print("Descriptor access modes enforced over AF_UNIX and SHM: OK")

# 1b. Disconnecting mid-buffered AF_UNIX response must reap connection FDs
big_pat = b"B" * (256 * 1024)
err, bfd, pinst, _ = rpc(ps, OP_OPEN, arg1=os.O_CREAT | os.O_RDWR | os.O_TRUNC, offset=0o600, p1=b"/pgp/drop_big")
assert err == 0
for blk in range(4):
    assert rpc(ps, OP_PWRITE, fd=bfd, inst=pinst, offset=blk * len(big_pat), payload=big_pat)[0] == 0
assert rpc(ps, OP_CLOSE, fd=bfd, inst=pinst)[0] == 0
base_fds = len(os.listdir(f"/proc/{P_PID}/fd"))
for _ in range(8):
    ds = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    ds.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    ds.connect(PSOCK)
    err, dfd, dinst, _ = rpc(ds, OP_OPEN, arg1=os.O_RDONLY, p1=b"/pgp/drop_big")
    assert err == 0
    hdr = struct.pack(REQ_FMT, REQ_MAGIC, OP_PREAD, 0, dfd, 0, 0, dinst, 1024 * 1024, 0, 0, 0)
    ds.sendall(hdr)
    time.sleep(0.02)
    ds.close()
deadline = time.monotonic() + 3.0
while time.monotonic() < deadline and len(os.listdir(f"/proc/{P_PID}/fd")) > base_fds:
    time.sleep(0.05)
after_fds = len(os.listdir(f"/proc/{P_PID}/fd"))
assert after_fds <= base_fds, f"leaked daemon client FDs after mid-response disconnect: base={base_fds} after={after_fds}"
assert rpc(ps, OP_UNLINK, p1=b"/pgp/drop_big")[0] == 0
print(f"1b. Mid-response AF_UNIX disconnect reaps connection cleanly (fds {base_fds}->{after_fds}): OK")

# 2. Concurrent SHM fast-path pwrite vs ftruncate(1), ftruncate(0), and O_TRUNC
err, fd1, pinst, _ = shm_rpc(mm_p1, k_p1, OP_OPEN, arg1=os.O_CREAT | os.O_RDWR | os.O_TRUNC, offset=0o600, p1=b"/pgp/race")
assert err == 0
err, fd2, _, _ = shm_rpc(mm_p2, k_p2, OP_OPEN, arg1=os.O_RDWR, p1=b"/pgp/race")
assert err == 0

# A different worker or the control socket must flush the original writer.
if os.getenv("PGFS_TEST_FLUSH_FAULT"):
    err, ufd, _, _ = rpc(ps, OP_OPEN, arg1=os.O_RDWR, p1=b"/pgp/race")
    assert err == 0
    for writer, syncer in (
        (lambda: shm_rpc(mm_p1, k_p1, OP_PWRITE, fd=fd1, inst=pinst, payload=b"pgfs-test-flush-error"),
         lambda: shm_rpc(mm_p2, k_p2, OP_FSYNC, fd=fd2, inst=pinst)),
        (lambda: shm_rpc(mm_p1, k_p1, OP_PWRITE, fd=fd1, inst=pinst, payload=b"pgfs-test-flush-error"),
         lambda: rpc(ps, OP_FSYNC, fd=ufd, inst=pinst)),
        (lambda: rpc(ps, OP_PWRITE, fd=ufd, inst=pinst, payload=b"pgfs-test-flush-error"),
         lambda: shm_rpc(mm_p2, k_p2, OP_FSYNC, fd=fd2, inst=pinst)),
    ):
        assert writer()[0] == 0
        assert syncer()[0] == errno.EIO, "fsync missed the writing handle"
        assert syncer()[0] == 0
    assert rpc(ps, OP_CLOSE, fd=ufd, inst=pinst)[0] == 0
    print("Cross-handle fsync reports flush errors and retries successfully: OK")

pat_init = b"\xAA" * 8192
pat_race = b"\x55" * 8192
zeros_8191 = b"\x00" * 8191
zeros_8192 = b"\x00" * 8192
shrink1_won = 0
shrink0_won = 0

for i in range(150):
    assert shm_rpc(mm_p1, k_p1, OP_PWRITE, fd=fd1, inst=pinst, offset=0, payload=pat_init)[0] == 0
    bar = threading.Barrier(2)
    errs = [None, None]
    mode = i % 3  # 0: unaligned shrink(1), 1: aligned shrink(0), 2: open(O_TRUNC)
    def do_write():
        bar.wait()
        errs[0] = shm_rpc(mm_p1, k_p1, OP_PWRITE, fd=fd1, inst=pinst, offset=0, payload=pat_race)[0]
    def do_trunc():
        bar.wait()
        delay = ((i // 3) % 4) * 0.00005
        if delay:
            time.sleep(delay)
        if mode == 0:
            errs[1] = shm_rpc(mm_p2, k_p2, OP_FTRUNCATE, fd=fd2, inst=pinst, offset=1)[0]
        elif mode == 1:
            errs[1] = shm_rpc(mm_p2, k_p2, OP_FTRUNCATE, fd=fd2, inst=pinst, offset=0)[0]
        else:
            e, tfd, _, _ = shm_rpc(mm_p2, k_p2, OP_OPEN, arg1=os.O_RDWR | os.O_TRUNC, offset=0o600, p1=b"/pgp/race")
            if e == 0:
                e = shm_rpc(mm_p2, k_p2, OP_CLOSE, fd=tfd, inst=pinst)[0]
            errs[1] = e
    t1 = threading.Thread(target=do_write)
    t2 = threading.Thread(target=do_trunc)
    t1.start(); t2.start()
    t1.join(); t2.join()
    assert errs == [0, 0], f"iter {i} mode={mode} errs={errs}"
    err, _, _, st = shm_rpc(mm_p2, k_p2, OP_FSTAT, fd=fd2, inst=pinst)
    assert err == 0
    sz = struct.unpack("<QQ", st[:16])[1]
    if sz == 1:
        shrink1_won += 1
        assert shm_rpc(mm_p2, k_p2, OP_FTRUNCATE, fd=fd2, inst=pinst, offset=8192)[0] == 0
        err, n, _, data = shm_rpc(mm_p2, k_p2, OP_PREAD, fd=fd2, inst=pinst, offset=1, length=8191)
        assert err == 0 and n == 8191 and data == zeros_8191, f"iter {i}: nonzero tail leaked after shrink(1)"
    elif sz == 0:
        shrink0_won += 1
        assert shm_rpc(mm_p2, k_p2, OP_FTRUNCATE, fd=fd2, inst=pinst, offset=8192)[0] == 0
        err, n, _, data = shm_rpc(mm_p2, k_p2, OP_PREAD, fd=fd2, inst=pinst, offset=0, length=8192)
        assert err == 0 and n == 8192 and data == zeros_8192, f"iter {i}: nonzero data leaked after shrink(0)/O_TRUNC"
    else:
        assert sz == 8192, f"unexpected size {sz}"

assert shm_rpc(mm_p1, k_p1, OP_CLOSE, fd=fd1, inst=pinst)[0] == 0
assert shm_rpc(mm_p2, k_p2, OP_CLOSE, fd=fd2, inst=pinst)[0] == 0
assert shrink1_won > 0 and shrink0_won > 0, f"insufficient race coverage: shrink1={shrink1_won} shrink0={shrink0_won}"
print(f"2. Concurrent SHM write vs shrink/O_TRUNC passed (150 iters, shrink1={shrink1_won}, shrink0={shrink0_won}): OK")

# 3. Post-reclaim RO reads fail closed with ESTALE (AF_UNIX & SHM)
err, rfd_u, rinst, _ = rpc(rs_unix, OP_OPEN, arg1=os.O_RDONLY, p1=b"/pgp/old_file")
assert err == 0
err, rfd_s, rinst2, _ = shm_rpc(mm_r, k_r, OP_OPEN, arg1=os.O_RDONLY, p1=b"/pgp/old_file")
assert err == 0 and rinst == rinst2
assert rpc(rs_unix, OP_PREAD, fd=rfd_u, inst=rinst, offset=0, length=len(pat_a))[3] == pat_a
assert shm_rpc(mm_r, k_r, OP_PREAD, fd=rfd_s, inst=rinst, offset=0, length=len(pat_a))[3] == pat_a

assert rpc(ps, OP_UNLINK, p1=b"/pgp/old_file")[0] == 0
time.sleep(0.7)
err, pfd2, pinst, _ = rpc(ps, OP_OPEN, arg1=os.O_CREAT | os.O_RDWR | os.O_TRUNC, offset=0o600, p1=b"/pgp/new_file")
assert err == 0
pat_b = b"NEW_SECRET_DATA_BBBB!!" * 200
assert rpc(ps, OP_PWRITE, fd=pfd2, inst=pinst, offset=0, payload=pat_b)[0] == 0
assert rpc(ps, OP_FSYNC, fd=pfd2, inst=pinst)[0] == 0
assert rpc(ps, OP_CLOSE, fd=pfd2, inst=pinst)[0] == 0

assert rpc(rs_unix, OP_PREAD, fd=rfd_u, inst=rinst, offset=0, length=len(pat_a))[0] == errno.ESTALE
assert shm_rpc(mm_r, k_r, OP_PREAD, fd=rfd_s, inst=rinst, offset=0, length=len(pat_a))[0] == errno.ESTALE
print("3. Post-reclaim RO reads fail closed with ESTALE (AF_UNIX & SHM): OK")

# 4. RO->RW promotion + closing retained reclaimed FDs preserves reused new_file
assert rpc(ps, OP_UMOUNT, p1=b"pgp")[0] == 0
assert rpc(rs_unix, OP_REMOUNT, arg1=MNT_RDWR | MNT_FORCE, p1=b"pgp")[0] == 0
assert rpc(rs_unix, OP_CLOSE, fd=rfd_u, inst=rinst)[0] == 0
assert shm_rpc(mm_r, k_r, OP_CLOSE, fd=rfd_s, inst=rinst)[0] == 0
time.sleep(0.7)
err, rfd_new, rinst, _ = shm_rpc(mm_r, k_r, OP_OPEN, arg1=os.O_RDONLY, p1=b"/pgp/new_file")
assert err == 0
err, n, _, d = shm_rpc(mm_r, k_r, OP_PREAD, fd=rfd_new, inst=rinst, offset=0, length=len(pat_b))
assert err == 0 and d == pat_b, "new_file corrupted after closing retained reclaimed FD"
print("4. RO->RW promotion + close retained reclaimed FD preserves live new_file: OK")
print("ALL PROTOCOL & CONCURRENCY REGRESSION TESTS PASSED!")
PY
