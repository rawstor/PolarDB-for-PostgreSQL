# RawStor VFS Backend (`rawstor://`) for PolarDB for PostgreSQL 17

This directory contains `rawstor-pgfsd` and `rawstor-pgfs-cli`, the local shared-storage daemon and CLI backing PolarDB's `POLAR_VFS_RAWSTOR` (`rawstor://`) VFS plugin (`src/polar_vfs/polar_rawstor.c`).

## Architecture

- **Zero external dependencies in PolarDB core:** `polar_rawstor.c` is pure C99 and talks to a local `rawstor-pgfsd` daemon per compute node over zero-copy shared memory (`memfd_create` + `SCM_RIGHTS` + `futex`/adaptive spin) with `AF_UNIX` fallback for control/large operations. PolarDB backends remain fork-safe while `rawstor-pgfsd` holds the `librawstor` `RawIOQueue` (`io_uring`) connections.
- **2-object Extent-FS per database cluster:** All PolarDB files (`base/`, `global/`, `pg_wal/`, `pg_logindex/`, `pg_xact/`, etc.) are stored inside **two** RawStor `mds://` objects:
  - `meta_obj`: Superblock (4 KiB) + LeaseBlock (4 KiB) + append-only `XXH3`-checksummed metadata & extent journal with async group commit.
  - `data_obj`: 64 KiB-unit adaptive extent allocator (up to 16 MiB contiguous extents for `pg_wal/`), auto-resize via `rawstor_target_resize()`, and deferred `write_zeroes(..., unmap=true)` reclamation (`--reclaim-delay-ms`, default `60000` ms, applied consistently to both live unlinks and mount replay). Like PolarFS (`pfsd`), `rawstor-pgfsd` relies on PolarDB's `polar_enable_sync_ddl = on` and replication-slot LSN pinning (`polar_calc_min_used_lsn`) during normal operation, with `--reclaim-delay-ms` adding an extra grace window (`0` disables automatic extent reuse entirely). Before zeroing or reusing any extent, the primary durably logs `JOP_EXTENT_RECLAIM` in `meta_obj`, and read-only replicas verify journal state both before and after physical reads so a reader holding an unlinked FD past reclamation fails closed with `ESTALE` instead of observing zeroed or reallocated data.
- **Multi-worker `io_uring` data plane:** `--workers N` (default `8`) independent `io_uring` threads, each with its own `RawstorObject*` handle to `data_obj`, fanning I/O across `rawstor-ost` workers in parallel. Each inode tracks per-handle dirty write sequences so `fsync` only flushes handles with unflushed writes to that file (and takes a direct `DataWorker` fast path when only the calling worker is dirty and metadata is already durable). A flush on a single handle can skip chunks dirtied through another handle (see [Chunk::flush](https://github.com/rawstor/librawstor/blob/b80b28d93edf8f745087f1570f1de09cfd1daa19/src/chunk.cpp#L6557-L6594)), so cross-handle dirty files still flush all contributing handles before syncing metadata. `data_obj` grows asynchronously via a low-watermark pre-grow state machine without blocking concurrent `fsync` or `open` RPCs.
- **Monotonic Lease Fencing:** Atomic MDS per-epoch claims + `LeaseBlock` (epoch + owner ID + lease duration) in `meta_obj` with async heartbeat and synchronous expiry verification before writes. Active or contended RW takeovers fail closed (`EPERM`) unless `--fence-cmd /abs/path/to/stonith-hook` is configured so takeover verifies external isolation of the prior owner (and its in-flight storage writes) before admitting writes. For local single-host testing without an external STONITH hook, `--allow-unsafe-timed-takeover` explicitly opts into timed lease-window takeover.

## Building

PolarDB itself builds normally without `librawstor`:

```bash
./configure --prefix=/opt/polardb --enable-minimal --disable-rpath --with-segsize=128
make -j$(nproc) install
```

Build `rawstor-pgfsd` against an installed `librawstor` (via `pkg-config`) or an uninstalled `librawstor` source/build tree:

```bash
# Against a librawstor build tree:
make -C external/rawstor_pgfsd RAWSTOR_DIR=/path/to/librawstor

# Or against system-installed librawstor:
make -C external/rawstor_pgfsd
```

## Quick Start

1. Start `rawstor-mds` and `rawstor-ost` (e.g., 3× `raw://` RawLogStore OSTs with `io_uring` and `RLIMIT_MEMLOCK=unlimited`).
2. Provision an owner-only (`0700`) socket directory owned by the PostgreSQL service user (e.g. `postgres`) and start `rawstor-pgfsd` as that same user on each compute host (the daemon creates the socket with mode `0600` and enforces matching peer UIDs via `SO_PEERCRED`):
   ```bash
   sudo install -d -o postgres -g postgres -m 0700 /run/rawstor-pgfsd
   sudo -u postgres env RAWSTOR_OPTS_RAWIO=uring ./external/rawstor_pgfsd/rawstor-pgfsd \
     --mds mds://127.0.0.1:7776 \
     --sock /run/rawstor-pgfsd/pgfsd.sock \
     --disk pg1 --width 3 --workers 8 \
     --fence-cmd /usr/local/sbin/pgfs-stonith.sh
   ```
3. As the same `postgres` user, initialize a fresh PostgreSQL cluster locally, mount `pg1` read-write, and import the shared directories into `rawstor:///pg1` inside a checked subshell so local files are only removed after every `cp-in` succeeds:
   ```bash
   sudo -u postgres bash -euo pipefail -c '
     /opt/polardb/bin/initdb -D /var/lib/polardb/primary -k --auth-local=peer --auth-host=scram-sha-256 --pwprompt --wal-segsize=16
     mv -f /var/lib/polardb/primary/polar_settings.conf /var/lib/polardb/primary/global/polar_settings.conf
     ./external/rawstor_pgfsd/rawstor-pgfs-cli -s /run/rawstor-pgfsd/pgfsd.sock mount pg1 rw
     for d in base global pg_tblspc pg_wal pg_logindex pg_twophase pg_xact pg_commit_ts pg_multixact; do
       ./external/rawstor_pgfsd/rawstor-pgfs-cli -s /run/rawstor-pgfsd/pgfsd.sock \
         cp-in "/var/lib/polardb/primary/$d" "/pg1/$d"
     done
     for bd in /var/lib/polardb/primary/base/*; do [ -d "$bd" ] && rm -rf "$bd"/*; done
     rm -rf /var/lib/polardb/primary/global/* /var/lib/polardb/primary/pg_wal \
            /var/lib/polardb/primary/pg_logindex /var/lib/polardb/primary/pg_twophase \
            /var/lib/polardb/primary/pg_xact /var/lib/polardb/primary/pg_commit_ts \
            /var/lib/polardb/primary/pg_multixact
   '
   ```
4. Configure PolarDB Primary (`/var/lib/polardb/primary/postgresql.conf`) and start with `pg_ctl`:
   ```ini
   shared_preload_libraries = '$libdir/polar_vfs,$libdir/polar_io_stat'
   polar_enable_shared_storage_mode = on
   polar_vfs.localfs_mode = off
   polar_disk_name = 'pg1'
   polar_hostid = 1
   polar_datadir = 'rawstor:///pg1'
   polar_vfs.rawstor_socket = '/run/rawstor-pgfsd/pgfsd.sock'
   # Recommended when RawLogStore provides atomic 8 KiB writes (au_size=8192):
   full_page_writes = off
   polar_has_partial_write = off
   polar_enable_fullpage_snapshot = off
   wal_init_zero = off
   wal_sync_method = open_datasync
   ```

## Direct OST bootstrap for the MDS database

Use this mode to store the PolarDB database used by RawStor MDS on the OSTs
before MDS is available. The daemon opens two fixed-size, mirrored objects
directly. Size them before import. Direct mode returns `ENOSPC` when the
metadata journal or data object fills. It does not resize either object.

Build with OpenSSL 3, xxHash and a compatible librawstor. The source build
uses the tree's librawstd headers. If you build against the installed
`rawstor.pc`, the Makefile uses the [pinned headers](vendor/rawstd/README.md)
because librawstor does not install them. Set `RAWSTD_INC` to use another
matching include directory.

Configure a dedicated CASPaxos group per disk. Every node must use the same
ordered list of peers, OSTs and OST UUIDs. Host IDs start at 1 and identify
positions in the peer list. Each acceptor must have its own persistent state
file on local storage. Never delete that file or restore an older copy to
rejoin a running cluster. Run only one instance of each identity. Configure
up to 64 members with stable endpoints. Names must resolve at startup and
are cached until restart to keep DNS out of lease renewal.

Consensus always uses TLS 1.3 with mutual authentication. Use a dedicated
cluster CA and a separate certificate and private key per host. Each leaf
must have exactly one DNS subject alternative name, `pgfs-N` for host ID N,
and be valid for both client and server use. The old `--paxos-auth-key`
option is no longer supported. Upgrade all members together.

The coordinator reuses a mutually authenticated connection per peer with
one RPC outstanding at a time. The acceptor dedicates a worker to each
certificate identity. Source addresses may differ from listener addresses.
Keep the listeners on an isolated network and restrict access to the daemon
service account on peer hosts. Cold starts and reconnects still need TCP
and TLS handshake capacity. Restart members to apply certificate changes.

`--tls` controls the separate RawStor storage connections.

Example for the first host, using the same service account and private
socket directory as in Quick Start above.

```bash
rawstor-pgfsd --disk mdsdb --sock /run/rawstor-pgfsd/pgfsd.sock \
  --tls --direct "ost://ost1:7777,ost://ost2:7777,ost://ost3:7777" \
  --ost-ids "$OST_IDS" --write-manifest /var/lib/pgfs/system.manifest \
  --host-id 1 --paxos-bind db1:19801 --paxos-peers db1:19801,db2:19801,db3:19801 \
  --paxos-state /var/lib/pgfs/acceptor.state --paxos-ca /etc/pgfs/ca.pem \
  --paxos-cert /etc/pgfs/node.pem --paxos-key /etc/pgfs/node.key \
  --lease-ms 1200 --data-init-mb 4096 --fence-cmd /usr/local/sbin/pgfs-fence
```

Set `OST_IDS` to the comma-separated UUIDs of the listed OSTs. Start a
majority before the first RW mount. Pass the resulting manifest to
`rawstor-mds --system-manifest` so it reserves both system objects.
Start replicas with the corresponding local identity, socket and state.
A replica may omit `--direct` and `--mds` to retrieve the OST list from an
already initialized group.

A quorum decision cannot cancel a write already accepted by an OST.
Configure an external fencing hook before any subsequent election. When
`PGFS_CONTENDED=1` and `PGFS_OLD_OWNER=0x0`, the hook must isolate **all**
older writers, including stalled candidates and already submitted I/O,
before returning success. It must refuse stale requests and fail if it
cannot verify isolation. Keep this policy consistent across all nodes.
The local test explicitly opts into unsafe timed takeover instead.

## Test & Benchmark Scripts

Under `external/rawstor_pgfsd/scripts/` (configure via `RAWSTOR_DIR` and `POLAR_PREFIX`):

- `run_e2e.sh` — Primary + RO Replica (`LogIndex`), `pgbench`, MDS 2-object check, `SIGKILL` failover (`pg_ctl promote`), and restart recovery.
- `test_mds_polardb.sh` runs the three-node direct bootstrap and failover suite with the PostgreSQL-enabled MDS from [librawstor #1039](https://github.com/rawstor/librawstor/pull/1039). It creates ephemeral test certificates and uses loopback storage connections.
- `test_fencing.sh` — Frozen live-zombie fencing (`SIGSTOP` Primary + `rawstor-pgfsd` -> `promote` Replica -> `SIGCONT` zombie write rejected with `EIO`/`PANIC`).
- `make check-wal RAWSTOR_DIR=/path/to/librawstor POLAR_PREFIX=/path/to/install` injects a flush failure during a synchronous commit and checks for a WAL sync PANIC.
- `make check-protocol RAWSTOR_DIR=/path/to/librawstor` runs the protocol suite with a temporary test daemon that injects a flush failure on the writing handle and verifies error propagation and retry across workers and transports.
- `test_protocol.sh` — Protocol and concurrency regressions (`instance_id` validation, descriptor access modes, SHM fast-write vs `ftruncate`/`O_TRUNC` tail zeroing, post-reclaim `ESTALE`, and RO->RW retained-FD safety).
- `test_migration_s3.sh` — Zero-downtime logical replication migration from standalone PG 17 to PolarDB-on-RawStor with S3 metadata dogfooding.
- `bench_vduse.sh` — Comparative `pgbench` benchmark against standalone PG 17 on `ext4`/`xfs` over `rawstor-vduse`.

For the regression suites that use `raw://` OSTs (`check-protocol`,
`check-wal`, `run_e2e.sh` and `test_fencing.sh`), build the daemon and
run the scripts with a librawstor tree that includes the RawLogStore OST
backend. The MDS branch used by the direct bootstrap test uses `file://`
OSTs and does not support that backend.
