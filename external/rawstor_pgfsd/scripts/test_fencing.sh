#!/usr/bin/env bash
# Copyright (c) 2026, RawStor
# Licensed under the Apache License, Version 2.0 (see http://www.apache.org/licenses/LICENSE-2.0).
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

WORK="$(make_workdir polardb_rawstor_fence)"
cleanup() {
    set +e
    [ -n "${OLD_PG_PIDS:-}" ] && kill -CONT $OLD_PG_PIDS 2>/dev/null
    [ -n "${P_PGFSD_PID:-}" ] && kill -CONT "$P_PGFSD_PID" 2>/dev/null
    stop_cluster
    [ -n "${OLD_PG_PIDS:-}" ] && kill -9 $OLD_PG_PIDS 2>/dev/null
    rm -rf "$WORK"
}
trap cleanup EXIT

echo "=== [1/5] Starting RawStor cluster + rawstor-pgfsd (--lease-ms 1000) ==="
start_rawstor_cluster "$WORK" 18876
PSOCK="$WORK/pgfsd-primary.sock"
RSOCK="$WORK/pgfsd-replica.sock"
SSOCK="$WORK/pgfsd-strict.sock"
FSOCK="$WORK/pgfsd-failfence.sock"
FENCE_LOG_HOOK="$WORK/fence_log.sh"
cat > "$FENCE_LOG_HOOK" <<EOF
#!/usr/bin/env bash
set -euo pipefail
echo "[fence-hook] disk=\${PGFS_DISK:-} old_epoch=\${PGFS_OLD_EPOCH:-} old_owner=\${PGFS_OLD_OWNER:-} new_epoch=\${PGFS_NEW_EPOCH:-} contended=\${PGFS_CONTENDED:-}" >> "$WORK/fence.log"
EOF
chmod 0700 "$FENCE_LOG_HOOK"
start_pgfsd 18876 "$PSOCK" pgf "$WORK/pgfsd-primary.log" --lease-ms 1000 --allow-unsafe-timed-takeover
P_PGFSD_PID=$LAST_PGFSD_PID
start_pgfsd 18876 "$RSOCK" pgf "$WORK/pgfsd-replica.log" --lease-ms 1000 --fence-cmd "$FENCE_LOG_HOOK"
start_pgfsd 18876 "$SSOCK" pgf "$WORK/pgfsd-strict.log" --lease-ms 1000
start_pgfsd 18876 "$FSOCK" pgf "$WORK/pgfsd-failfence.log" --lease-ms 1000 --fence-cmd /bin/false
sleep 0.5

echo "=== [2/5] Initializing PolarDB Primary (:16632) + RO Replica (:16633) ==="
PDIR="$WORK/primary"
RDIR="$WORK/replica"
init_polardb_primary "$PDIR" "$PSOCK" pgf 16632 "$WORK/primary.log"
init_polardb_replica "$RDIR" "$PDIR" "$RSOCK" pgf 16632 16633 rep_fence "$WORK/replica.log"

echo "=== [3/5] Seeding data on Primary & verifying fail-closed takeover without --fence-cmd ==="
"$POLAR/bin/psql" -h "$PDIR" -p 16632 postgres -c "
  CREATE TABLE fence_test(id int PRIMARY KEY, tag text);
  INSERT INTO fence_test SELECT g, 'before_freeze' FROM generate_series(1, 100) g;
"
if "$PGFS/rawstor-pgfs-cli" -s "$SSOCK" mount pgf rw >/dev/null 2>&1; then
    echo "FAIL: active takeover without --fence-cmd or --allow-unsafe-timed-takeover unexpectedly succeeded!"
    exit 1
fi
grep -q "refusing active takeover" "$WORK/pgfsd-strict.log"
# Primary must remain healthy and writable after both rejected and failed-fence
# takeover attempts, including clean lease release on restart.
if "$PGFS/rawstor-pgfs-cli" -s "$FSOCK" mount pgf rw >/dev/null 2>&1; then
    echo "FAIL: live takeover with failing --fence-cmd unexpectedly succeeded!"
    exit 1
fi
"$POLAR/bin/psql" -h "$PDIR" -p 16632 postgres -c "INSERT INTO fence_test VALUES (0, 'after_failed_fence');"
"$POLAR/bin/psql" -h "$PDIR" -p 16632 postgres -c "DELETE FROM fence_test WHERE id = 0;"
RAWSTOR_PGFSD_SOCK="$PSOCK" "$POLAR/bin/pg_ctl" -D "$PDIR" stop -m fast >/dev/null
RAWSTOR_PGFSD_SOCK="$PSOCK" "$POLAR/bin/pg_ctl" -D "$PDIR" -l "$WORK/primary_restarted.log" start >/dev/null
! grep -i "SELF-FENCED\|failed to release lease" "$WORK/pgfsd-primary.log" || {
    echo "FAIL: live primary lost authority after failed fence attempt!"
    exit 1
}
sleep 0.5
"$POLAR/bin/psql" -h "$RDIR" -p 16633 postgres -c "SELECT count(*), min(tag), max(tag) FROM fence_test;"

echo "=== [4/5] Freezing old Primary + pgfsd (SIGSTOP), testing failed fence preservation & Promoting Replica ==="
PM_PID=$(head -n 1 "$PDIR/postmaster.pid")
OLD_PG_PIDS="$PM_PID $(pgrep -P "$PM_PID" | tr '\n' ' ')"
kill -STOP $OLD_PG_PIDS "$P_PGFSD_PID"

# A failed fencing attempt must fail closed WITHOUT creating a superseding claim
# or overwriting LeaseBlock, so the subsequent takeover still receives the
# original owner (epoch=2 after the clean restart above).
if "$PGFS/rawstor-pgfs-cli" -s "$FSOCK" mount pgf rw >/dev/null 2>&1; then
    echo "FAIL: takeover with failing --fence-cmd unexpectedly succeeded!"
    exit 1
fi

RAWSTOR_PGFSD_SOCK="$RSOCK" "$POLAR/bin/pg_ctl" -D "$RDIR" promote
sleep 1.5
cat "$WORK/fence.log"
grep -qE "disk=pgf old_epoch=2 old_owner=0x[0-9a-f]+ new_epoch=3 contended=0" "$WORK/fence.log" || {
    echo "FAIL: subsequent takeover did not preserve original owner after failed fence!"
    exit 1
}
"$POLAR/bin/psql" -h "$RDIR" -p 16633 postgres -c "
  SELECT pg_is_in_recovery();
  SELECT pg_drop_replication_slot('rep_fence');
  INSERT INTO fence_test SELECT g, 'new_primary' FROM generate_series(101, 200) g;
"

echo "=== [5/5] Waking zombie Primary (SIGCONT) and verifying self-fencing ==="
kill -CONT "$P_PGFSD_PID" $OLD_PG_PIDS
sleep 0.2

set +e
ZOMBIE_OUT=$(timeout 10 "$POLAR/bin/psql" -h "$PDIR" -p 16632 postgres -c "
  INSERT INTO fence_test VALUES (999999, 'ZOMBIE_CORRUPTION');
" 2>&1)
ZOMBIE_RC=$?
set -e
echo "Zombie write rc=$ZOMBIE_RC: $ZOMBIE_OUT"
[ "$ZOMBIE_RC" -ne 0 ] || { echo "FAIL: Zombie Primary committed after promote!"; exit 1; }
[ "$ZOMBIE_RC" -ne 124 ] || { echo "FAIL: Zombie Primary timed out instead of being rejected!"; exit 1; }
if ! grep -qiE "Input/output error|PANIC|server closed the connection unexpectedly|terminating connection due to administrator command|could not write|could not flush" <<<"$ZOMBIE_OUT" \
   && ! grep -qiE "PANIC|Input/output error" "$WORK/primary.log" "$WORK/primary_restarted.log"; then
    echo "FAIL: Zombie Primary did not fail with storage EIO/PANIC (rc=$ZOMBIE_RC)"
    exit 1
fi

grep -i "SELF-FENCED" "$WORK/pgfsd-primary.log"

"$POLAR/bin/psql" -h "$RDIR" -p 16633 postgres -c "
  INSERT INTO fence_test VALUES (201, 'after_zombie_attempt');
  SELECT tag, count(*) FROM fence_test GROUP BY tag ORDER BY tag;
"
RAWSTOR_PGFSD_SOCK="$RSOCK" "$POLAR/bin/pg_ctl" -D "$RDIR" stop -m fast
RAWSTOR_PGFSD_SOCK="$RSOCK" "$POLAR/bin/pg_ctl" -D "$RDIR" -l "$WORK/replica_restarted.log" start
COUNTS=$("$POLAR/bin/psql" -h "$RDIR" -p 16633 -d postgres -tAc \
    "SELECT count(*), count(*) FILTER (WHERE id = 999999) FROM fence_test;")
echo "Post-restart verification (total|zombie_rows): $COUNTS"
[ "$COUNTS" = "201|0" ] || { echo "FAIL: Expected 201|0, got $COUNTS"; exit 1; }
echo "LIVE-ZOMBIE FENCING TEST PASSED (201|0)!"
