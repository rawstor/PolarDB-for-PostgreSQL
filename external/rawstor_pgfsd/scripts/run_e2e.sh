#!/usr/bin/env bash
# Copyright (c) 2026, RawStor
# Licensed under the Apache License, Version 2.0 (see http://www.apache.org/licenses/LICENSE-2.0).
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

WORK="$(make_workdir polardb_rawstor_e2e)"
trap 'stop_cluster; rm -rf "$WORK"' EXIT

echo "=== [1/6] Starting rawstor-mds + 3x rawstor-ost (raw://, width=3) ==="
start_rawstor_cluster "$WORK" 18776
"$RAW/cli/rawstor" --insecure location list mds://127.0.0.1:18776

echo "=== [2/6] Starting 2x rawstor-pgfsd (primary + replica with --fence-cmd) ==="
PSOCK="$WORK/pgfsd-primary.sock"
RSOCK="$WORK/pgfsd-replica.sock"
FENCE_HOOK="$WORK/fence_primary.sh"
cat > "$FENCE_HOOK" <<EOF
#!/usr/bin/env bash
set -euo pipefail
echo "[fence-hook] disk=\${PGFS_DISK:-} old_epoch=\${PGFS_OLD_EPOCH:-} new_epoch=\${PGFS_NEW_EPOCH:-} contended=\${PGFS_CONTENDED:-}" >> "$WORK/fence.log"
kill_and_wait() {
    local pid="\$1" st
    [ -n "\$pid" ] || return 0
    if kill -0 "\$pid" 2>/dev/null; then
        kill -9 "\$pid" 2>/dev/null || true
        for _ in \$(seq 1 50); do
            st=\$(ps -o stat= -p "\$pid" 2>/dev/null | tr -d '[:space:]' || true)
            [ -z "\$st" ] || [[ "\$st" == Z* ]] && return 0
            sleep 0.05
        done
        echo "[fence-hook] ERROR: pid \$pid did not terminate" >&2
        return 1
    fi
}
# Isolate BOTH the prior PostgreSQL primary and its rawstor-pgfsd storage writer
# before returning success.
if [ -f "$WORK/primary/postmaster.pid" ]; then
    pm_pid=\$(head -n 1 "$WORK/primary/postmaster.pid" 2>/dev/null || true)
    kill_and_wait "\$pm_pid"
fi
if [ -f "$WORK/primary_pgfsd.pid" ]; then
    pgfsd_pid=\$(cat "$WORK/primary_pgfsd.pid" 2>/dev/null || true)
    kill_and_wait "\$pgfsd_pid"
fi
EOF
chmod 0700 "$FENCE_HOOK"
start_pgfsd 18776 "$PSOCK" pg1 "$WORK/pgfsd-primary.log" --fence-cmd "$FENCE_HOOK"
echo "$LAST_PGFSD_PID" > "$WORK/primary_pgfsd.pid"
start_pgfsd 18776 "$RSOCK" pg1 "$WORK/pgfsd-replica.log" --fence-cmd "$FENCE_HOOK"
sleep 0.5
"$PGFS/rawstor-pgfs-cli" -s "$PSOCK" ping
"$PGFS/rawstor-pgfs-cli" -s "$RSOCK" ping

echo "=== [3/6] Initializing PolarDB Primary into rawstor:///pg1 ==="
PDIR="$WORK/primary"
RDIR="$WORK/replica"
init_polardb_primary "$PDIR" "$PSOCK" pg1 16432 "$WORK/primary.log"

echo "=== [4/6] Starting PolarDB RO Replica sharing rawstor:///pg1 ==="
init_polardb_replica "$RDIR" "$PDIR" "$RSOCK" pg1 16432 16433 replica1 "$WORK/replica.log"

echo "=== [5/6] Functional + pgbench tests (RW on Primary, RO on Replica) ==="
"$POLAR/bin/psql" -v ON_ERROR_STOP=1 -h "$PDIR" -p 16432 postgres -c "
  CREATE TABLE smoke(id int PRIMARY KEY, payload text);
  INSERT INTO smoke VALUES (1, 'rawstor'), (2, 'polardb'), (3, 'logindex');
  UPDATE smoke SET payload = 'polardb_updated' WHERE id = 2;
"
sleep 0.5
SMOKE_RO=$("$POLAR/bin/psql" -v ON_ERROR_STOP=1 -h "$RDIR" -p 16433 -d postgres -tAc "
  SELECT pg_is_in_recovery(), count(*), string_agg(payload, ',' ORDER BY id) FROM smoke;
")
echo "Replica smoke: $SMOKE_RO"
[ "$SMOKE_RO" = "t|3|rawstor,polardb_updated,logindex" ] || { echo "FAIL: unexpected replica smoke: $SMOKE_RO"; exit 1; }

"$POLAR/bin/pgbench" -h "$PDIR" -p 16432 -i -s 5 postgres
"$POLAR/bin/pgbench" -h "$PDIR" -p 16432 -c 4 -j 4 -T 5 postgres &
PB1=$!
"$POLAR/bin/pgbench" -h "$RDIR" -p 16433 -n -S -c 4 -j 4 -T 5 postgres &
PB2=$!
wait "$PB1"
wait "$PB2"

P_BAL=$("$POLAR/bin/psql" -v ON_ERROR_STOP=1 -h "$PDIR" -p 16432 -d postgres -tAc "SELECT count(*), sum(abalance) FROM pgbench_accounts;")
R_BAL=""
for _ in $(seq 1 40); do
    R_BAL=$("$POLAR/bin/psql" -v ON_ERROR_STOP=1 -h "$RDIR" -p 16433 -d postgres -tAc "SELECT count(*), sum(abalance) FROM pgbench_accounts;")
    [ "$R_BAL" = "$P_BAL" ] && break
    sleep 0.2
done
echo "Balances primary=$P_BAL replica=$R_BAL"
[ "$R_BAL" = "$P_BAL" ] || { echo "FAIL: primary/replica balance mismatch: $P_BAL vs $R_BAL"; exit 1; }

OBJ_LIST=$("$RAW/cli/rawstor" --insecure object list mds://127.0.0.1:18776)
echo "$OBJ_LIST"
OBJ_CNT=$(grep -cE '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' <<<"$OBJ_LIST")
[ "$OBJ_CNT" -ge 2 ] && [ "$OBJ_CNT" -le 3 ] || { echo "FAIL: expected 2-3 MDS objects (meta, data, optional lease claim), got $OBJ_CNT"; exit 1; }
grep -m1 "IO queue engine" "$WORK/ost1.log" || { echo "FAIL: expected IO queue engine log in ost1.log"; exit 1; }

echo "=== [6/6] Crash Primary (SIGKILL) -> Promote RO Replica -> Restart ==="
kill -9 "$(head -n 1 "$PDIR/postmaster.pid")" 2>/dev/null || true
pkill -9 -f "$PDIR" 2>/dev/null || true
sleep 1

RAWSTOR_PGFSD_SOCK="$RSOCK" "$POLAR/bin/pg_ctl" -D "$RDIR" promote
sleep 2
grep -q "disk=pg1" "$WORK/fence.log" || { echo "FAIL: expected --fence-cmd hook to execute during promote"; exit 1; }
"$POLAR/bin/psql" -v ON_ERROR_STOP=1 -h "$RDIR" -p 16433 -d postgres -c \
  "INSERT INTO smoke VALUES (4, 'after_promote');"
PROMO_OUT=$("$POLAR/bin/psql" -v ON_ERROR_STOP=1 -h "$RDIR" -p 16433 -d postgres -tAc "
  SELECT pg_is_in_recovery(), count(*), string_agg(payload, ',' ORDER BY id) FROM smoke;
")
echo "Post-promote smoke: $PROMO_OUT"
[ "$PROMO_OUT" = "f|4|rawstor,polardb_updated,logindex,after_promote" ] || { echo "FAIL: unexpected post-promote smoke: $PROMO_OUT"; exit 1; }
PROMO_BAL=$("$POLAR/bin/psql" -v ON_ERROR_STOP=1 -h "$RDIR" -p 16433 -d postgres -tAc "SELECT count(*), sum(abalance) FROM pgbench_accounts;")
[ "$PROMO_BAL" = "$P_BAL" ] || { echo "FAIL: post-promote balance mismatch: $PROMO_BAL vs $P_BAL"; exit 1; }

RAWSTOR_PGFSD_SOCK="$RSOCK" "$POLAR/bin/pg_ctl" -D "$RDIR" stop -m fast
RAWSTOR_PGFSD_SOCK="$RSOCK" "$POLAR/bin/pg_ctl" -D "$RDIR" -l "$WORK/replica_restarted.log" start
RESTART_SMOKE=$("$POLAR/bin/psql" -v ON_ERROR_STOP=1 -h "$RDIR" -p 16433 -d postgres -tAc "
  SELECT pg_is_in_recovery(), count(*), string_agg(payload, ',' ORDER BY id) FROM smoke;
")
RESTART_BAL=$("$POLAR/bin/psql" -v ON_ERROR_STOP=1 -h "$RDIR" -p 16433 -d postgres -tAc "SELECT count(*), sum(abalance) FROM pgbench_accounts;")
echo "Post-restart smoke=$RESTART_SMOKE bal=$RESTART_BAL"
[ "$RESTART_SMOKE" = "f|4|rawstor,polardb_updated,logindex,after_promote" ] || { echo "FAIL: unexpected post-restart smoke: $RESTART_SMOKE"; exit 1; }
[ "$RESTART_BAL" = "$P_BAL" ] || { echo "FAIL: post-restart balance mismatch: $RESTART_BAL vs $P_BAL"; exit 1; }
echo "ALL POLARDB-ON-RAWSTOR E2E TESTS PASSED!"
