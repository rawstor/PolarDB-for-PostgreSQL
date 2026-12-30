#!/usr/bin/env bash
# Copyright (c) 2026, RawStor
# Licensed under the Apache License, Version 2.0 (see http://www.apache.org/licenses/LICENSE-2.0).
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PGFS="${PGFS_DIR:-$(cd "$SCRIPT_DIR/.." && pwd)}"
REPO_ROOT="$(cd "$PGFS/../.." && pwd)"
RAW="${RAWSTOR_DIR:?Set RAWSTOR_DIR to librawstor build tree}"
POLAR="${POLAR_PREFIX:-$REPO_ROOT/install}"
POLAR_CONF_SAMPLE="${POLAR_CONF_SAMPLE:-$REPO_ROOT/src/backend/utils/misc/polardb.conf.sample}"

unset RAWSTOR_PGFSD_SOCK
export RAWSTOR_OPTS_RAWIO=uring
export RAWSTOR_OPTS_RAWIO_URING_PLUGIN="$RAW/librawio/src/.libs/librawio-uring.so"
export RAWSTOR_MDS_OPTS_HEARTBEAT_INTERVAL=500
ulimit -n 65536 2>/dev/null || true
sudo -n prlimit --pid=$$ --memlock=unlimited 2>/dev/null || true

WORK="$(mktemp -d /tmp/rawstor_mds_polardb_e2e.XXXXXX)"
OST_PIDS=()
PGFSD_PIDS=()
MDS_PIDS=()
PG_DIRS=()

cleanup() {
    local rc=$?
    set +e
    for p in "${MDS_PIDS[@]}"; do kill -9 "$p" 2>/dev/null; done
    for d in "${PG_DIRS[@]}"; do
        if [ -f "$d/postmaster.pid" ]; then
            local pgpid
            pgpid=$(head -n 1 "$d/postmaster.pid" 2>/dev/null || true)
            [ -n "$pgpid" ] && kill -CONT "$pgpid" 2>/dev/null || true
        fi
        timeout 3 "$POLAR/bin/pg_ctl" -D "$d" stop -m immediate >/dev/null 2>&1 || true
    done
    for p in "${PGFSD_PIDS[@]}"; do
        kill -CONT "$p" 2>/dev/null || true
        kill -9 "$p" 2>/dev/null || true
    done
    for p in "${OST_PIDS[@]}"; do kill -9 "$p" 2>/dev/null; done
    wait 2>/dev/null || true
    if [ "$rc" -eq 0 ] && [ "${KEEP_WORK:-0}" = "0" ]; then
        rm -rf "$WORK"
    else
        echo "Work directory preserved at: $WORK"
    fi
}
trap cleanup EXIT

MDS_PORT=19776
OST1_PORT=19777
OST2_PORT=19778
OST3_PORT=19779
OST_ID_ARR=(
    "11111111-1111-4111-8111-000000197771"
    "11111111-1111-4111-8111-000000197772"
    "11111111-1111-4111-8111-000000197773"
)
DIRECT_OSTS="ost://127.0.0.1:${OST1_PORT},ost://127.0.0.1:${OST2_PORT},ost://127.0.0.1:${OST3_PORT}"
OST_IDS="${OST_ID_ARR[0]},${OST_ID_ARR[1]},${OST_ID_ARR[2]}"
PAXOS_PEERS="127.0.0.1:19801,127.0.0.1:19802,127.0.0.1:19803"
MANIFEST="$WORK/mds_system.manifest"

echo "=== [1/7] Cold start: 3 shared rawstor-ost (NO MDS running yet!) ==="
for i in 1 2 3; do
    oport=$((MDS_PORT + i))
    oid="${OST_ID_ARR[$((i - 1))]}"
    mkdir -p "$WORK/ost${i}"
    "$RAW/ost/src/rawstor-ost" --insecure -b "127.0.0.1:${oport}" \
        -w 2 --queue-size 256 \
        --mds "mds://127.0.0.1:${MDS_PORT}" --id "$oid" \
        --advertise "ost://127.0.0.1:${oport}" --domain-path "rack${i}/srv${i}" \
        "file://$WORK/ost${i}" \
        >"$WORK/ost${i}.log" 2>&1 &
    OST_PIDS+=($!)
done
sleep 1.0

echo "=== [2/7] Start 3x rawstor-pgfsd --direct + CASPaxos (etcd-free!) ==="
umask 077
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 \
    -subj /CN=pgfs-test-ca -keyout "$WORK/ca.key" -out "$WORK/ca.crt" 2>/dev/null
for i in 1 2 3; do
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
        -subj "/CN=pgfs-$i" -keyout "$WORK/$i.key" -out "$WORK/$i.csr" 2>/dev/null
    openssl x509 -req -in "$WORK/$i.csr" -CA "$WORK/ca.crt" -CAkey "$WORK/ca.key" \
        -days 1 -set_serial "$i" -extfile <(echo "subjectAltName=DNS:pgfs-$i") \
        -out "$WORK/$i.crt"
done
# Invalid configurations must fail before opening an acceptor.
expect_refusal() {
    local expected=$1 rc=0
    shift
    timeout 5 "$PGFS/rawstor-pgfsd" --sock "$WORK/check.sock" --direct "$DIRECT_OSTS" \
        --host-id 1 --paxos-peers "$PAXOS_PEERS" --paxos-bind 127.0.0.1:19801 \
        --paxos-state "$WORK/check.state" "$@" >"$WORK/check.log" 2>&1 || rc=$?
    if [ "$rc" -ne "$expected" ]; then
        cat "$WORK/check.log" >&2
        exit 1
    fi
}
expect_refusal 2
expect_refusal 2 --lease-ms 0 --paxos-ca "$WORK/ca.crt" --paxos-cert "$WORK/1.crt" --paxos-key "$WORK/1.key"
expect_refusal 1 --paxos-ca "$WORK/ca.crt" --paxos-cert "$WORK/2.crt" --paxos-key "$WORK/2.key"
grep -q 'Cannot load CASPaxos mTLS identity' "$WORK/check.log"

start_pgfsd() {
    local idx="$1"
    local sock="$WORK/pgfsd${idx}.sock"
    local pport=$((19800 + idx))
    local extra=()
    [ "$idx" -eq 1 ] && extra+=(--write-manifest "$MANIFEST")
    "$PGFS/rawstor-pgfsd" \
        --direct "$DIRECT_OSTS" --ost-ids "$OST_IDS" \
        --host-id "$idx" --paxos-bind "127.0.0.1:${pport}" \
        --paxos-peers "$PAXOS_PEERS" --paxos-state "$WORK/paxos${idx}.state" \
        --paxos-ca "$WORK/ca.crt" --paxos-cert "$WORK/$idx.crt" --paxos-key "$WORK/$idx.key" \
        --allow-unsafe-timed-takeover \
        --sock "$sock" --disk mdsdb --workers 4 --data-init-mb 4096 --lease-ms 1200 \
        "${extra[@]}" >>"$WORK/pgfsd${idx}.log" 2>&1 &
    local pid=$!
    PGFSD_PIDS+=($pid)
    printf -v "PGFSD_PID_${idx}" '%d' "$pid"
}

for i in 1 2 3; do
    start_pgfsd "$i"
done
sleep 0.8
for i in 1 2 3; do
    "$PGFS/rawstor-pgfs-cli" -s "$WORK/pgfsd${i}.sock" ping
done

echo "=== [3/7] Bootstrap PolarDB-MDS Primary (17432) + 2 RO Replicas (17433, 17434) ==="
PDIR="$WORK/pg1"
R1DIR="$WORK/pg2"
R2DIR="$WORK/pg3"

export PGPASSFILE="$WORK/pgpass"
openssl rand -hex 24 > "$WORK/password"
printf '127.0.0.1:*:*:*:%s\n' "$(cat "$WORK/password")" > "$PGPASSFILE"
"$POLAR/bin/initdb" -D "$PDIR" -k --auth-local=peer --auth-host=scram-sha-256 --pwfile="$WORK/password" --wal-segsize=16 >/dev/null
mv -f "$PDIR/polar_settings.conf" "$PDIR/global/polar_settings.conf"
"$PGFS/rawstor-pgfs-cli" -s "$WORK/pgfsd1.sock" mount mdsdb rw
for d in base global pg_tblspc pg_wal pg_logindex pg_twophase pg_xact pg_commit_ts pg_multixact; do
    "$PGFS/rawstor-pgfs-cli" -s "$WORK/pgfsd1.sock" cp-in "$PDIR/$d" "/mdsdb/$d"
done
for bd in "$PDIR"/base/*; do [ -d "$bd" ] && rm -rf "$bd"/*; done
rm -rf "$PDIR"/global/* "$PDIR/pg_wal" "$PDIR/pg_logindex" "$PDIR/pg_twophase" \
       "$PDIR/pg_xact" "$PDIR/pg_commit_ts" "$PDIR/pg_multixact"

cat "$POLAR_CONF_SAMPLE" >> "$PDIR/postgresql.conf"
cat >> "$PDIR/postgresql.conf" <<EOF
port = 17432
logging_collector = off
polar_disk_name = 'mdsdb'
polar_hostid = 1
polar_vfs.localfs_mode = off
polar_datadir = 'rawstor:///mdsdb'
polar_vfs.rawstor_socket = '$WORK/pgfsd1.sock'
EOF
PG_DIRS+=("$PDIR")
"$POLAR/bin/pg_ctl" -D "$PDIR" -l "$WORK/pg1.log" start >/dev/null

"$POLAR/bin/createdb" -h 127.0.0.1 -p 17432 mds

start_ro_replica() {
    local rdir="$1" rsock="$2" rport="$3" hid="$4" slot="$5" log="$6"
    mkdir -m 700 -p "$rdir"
    for sub in base global pg_dynshmem pg_log pg_logical pg_logical/mappings pg_logical/snapshots \
               pg_notify pg_replslot pg_serial pg_snapshots pg_stat pg_stat_tmp pg_subtrans \
               pg_tblspc pg_twophase pg_commit_ts pg_multixact pg_multixact/members pg_multixact/offsets pg_xact; do
        mkdir -m 700 -p "$rdir/$sub"
    done
    echo "17" > "$rdir/PG_VERSION"
    chmod 600 "$rdir/PG_VERSION"
    "$PGFS/rawstor-pgfs-cli" -s "$rsock" mount mdsdb ro
    for bd in $("$PGFS/rawstor-pgfs-cli" -s "$rsock" ls "/mdsdb/base" | grep -v '^\.\.*$'); do
        mkdir -m 700 -p "$rdir/base/$bd"
    done
    cp "$PDIR"/*.conf "$rdir/"
    "$POLAR/bin/psql" -h 127.0.0.1 -p 17432 postgres \
        -c "SELECT pg_create_physical_replication_slot('$slot');" >/dev/null
    cat >> "$rdir/postgresql.conf" <<EOF
port = $rport
polar_hostid = $hid
polar_vfs.rawstor_socket = '$rsock'
primary_conninfo = 'host=127.0.0.1 port=17432 dbname=postgres application_name=$slot'
primary_slot_name = '$slot'
EOF
    touch "$rdir/replica.signal"
    PG_DIRS+=("$rdir")
    "$POLAR/bin/pg_ctl" -D "$rdir" -l "$log" start >/dev/null
}

start_ro_replica "$R1DIR" "$WORK/pgfsd2.sock" 17433 2 replica1 "$WORK/pg2.log"
start_ro_replica "$R2DIR" "$WORK/pgfsd3.sock" 17434 3 replica2 "$WORK/pg3.log"

echo "System manifest generated by rawstor-pgfsd:"
cat "$MANIFEST"
META_UUID=$(grep '^meta_uuid=' "$MANIFEST" | cut -d= -f2)
DATA_UUID=$(grep '^data_uuid=' "$MANIFEST" | cut -d= -f2)

echo "=== [4/7] Start Active + Standby rawstor-mds on PolarDB-MDS ==="
PG_MULTI_URI="postgres://127.0.0.1:17432,127.0.0.1:17433,127.0.0.1:17434/mds?target_session_attrs=read-write"

"$RAW/mds/src/rawstor-mds" --insecure -b "127.0.0.1:${MDS_PORT}" \
    -d "$PG_MULTI_URI" --system-manifest "$MANIFEST" \
    >"$WORK/mds1.log" 2>&1 &
MDS1_PID=$!
MDS_PIDS+=($MDS1_PID)
sleep 1.2

"$RAW/mds/src/rawstor-mds" --insecure -b "127.0.0.1:${MDS_PORT}" \
    -d "$PG_MULTI_URI" --system-manifest "$MANIFEST" \
    >"$WORK/mds2.log" 2>&1 &
MDS2_PID=$!
MDS_PIDS+=($MDS2_PID)
sleep 1.5

wait_osts_registered() {
    local log="$1"
    for _ in $(seq 1 40); do
        local ok=1
        for oid in "${OST_ID_ARR[@]}"; do
            if ! grep -qE "OST ${oid} (registered at|is available)" "$log" 2>/dev/null; then
                ok=0
                break
            fi
        done
        [ "$ok" -eq 1 ] && return 0
        sleep 0.5
    done
    echo "Timed out waiting for all 3 distinct OSTs to register in $log"
    cat "$log"
    return 1
}

grep -q "Acquired MDS leader advisory lock" "$WORK/mds1.log"
grep -q "Standby: waiting for MDS leader advisory lock" "$WORK/mds2.log"
echo "Active/Standby MDS advisory lock verified!"
wait_osts_registered "$WORK/mds1.log"
echo "All 3 distinct shared OSTs registered with MDS1!"

"$RAW/cli/rawstor" --insecure location list "mds://127.0.0.1:${MDS_PORT}"

echo "Checking --held-by on shared OST1 (must include PolarDB-MDS system objects):"
HELD=$("$RAW/cli/rawstor" --insecure object list --held-by "ost://127.0.0.1:${OST1_PORT}" "mds://127.0.0.1:${MDS_PORT}")
echo "$HELD"
for id in "$META_UUID" "$DATA_UUID"; do
    [[ -n "$id" && "$HELD" == *"$id"* ]]
    echo "Verifying system object deletion is refused (EPERM) for $id"
    if LC_ALL=C "$RAW/cli/rawstor" --insecure object remove "mds://127.0.0.1:${MDS_PORT}/$id" >"$WORK/remove.log" 2>&1; then
        echo "ERROR: system object was deleted!"
        exit 1
    fi
    grep -Ei 'Operation not permitted|EPERM' "$WORK/remove.log" || { cat "$WORK/remove.log"; exit 1; }
done
HELD=$("$RAW/cli/rawstor" --insecure object list --held-by "ost://127.0.0.1:${OST1_PORT}" "mds://127.0.0.1:${MDS_PORT}")
[[ "$HELD" == *"$META_UUID"* && "$HELD" == *"$DATA_UUID"* ]]
echo "System object removal properly refused!"

USER_OBJ1="22222222-2222-4222-8222-000000000001"
"$RAW/cli/rawstor" --insecure object create \
    -t "mds://127.0.0.1:${MDS_PORT}/${USER_OBJ1}" \
    --size=16M --chunk-size=4M --mirrors=3
"$RAW/cli/rawstor" --insecure testio "mds://127.0.0.1:${MDS_PORT}/${USER_OBJ1}" -b 4K -c 16 -d 4 >/dev/null
sleep 0.5
echo "Querying MDS objects table on PolarDB RO Replica (port 17433):"
"$POLAR/bin/psql" -h 127.0.0.1 -p 17433 mds -c "SELECT pg_is_in_recovery(), count(*) AS total_objects FROM objects WHERE origin_id IS NULL;"

echo "=== [5/7] Failover #1: SIGKILL Active MDS -> Standby takeover ==="
kill -9 "$MDS1_PID"
sleep 2.0
grep -q "Acquired MDS leader advisory lock" "$WORK/mds2.log"
"$RAW/cli/rawstor" --insecure object list "mds://127.0.0.1:${MDS_PORT}" | grep -q "$USER_OBJ1"
echo "Standby MDS2 took over cleanly!"

echo "=== [6/7] Failover #2: SIGSTOP PolarDB Primary + concurrent 2-RO promote + zombie fence + OST loss ==="
PG1_PID=$(head -n 1 "$PDIR/postmaster.pid")
kill -STOP "$PG1_PID" "$PGFSD_PID_1"
sleep 1.6

# Launch concurrent forced remount on RO1 and RO2 simultaneously!
RC2=0; RC3=0
"$PGFS/rawstor-pgfs-cli" -s "$WORK/pgfsd2.sock" remount mdsdb rw force >"$WORK/remount2.out" 2>&1 &
P_R2=$!
"$PGFS/rawstor-pgfs-cli" -s "$WORK/pgfsd3.sock" remount mdsdb rw force >"$WORK/remount3.out" 2>&1 &
P_R3=$!
wait "$P_R2" || RC2=$?
wait "$P_R3" || RC3=$?
echo "Concurrent CASPaxos promote exit codes: RO1=$RC2 RO2=$RC3"

if { [ "$RC2" -eq 0 ] && [ "$RC3" -eq 0 ]; } || { [ "$RC2" -ne 0 ] && [ "$RC3" -ne 0 ]; }; then
    echo "ERROR: Expected exactly ONE CASPaxos winner!"
    cat "$WORK/pgfsd2.log" "$WORK/pgfsd3.log"
    exit 1
fi

if [ "$RC2" -eq 0 ]; then
    WIN_DIR="$R1DIR"; WIN_SOCK="$WORK/pgfsd2.sock"; WIN_PORT=17433; WIN_NAME="RO1"; WIN_PGFSD_PID="$PGFSD_PID_2"
    LOSE_DIR="$R2DIR"; LOSE_SOCK="$WORK/pgfsd3.sock"; LOSE_PORT=17434; LOSE_NAME="RO2"; LOSE_LOG="$WORK/pgfsd3.log"
else
    WIN_DIR="$R2DIR"; WIN_SOCK="$WORK/pgfsd3.sock"; WIN_PORT=17434; WIN_NAME="RO2"; WIN_PGFSD_PID="$PGFSD_PID_3"
    LOSE_DIR="$R1DIR"; LOSE_SOCK="$WORK/pgfsd2.sock"; LOSE_PORT=17433; LOSE_NAME="RO1"; LOSE_LOG="$WORK/pgfsd2.log"
fi
echo "CASPaxos elected single winner: $WIN_NAME (port $WIN_PORT)"

# Verify the losing RO replica remained mounted and readable (regression for mount teardown bug).
echo "Verifying losing RO replica ($LOSE_NAME, port $LOSE_PORT) stayed healthy:"
"$POLAR/bin/psql" -h 127.0.0.1 -p "$LOSE_PORT" mds -c "SELECT pg_is_in_recovery(), count(*) AS loser_ro_objects FROM objects WHERE origin_id IS NULL;"

RAWSTOR_PGFSD_SOCK="$WIN_SOCK" "$POLAR/bin/pg_ctl" -D "$WIN_DIR" promote >/dev/null
sleep 2.0
"$POLAR/bin/psql" -h 127.0.0.1 -p "$WIN_PORT" mds -c "SELECT pg_is_in_recovery(), count(*) AS objects_after_promote FROM objects WHERE origin_id IS NULL;"

# Resume frozen old Primary and IMMEDIATELY attempt a write (must fail & self-fence!).
kill -CONT "$PGFSD_PID_1" "$PG1_PID"
if "$POLAR/bin/psql" -h 127.0.0.1 -p 17432 mds \
    -c "CREATE TABLE zombie_test(x int); INSERT INTO zombie_test VALUES (1); CHECKPOINT;" >/dev/null 2>&1; then
    echo "ERROR: Frozen old Primary write SUCCEEDED (split-brain)!"
    exit 1
fi
sleep 0.5
if ! grep -q "SELF-FENCED" "$WORK/pgfsd1.log"; then
    echo "ERROR: old Primary did not self-fence!"
    tail -n 30 "$WORK/pgfsd1.log"
    exit 1
fi
ZOMBIE_EXISTS=$("$POLAR/bin/psql" -h 127.0.0.1 -p "$WIN_PORT" mds -tAc "SELECT to_regclass('zombie_test') IS NOT NULL;")
if [ "$ZOMBIE_EXISTS" != "f" ]; then
    echo "ERROR: zombie_test leaked onto promoted Primary!"
    exit 1
fi
echo "Frozen old Primary immediately refused write and SELF-FENCED (no split-brain)!"

# Start fresh MDS3 using multi-host URI -> auto-discovers newly promoted PolarDB Primary!
kill -9 "$MDS2_PID" 2>/dev/null || true
sleep 0.5
"$RAW/mds/src/rawstor-mds" --insecure -b "127.0.0.1:${MDS_PORT}" \
    -d "$PG_MULTI_URI" --system-manifest "$MANIFEST" \
    >"$WORK/mds3.log" 2>&1 &
MDS3_PID=$!
MDS_PIDS+=($MDS3_PID)
wait_osts_registered "$WORK/mds3.log"

echo "=== [7/7] Acceptor durability restart + 2nd PolarDB failover + OST loss + minority self-fence ==="
# Stop old PG1 + pgfsd1 and restart pgfsd1 to verify paxos1.state durable recovery.
timeout 5 "$POLAR/bin/pg_ctl" -D "$PDIR" stop -m immediate >/dev/null 2>&1 || true
kill -TERM "$PGFSD_PID_1" 2>/dev/null || true
wait "$PGFSD_PID_1" 2>/dev/null || true
start_pgfsd 1
sleep 0.8
"$PGFS/rawstor-pgfs-cli" -s "$WORK/pgfsd1.sock" ping
if ! grep -E "acceptor listening on 127\.0\.0\.1:19801 .*epoch=[2-9]" "$WORK/pgfsd1.log"; then
    echo "ERROR: restarted pgfsd1 did not recover durable CASPaxos epoch >= 2!"
    tail -n 20 "$WORK/pgfsd1.log"
    exit 1
fi
echo "Acceptor 1 recovered durable CASPaxos state across restart!"

# Refresh losing RO replica so it replays JOP_FENCE (advancing observed_paxos_epoch_)
# and then perform a 2nd PolarDB failover to it!
"$PGFS/rawstor-pgfs-cli" -s "$LOSE_SOCK" mount mdsdb ro
timeout 5 "$POLAR/bin/pg_ctl" -D "$WIN_DIR" stop -m immediate >/dev/null 2>&1 || true
kill -9 "$WIN_PGFSD_PID" 2>/dev/null || true
sleep 1.4

"$PGFS/rawstor-pgfs-cli" -s "$LOSE_SOCK" remount mdsdb rw force
RAWSTOR_PGFSD_SOCK="$LOSE_SOCK" "$POLAR/bin/pg_ctl" -D "$LOSE_DIR" promote >/dev/null
sleep 2.0
"$POLAR/bin/psql" -h 127.0.0.1 -p "$LOSE_PORT" mds \
    -c "SELECT pg_is_in_recovery(), count(*) AS objects_after_2nd_failover FROM objects WHERE origin_id IS NULL;"
echo "2nd PolarDB failover to $LOSE_NAME succeeded cleanly!"

# Restart MDS4 against the 2nd promoted Primary, then kill 1 of 3 OSTs (OST3)
# and verify PolarDB-MDS + MDS survive 1 OST loss!
kill -9 "$MDS3_PID" 2>/dev/null || true
sleep 0.5
"$RAW/mds/src/rawstor-mds" --insecure -b "127.0.0.1:${MDS_PORT}" \
    -d "$PG_MULTI_URI" --system-manifest "$MANIFEST" \
    >"$WORK/mds4.log" 2>&1 &
MDS4_PID=$!
MDS_PIDS+=($MDS4_PID)
wait_osts_registered "$WORK/mds4.log"

echo "Killing 1 of 3 shared OSTs (OST3) to verify PolarDB-MDS + MDS survive 1 OST loss..."
kill -9 "${OST_PIDS[2]}"
sleep 2.2

USER_OBJ2="22222222-2222-4222-8222-000000000002"
"$RAW/cli/rawstor" --insecure object create \
    -t "mds://127.0.0.1:${MDS_PORT}/${USER_OBJ2}" \
    --size=8M --chunk-size=4M --mirrors=1
"$RAW/cli/rawstor" --insecure testio "mds://127.0.0.1:${MDS_PORT}/${USER_OBJ2}" -b 4K -c 8 -d 4 >/dev/null
"$RAW/cli/rawstor" --insecure testio "mds://127.0.0.1:${MDS_PORT}/${USER_OBJ1}" -b 4K -c 4 -d 2 >/dev/null
"$RAW/cli/rawstor" --insecure object list "mds://127.0.0.1:${MDS_PORT}" | grep -q "$USER_OBJ2"
"$RAW/cli/rawstor" --insecure object list "mds://127.0.0.1:${MDS_PORT}" | grep -q "$USER_OBJ1"
echo "Existing and new user objects survived 1-of-3 OST loss!"

# Kill pgfsd1 so only 1 of 3 CASPaxos acceptors remains (quorum lost) -> must self-fence!
kill -9 "$PGFSD_PID_1" 2>/dev/null || true
sleep 1.6
if "$POLAR/bin/psql" -h 127.0.0.1 -p "$LOSE_PORT" mds \
    -c "CREATE TABLE minority_test(x int); INSERT INTO minority_test VALUES (1); CHECKPOINT;" >/dev/null 2>&1; then
    echo "ERROR: Write succeeded after losing CASPaxos quorum!"
    exit 1
fi
sleep 0.5
if ! grep -q "SELF-FENCED" "$LOSE_LOG"; then
    echo "ERROR: Primary did not self-fence after losing CASPaxos quorum!"
    tail -n 30 "$LOSE_LOG"
    exit 1
fi
echo "Primary self-fenced cleanly upon CASPaxos quorum loss!"

echo "================================================================"
echo "ALL 7 MDS-ON-POLARDB-ON-RAWSTOR E2E & FAILOVER TESTS PASSED!"
echo "================================================================"
