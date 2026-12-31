#!/usr/bin/env bash
# Copyright (c) 2026, RawStor
# Licensed under the Apache License, Version 2.0 (see http://www.apache.org/licenses/LICENSE-2.0).
# Shared cluster bootstrap and teardown helpers for rawstor-pgfsd test/bench scripts.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[1]}")" && pwd)"
PGFS="${PGFS_DIR:-$(cd "$SCRIPT_DIR/.." && pwd)}"
REPO_ROOT="$(cd "$PGFS/../.." && pwd)"
RAW="${RAWSTOR_DIR:?Set RAWSTOR_DIR to the librawstor build tree}"
POLAR="${POLAR_PREFIX:-$REPO_ROOT/install}"
POLAR_CONF_SAMPLE="${POLAR_CONF_SAMPLE:-$REPO_ROOT/src/backend/utils/misc/polardb.conf.sample}"

export RAWSTOR_OPTS_RAWIO=uring
export RAWSTOR_OPTS_RAWIO_URING_PLUGIN="$RAW/librawio/src/.libs/librawio-uring.so"
unset RAWSTOR_PGFSD_SOCK

ulimit -n 65536 2>/dev/null || true
sudo -n prlimit --pid=$$ --memlock=unlimited 2>/dev/null || true

RAW_PIDS=()
PGFSD_PIDS=()
PG_DIRS=()
LAST_PGFSD_PID=""

make_workdir() {
    local prefix="$1" base="${TMPDIR:-/tmp}"
    # Keep Unix socket paths well below Linux's 107-byte sun_path limit.
    [ "${#base}" -le 32 ] || base="/tmp"
    mktemp -d "${base}/${prefix}.XXXXXX"
}

start_rawstor_cluster() {
    local cdir="$1" mds_port="$2" ost_size="${3:-1073741824}" au_size="${4:-}"
    mkdir -m 0700 -p "$cdir"
    "$RAW/mds/src/rawstor-mds" --insecure -b "127.0.0.1:${mds_port}" \
        -d "sqlite://$cdir/mds.db" >"$cdir/mds.log" 2>&1 &
    RAW_PIDS+=($!)
    local mds_ready=0
    for _ in $(seq 1 100); do
        if "$RAW/cli/rawstor" --insecure location list "mds://127.0.0.1:${mds_port}" >/dev/null 2>&1; then
            mds_ready=1
            break
        fi
        sleep 0.1
    done
    [ "$mds_ready" -eq 1 ] || { echo "FAIL: rawstor-mds did not become ready on :${mds_port}" >&2; return 1; }
    local extra_q=""
    [ -n "$au_size" ] && extra_q="&au_size=${au_size}"
    for i in 1 2 3; do
        local oport=$((mds_port + i))
        local uuid
        uuid=$(printf "11111111-1111-4111-8111-000000%05d%d" "$mds_port" "$i")
        "$RAW/ost/src/rawstor-ost" --insecure -b "127.0.0.1:${oport}" \
            --mds "mds://127.0.0.1:${mds_port}" --id "$uuid" \
            --advertise "ost://127.0.0.1:${oport}" --domain-path "srv${i}" \
            "raw://$cdir/ost${i}.img?size=${ost_size}${extra_q}" \
            >"$cdir/ost${i}.log" 2>&1 &
        RAW_PIDS+=($!)
    done
    local osts_ready=0
    for _ in $(seq 1 150); do
        local cnt
        cnt=$("$RAW/cli/rawstor" --insecure location list "mds://127.0.0.1:${mds_port}" 2>/dev/null | grep -c "ost://" || true)
        if [ "$cnt" -ge 3 ]; then
            osts_ready=1
            break
        fi
        sleep 0.1
    done
    [ "$osts_ready" -eq 1 ] || { echo "FAIL: 3 rawstor-ost nodes did not register with MDS :${mds_port}" >&2; return 1; }
}

start_pgfsd() {
    local mds_port="$1" sock="$2" disk="$3" log="$4"
    shift 4
    "${PGFSD_BIN:-$PGFS/rawstor-pgfsd}" --mds "mds://127.0.0.1:${mds_port}" --sock "$sock" \
        --disk "$disk" --width 3 "$@" >"$log" 2>&1 &
    LAST_PGFSD_PID=$!
    PGFSD_PIDS+=($LAST_PGFSD_PID)
}

init_polardb_primary() {
    local pdir="$1" psock="$2" disk="$3" port="$4" log="$5" extra_conf="${6:-}"
    "$POLAR/bin/initdb" -D "$pdir" -k --auth-local=peer --auth-host=reject --wal-segsize=16 >/dev/null
    mv -f "$pdir/polar_settings.conf" "$pdir/global/polar_settings.conf"

    "$PGFS/rawstor-pgfs-cli" -s "$psock" mount "$disk" rw
    for d in base global pg_tblspc pg_wal pg_logindex pg_twophase pg_xact pg_commit_ts pg_multixact; do
        "$PGFS/rawstor-pgfs-cli" -s "$psock" cp-in "$pdir/$d" "/$disk/$d"
    done
    for bd in "$pdir"/base/*; do [ -d "$bd" ] && rm -rf "$bd"/*; done
    rm -rf "$pdir"/global/* "$pdir/pg_wal" "$pdir/pg_logindex" "$pdir/pg_twophase" \
           "$pdir/pg_xact" "$pdir/pg_commit_ts" "$pdir/pg_multixact"

    cat "$POLAR_CONF_SAMPLE" >> "$pdir/postgresql.conf"
    cat >> "$pdir/postgresql.conf" <<EOF
listen_addresses = ''
unix_socket_directories = '$pdir'
port = $port
logging_collector = off
polar_disk_name = '$disk'
polar_hostid = 1
polar_vfs.localfs_mode = off
polar_datadir = 'rawstor:///$disk'
polar_vfs.rawstor_socket = '$psock'
$extra_conf
EOF
    PG_DIRS=("$pdir" "${PG_DIRS[@]}")
    "$POLAR/bin/pg_ctl" -D "$pdir" -l "$log" start >/dev/null
}

init_polardb_replica() {
    local rdir="$1" pdir="$2" rsock="$3" disk="$4" pport="$5" rport="$6" slot="$7" log="$8"
    mkdir -m 700 -p "$rdir"
    for sub in base global pg_dynshmem pg_log pg_logical pg_logical/mappings pg_logical/snapshots \
               pg_notify pg_replslot pg_serial pg_snapshots pg_stat pg_stat_tmp pg_subtrans \
               pg_tblspc pg_twophase pg_commit_ts pg_multixact pg_multixact/members pg_multixact/offsets pg_xact; do
        mkdir -m 700 -p "$rdir/$sub"
    done
    echo "17" > "$rdir/PG_VERSION"
    chmod 600 "$rdir/PG_VERSION"

    "$PGFS/rawstor-pgfs-cli" -s "$rsock" mount "$disk" ro
    for bd in $("$PGFS/rawstor-pgfs-cli" -s "$rsock" ls "/$disk/base" | grep -v '^\.\.*$'); do
        mkdir -m 700 -p "$rdir/base/$bd"
    done
    cp "$pdir"/*.conf "$rdir/"
    "$POLAR/bin/psql" -h "$pdir" -p "$pport" postgres \
        -c "SELECT pg_create_physical_replication_slot('$slot');" >/dev/null
    cat >> "$rdir/postgresql.conf" <<EOF
unix_socket_directories = '$rdir'
port = $rport
polar_hostid = 2
polar_vfs.rawstor_socket = '$rsock'
primary_conninfo = 'host=$pdir port=$pport dbname=postgres application_name=$slot'
primary_slot_name = '$slot'
EOF
    touch "$rdir/replica.signal"
    PG_DIRS=("$rdir" "${PG_DIRS[@]}")
    "$POLAR/bin/pg_ctl" -D "$rdir" -l "$log" start >/dev/null
}

stop_cluster() {
    local mode="${1:-immediate}"
    set +e
    for d in "${PG_DIRS[@]}"; do
        "$POLAR/bin/pg_ctl" -D "$d" stop -m "$mode" >/dev/null 2>&1 || \
            "$POLAR/bin/pg_ctl" -D "$d" stop -mi >/dev/null 2>&1
    done
    PG_DIRS=()
    for p in "${PGFSD_PIDS[@]}"; do kill "$p" 2>/dev/null; done
    sleep 0.5
    for p in "${PGFSD_PIDS[@]}"; do kill -9 "$p" 2>/dev/null; done
    PGFSD_PIDS=()
    for p in "${RAW_PIDS[@]}"; do kill "$p" 2>/dev/null; done
    sleep 0.5
    for p in "${RAW_PIDS[@]}"; do kill -9 "$p" 2>/dev/null; done
    RAW_PIDS=()
    wait 2>/dev/null
}
