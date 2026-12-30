#!/usr/bin/env bash
# Copyright (c) 2026, RawStor
# Licensed under the Apache License, Version 2.0 (see http://www.apache.org/licenses/LICENSE-2.0).
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

WORK="$(make_workdir polardb_rawstor_bench)"
RESULTS="$WORK/results.txt"
ACTIVE_VDUSE_PID=""
ACTIVE_VDUSE_UUID=""
ACTIVE_MNT=""

stop_case() {
    set +e
    stop_cluster fast
    if [ -n "$ACTIVE_MNT" ] && mountpoint -q "$ACTIVE_MNT" 2>/dev/null; then
        sudo -n umount "$ACTIVE_MNT" 2>/dev/null || sudo -n umount -l "$ACTIVE_MNT" 2>/dev/null
    fi
    ACTIVE_MNT=""
    if [ -n "$ACTIVE_VDUSE_UUID" ]; then
        sudo -n vdpa dev del "$ACTIVE_VDUSE_UUID" >/dev/null 2>&1 || true
        ACTIVE_VDUSE_UUID=""
    fi
    if [ -n "$ACTIVE_VDUSE_PID" ]; then
        sudo -n kill "$ACTIVE_VDUSE_PID" 2>/dev/null || true
        sleep 0.5
        sudo -n kill -9 "$ACTIVE_VDUSE_PID" 2>/dev/null || true
        ACTIVE_VDUSE_PID=""
    fi
    set -e
}
trap 'set +e; stop_case' EXIT

MODE="${1:-all}"
case "$MODE" in
    all|vduse|polardb) ;;
    *) echo "Usage: $0 [all|vduse|polardb]" >&2; exit 2 ;;
esac

: > "$RESULTS"

run_pgbench_suite() {
    local label="$1" pdir="$2" port="$3" rdir="${4:-}" ro_port="${5:-}" cdir="$6"
    printf "================================================================\nBENCHMARK: %s\n================================================================\n" "$label" | tee -a "$RESULTS"

    local t0 t1 init_sec
    t0=$(date +%s%N)
    "$POLAR/bin/pgbench" -h "$pdir" -p "$port" -i -s 20 postgres >/dev/null 2>&1
    t1=$(date +%s%N)
    init_sec=$(python3 -c "print(f'{($t1 - $t0)/1e9:.2f}')")
    echo "  init (-s 20, 2M rows): ${init_sec}s" | tee -a "$RESULTS"

    "$POLAR/bin/pgbench" -h "$pdir" -p "$port" -c 8 -j 4 -T 3 postgres >/dev/null 2>&1 || true
    for c in 16 64; do
        local out
        out=$("$POLAR/bin/pgbench" -h "$pdir" -p "$port" -c "$c" -j 8 -T 15 postgres 2>&1)
        echo "  TPC-B RW (c=${c}, j=8, 15s): tps=$(awk '/^tps =/{print $3}' <<<"$out")  lat_avg=$(awk '/^latency average/{print $4}' <<<"$out") ms" | tee -a "$RESULTS"
    done
    local outS
    outS=$("$POLAR/bin/pgbench" -h "$pdir" -p "$port" -S -c 16 -j 8 -T 10 postgres 2>&1)
    echo "  Select-Only RO (c=16, j=8, 10s, Primary): tps=$(awk '/^tps =/{print $3}' <<<"$outS")  lat_avg=$(awk '/^latency average/{print $4}' <<<"$outS") ms" | tee -a "$RESULTS"

    if [ -n "$ro_port" ]; then
        sleep 1
        "$POLAR/bin/pgbench" -h "$rdir" -p "$ro_port" -S -c 8 -j 4 -T 3 postgres >/dev/null 2>&1 || true
        "$POLAR/bin/pgbench" -h "$pdir" -p "$port" -S -c 16 -j 8 -T 10 postgres >"$cdir/ro_p.out" 2>&1 &
        local p1=$!
        "$POLAR/bin/pgbench" -h "$rdir" -p "$ro_port" -S -c 16 -j 8 -T 10 postgres >"$cdir/ro_r.out" 2>&1 &
        local p2=$!
        wait "$p1"
        wait "$p2"
        local tp1 tp2 tpsum
        tp1=$(awk '/^tps =/{print $3}' "$cdir/ro_p.out")
        tp2=$(awk '/^tps =/{print $3}' "$cdir/ro_r.out")
        tpsum=$(python3 -c "print(f'{float(${tp1:-0}) + float(${tp2:-0}):.1f}')")
        echo "  Select-Only RO (Primary+RO, 2x16c, 10s): primary=${tp1} + replica=${tp2} = TOTAL ${tpsum} TPS" | tee -a "$RESULTS"
    fi
    echo "  OST1 physical allocated space (du -h): $(du -h "$cdir/ost1.img" | awk '{print $1}')" | tee -a "$RESULTS"
}

run_vduse_case() {
    local fs="$1" mds_port="$2" pg_port="$3" uuid="$4" fpw="$5"
    local cdir="$WORK/vduse_${fs}_fpw_${fpw}"
    echo ">>> Setting up PG 17 + ${fs} + rawstor-vduse (au=8192, fpw=${fpw}, 8q, wc=on)..."
    start_rawstor_cluster "$cdir" "$mds_port" 4294967296 8192

    "$RAW/cli/rawstor" --insecure object create "mds://127.0.0.1:${mds_port}" -u "$uuid" -m 3 -s 4G --chunk-size 64M >/dev/null
    sudo -n env RAWSTOR_OPTS_RAWIO=uring RAWSTOR_OPTS_RAWIO_URING_PLUGIN="$RAWSTOR_OPTS_RAWIO_URING_PLUGIN" \
        prlimit --memlock=unlimited "$RAW/vduse/src/rawstor-vduse" --insecure \
        --num-queues 8 --queue-size 256 --write-cache on "mds://127.0.0.1:${mds_port}/${uuid}" >"$cdir/vduse.log" 2>&1 &
    ACTIVE_VDUSE_PID=$!

    for _ in $(seq 1 50); do [ -e "/dev/vduse/${uuid}" ] && break; sleep 0.1; done
    sudo -n vdpa dev add name "$uuid" mgmtdev vduse
    ACTIVE_VDUSE_UUID="$uuid"

    local blkdev=""
    for _ in $(seq 1 50); do
        local found; found=$(ls /sys/bus/vdpa/devices/"$uuid"/virtio*/block/ 2>/dev/null | head -n 1 || true)
        [ -n "$found" ] && [ -b "/dev/$found" ] && { blkdev="/dev/$found"; break; }
        sleep 0.1
    done

    local mnt="$cdir/mnt"
    mkdir -p "$mnt"
    if [ "$fs" = "ext4" ]; then sudo -n mkfs.ext4 -q -F -E nodiscard "$blkdev"; else sudo -n mkfs.xfs -q -f -K "$blkdev"; fi
    sudo -n mount -o noatime,discard "$blkdev" "$mnt"
    ACTIVE_MNT="$mnt"
    sudo -n chown "$USER:$USER" "$mnt"

    local pgdir="$mnt/pgdata"
    "$POLAR/bin/initdb" -D "$pgdir" -k --auth-local=peer --auth-host=reject --wal-segsize=16 >/dev/null
    cat >> "$pgdir/postgresql.conf" <<EOF
listen_addresses = ''
unix_socket_directories = '$pgdir'
port = $pg_port
logging_collector = off
polar_enable_shared_storage_mode = off
shared_preload_libraries = ''
shared_buffers = 512MB
wal_buffers = 64MB
polar_xlog_queue_buffers = 256MB
max_wal_size = 2GB
min_wal_size = 512MB
checkpoint_timeout = 15min
synchronous_commit = on
full_page_writes = $fpw
wal_sync_method = fdatasync
max_connections = 128
EOF
    PG_DIRS=("$pgdir" "${PG_DIRS[@]}")
    "$POLAR/bin/pg_ctl" -D "$pgdir" -l "$cdir/pg.log" start >/dev/null

    run_pgbench_suite "PG 17 + ${fs} + rawstor-vduse (8q, wc=on, au=8192, fpw=${fpw}, width=3)" "$pgdir" "$pg_port" "" "" "$cdir"
    stop_case
}

run_polardb_case() {
    local tag="$1" mds_port="$2" p_port="$3" r_port="$4" with_replica="$5" wsync="$6"
    local cdir="$WORK/polardb_${tag}"
    echo ">>> Setting up PolarDB 17 + rawstor:// v3 (${tag}, replica=${with_replica}, wal_sync=${wsync})..."
    start_rawstor_cluster "$cdir" "$mds_port" 4294967296 8192

    local psock="$cdir/pgfsd-primary.sock" rsock="$cdir/pgfsd-replica.sock"
    start_pgfsd "$mds_port" "$psock" "pg_${tag}" "$cdir/pgfsd-primary.log" --workers 8 --data-init-mb 1536 --lease-ms 1000 --spin-us 40
    [ "$with_replica" = "yes" ] && \
        start_pgfsd "$mds_port" "$rsock" "pg_${tag}" "$cdir/pgfsd-replica.log" --workers 8 --data-init-mb 1536 --lease-ms 1000 --spin-us 40
    sleep 0.5

    local pdir="$cdir/primary" rdir="$cdir/replica" ro_dir="" ro_arg=""
    init_polardb_primary "$pdir" "$psock" "pg_${tag}" "$p_port" "$cdir/primary.log" "$(cat <<EOF
shared_preload_libraries = '\$libdir/polar_vfs,\$libdir/polar_io_stat'
shared_buffers = 512MB
wal_buffers = 64MB
polar_xlog_queue_buffers = 256MB
max_wal_size = 2GB
min_wal_size = 512MB
checkpoint_timeout = 15min
synchronous_commit = on
full_page_writes = off
polar_has_partial_write = off
polar_enable_fullpage_snapshot = off
wal_init_zero = off
wal_sync_method = $wsync
max_connections = 128
EOF
)"
    if [ "$with_replica" = "yes" ]; then
        init_polardb_replica "$rdir" "$pdir" "$rsock" "pg_${tag}" "$p_port" "$r_port" "rep_${tag}" "$cdir/replica.log"
        ro_dir="$rdir"
        ro_arg="$r_port"
    fi

    run_pgbench_suite "PolarDB 17 + rawstor:// v3 (${tag}: 8w+SHM, au=8192, fpw=off, no_fp_snap, ${wsync}, repl=${with_replica})" "$pdir" "$p_port" "$ro_dir" "$ro_arg" "$cdir"
    stop_case
    grep "v3 stats:" "$cdir/pgfsd-primary.log" | tee -a "$RESULTS" || true
}

if [ "$MODE" = "all" ] || [ "$MODE" = "vduse" ]; then
    run_vduse_case "xfs" 19500 17500 "bbbbbbbb-1111-4111-8111-000000000001" "on"
    run_vduse_case "xfs" 19550 17550 "bbbbbbbb-2222-4222-8222-000000000002" "off"
fi
if [ "$MODE" = "all" ] || [ "$MODE" = "polardb" ]; then
    run_polardb_case "v3_primary" 19600 17600 17601 "no"  "open_datasync"
    run_polardb_case "v3_ha_repl" 19700 17700 17701 "yes" "open_datasync"
fi

echo ""
echo "================ FULL V3 BENCHMARK SUMMARY ================"
cat "$RESULTS"
