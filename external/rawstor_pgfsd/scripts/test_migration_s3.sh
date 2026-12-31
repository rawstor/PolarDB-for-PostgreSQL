#!/usr/bin/env bash
# Copyright (c) 2026, RawStor
# Licensed under the Apache License, Version 2.0 (see http://www.apache.org/licenses/LICENSE-2.0).
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

WORK="$(make_workdir polardb_rawstor_mig)"
trap 'stop_cluster; rm -rf "$WORK"' EXIT

echo "=== [1/5] Starting Vanilla PG 17 (:16732) with S3 Metadata Schema (50k objects) ==="
VDIR="$WORK/vanilla"
"$POLAR/bin/initdb" -D "$VDIR" -k --auth-local=peer --auth-host=reject --wal-segsize=16 >/dev/null
cat >> "$VDIR/postgresql.conf" <<EOF
listen_addresses = ''
unix_socket_directories = '$VDIR'
port = 16732
logging_collector = off
wal_level = logical
max_wal_senders = 8
max_replication_slots = 8
polar_enable_shared_storage_mode = off
EOF
PG_DIRS=("$VDIR")
"$POLAR/bin/pg_ctl" -D "$VDIR" -l "$WORK/vanilla.log" start >/dev/null

"$POLAR/bin/psql" -v ON_ERROR_STOP=1 -h "$VDIR" -p 16732 postgres <<'SQL'
CREATE TABLE s3_buckets (
    bucket_id bigint PRIMARY KEY, name text NOT NULL UNIQUE,
    owner_id text NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE s3_objects (
    bucket_id bigint NOT NULL, obj_key text NOT NULL, version_id bigint NOT NULL DEFAULT 1,
    size_bytes bigint NOT NULL, etag text NOT NULL, inline_data bytea, extents jsonb,
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (bucket_id, obj_key, version_id)
);
INSERT INTO s3_buckets (bucket_id, name, owner_id)
VALUES (1, 'rawstor-media', 'acct-1'), (2, 'rawstor-logs', 'acct-1'), (3, 'rawstor-backups', 'acct-2');
INSERT INTO s3_objects (bucket_id, obj_key, version_id, size_bytes, etag, inline_data, extents)
SELECT (g % 3) + 1,
       format('prefix-%s/shard-%s/obj-%s.bin', g % 10, lpad((g % 100)::text, 3, '0'), lpad(g::text, 6, '0')),
       1,
       CASE WHEN g % 4 = 0 THEN 1024 ELSE 1048576 END, md5(g::text),
       CASE WHEN g % 4 = 0 THEN decode(repeat('ab', 64), 'hex') ELSE NULL END,
       CASE WHEN g % 4 = 0 THEN NULL ELSE jsonb_build_array(jsonb_build_object('container', 'c-' || (g % 16), 'off', g * 4096, 'len', 1048576)) END
FROM generate_series(1, 50000) g;
CREATE PUBLICATION s3_pub FOR TABLE s3_buckets, s3_objects;
SQL

echo "=== [2/5] Starting PolarDB 17 Primary (:16733) + RO Replica (:16734) on RawStor ==="
start_rawstor_cluster "$WORK" 18976
PSOCK="$WORK/pgfsd-primary.sock"
RSOCK="$WORK/pgfsd-replica.sock"
start_pgfsd 18976 "$PSOCK" pgs3 "$WORK/pgfsd-primary.log"
start_pgfsd 18976 "$RSOCK" pgs3 "$WORK/pgfsd-replica.log"
sleep 0.5

PDIR="$WORK/primary"
RDIR="$WORK/replica"
init_polardb_primary "$PDIR" "$PSOCK" pgs3 16733 "$WORK/primary.log" "$(cat <<'EOF'
wal_level = logical
max_logical_replication_workers = 8
max_worker_processes = 32
EOF
)"
init_polardb_replica "$RDIR" "$PDIR" "$RSOCK" pgs3 16733 16734 rep_s3 "$WORK/replica.log"

echo "=== [3/5] Zero-downtime Logical Replication Migration ==="
"$POLAR/bin/pg_dump" -h "$VDIR" -p 16732 --schema-only postgres | "$POLAR/bin/psql" -v ON_ERROR_STOP=1 -h "$PDIR" -p 16733 postgres >/dev/null
"$POLAR/bin/psql" -v ON_ERROR_STOP=1 -h "$PDIR" -p 16733 postgres -c "
  CREATE SUBSCRIPTION s3_sub CONNECTION 'host=$VDIR port=16732 dbname=postgres user=$USER' PUBLICATION s3_pub;
"

"$POLAR/bin/psql" -v ON_ERROR_STOP=1 -h "$VDIR" -p 16732 postgres <<'SQL'
INSERT INTO s3_objects (bucket_id, obj_key, version_id, size_bytes, etag, extents)
SELECT 1, format('live-put/obj-%s.dat', lpad(g::text, 5, '0')), 1, 65536, md5('live' || g),
       jsonb_build_array(jsonb_build_object('container', 'c-live', 'off', g * 65536, 'len', 65536))
FROM generate_series(1, 2000) g;
DO $$
DECLARE del_cnt int; upd_cnt int;
BEGIN
  DELETE FROM s3_objects WHERE bucket_id = 2 AND obj_key LIKE 'prefix-0/%';
  GET DIAGNOSTICS del_cnt = ROW_COUNT;
  IF del_cnt = 0 THEN RAISE EXCEPTION 'Expected live DELETE to affect rows'; END IF;
  UPDATE s3_objects SET size_bytes = 2097152, etag = 'updated-etag' WHERE bucket_id = 3 AND obj_key LIKE 'prefix-1/%';
  GET DIAGNOSTICS upd_cnt = ROW_COUNT;
  IF upd_cnt = 0 THEN RAISE EXCEPTION 'Expected live UPDATE to affect rows'; END IF;
END $$;
SQL

SYNCED=0
for i in $(seq 1 60); do
    NOT_READY=$("$POLAR/bin/psql" -v ON_ERROR_STOP=1 -h "$PDIR" -p 16733 -d postgres -tAc "SELECT count(*) FROM pg_subscription_rel WHERE srsubstate <> 'r';")
    V_CNT=$("$POLAR/bin/psql" -v ON_ERROR_STOP=1 -h "$VDIR" -p 16732 -d postgres -tAc "SELECT count(*) FROM s3_objects;")
    P_CNT=$("$POLAR/bin/psql" -v ON_ERROR_STOP=1 -h "$PDIR" -p 16733 -d postgres -tAc "SELECT count(*) FROM s3_objects;")
    if [ "$NOT_READY" = "0" ] && [ "$V_CNT" = "$P_CNT" ]; then echo "Synced: count=$P_CNT"; SYNCED=1; break; fi
    sleep 0.5
done
[ "$SYNCED" = "1" ] || { echo "FAIL: logical replication did not finish syncing"; exit 1; }

echo "=== [4/5] Bit-for-bit checksum verification ==="
CKSUM_SQL="
SELECT
  (SELECT count(*) || ':' || md5(string_agg(bucket_id || '|' || name || '|' || owner_id || '|' || extract(epoch FROM created_at)::text, ',' ORDER BY bucket_id)) FROM s3_buckets)
  || '##' ||
  (SELECT count(*) || ':' || sum(size_bytes) || ':' || md5(string_agg(
      bucket_id || '|' || obj_key || '|' || version_id || '|' || size_bytes || '|' || etag || '|' ||
      coalesce(encode(inline_data, 'hex'), '') || '|' || coalesce(extents::text, '') || '|' ||
      extract(epoch FROM updated_at)::text,
      ',' ORDER BY bucket_id, obj_key, version_id)) FROM s3_objects);
"
V_SUM=$("$POLAR/bin/psql" -v ON_ERROR_STOP=1 -h "$VDIR" -p 16732 -d postgres -tAc "$CKSUM_SQL")
P_SUM=$("$POLAR/bin/psql" -v ON_ERROR_STOP=1 -h "$PDIR" -p 16733 -d postgres -tAc "$CKSUM_SQL")
R_SUM=""
for _ in $(seq 1 40); do
    R_SUM=$("$POLAR/bin/psql" -v ON_ERROR_STOP=1 -h "$RDIR" -p 16734 -d postgres -tAc "$CKSUM_SQL")
    [ "$R_SUM" = "$V_SUM" ] && break
    sleep 0.2
done
echo "Vanilla: $V_SUM | Primary: $P_SUM | RO: $R_SUM"
[ "$V_SUM" = "$P_SUM" ] && [ "$V_SUM" = "$R_SUM" ] || { echo "FAIL: Checksum mismatch!"; exit 1; }

echo "=== [5/5] Cutover + S3 ListObjectsV2 on RO Replica ==="
"$POLAR/bin/psql" -v ON_ERROR_STOP=1 -h "$PDIR" -p 16733 postgres \
  -c "DROP SUBSCRIPTION s3_sub;" \
  -c "INSERT INTO s3_objects (bucket_id, obj_key, version_id, size_bytes, etag, extents)
      VALUES (1, 'live-put/after-cutover.dat', 1, 4194304, 'cutover-ok', '[{\"container\":\"c-99\",\"off\":0,\"len\":4194304}]'::jsonb)
      ON CONFLICT (bucket_id, obj_key, version_id) DO UPDATE SET etag = EXCLUDED.etag;"
CUTOVER_HIT=""
for _ in $(seq 1 40); do
    CUTOVER_HIT=$("$POLAR/bin/psql" -h "$RDIR" -p 16734 -d postgres -tAc \
        "SELECT etag FROM s3_objects WHERE bucket_id = 1 AND obj_key = 'live-put/after-cutover.dat';")
    [ "$CUTOVER_HIT" = "cutover-ok" ] && break
    sleep 0.2
done
[ "$CUTOVER_HIT" = "cutover-ok" ] || { echo "FAIL: RO Replica missed cutover PUT!"; exit 1; }
"$POLAR/bin/psql" -h "$RDIR" -p 16734 postgres -c "
  EXPLAIN (ANALYZE, BUFFERS, COSTS OFF)
  SELECT obj_key, size_bytes, etag FROM s3_objects
  WHERE bucket_id = 1 AND obj_key >= 'live-put/' AND obj_key < 'live-put0'
  ORDER BY obj_key LIMIT 1000;
"
echo "VANILLA PG 17 MIGRATION & S3 METADATA DOGFOODING PASSED!"
