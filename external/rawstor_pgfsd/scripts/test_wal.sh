#!/usr/bin/env bash
# Copyright (c) 2026, RawStor
# Licensed under the Apache License, Version 2.0 (see http://www.apache.org/licenses/LICENSE-2.0).
set -euo pipefail
source "$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/common.sh"

WORK="$(make_workdir polardb_rawstor_wal)"
trap 'stop_cluster; rm -rf "$WORK"' EXIT
start_rawstor_cluster "$WORK" 18996
PSOCK="$WORK/pgfsd.sock"
export PGFS_TEST_FAIL_NEXT_FLUSH="$WORK/fail-next-flush"
start_pgfsd 18996 "$PSOCK" pgw "$WORK/pgfsd.log" --workers 2
for _ in $(seq 1 50); do
    [ -S "$PSOCK" ] && break
    sleep 0.1
done
PDIR="$WORK/primary"
init_polardb_primary "$PDIR" "$PSOCK" pgw 16642 "$WORK/primary.log" "
fsync = on
wal_sync_method = fsync
synchronous_commit = on
wal_writer_delay = 10000
restart_after_crash = off"

if "$POLAR/bin/psql" -X -v ON_ERROR_STOP=1 -h "$PDIR" -p 16642 postgres <<'SQL'
CREATE TABLE wal_probe (i integer);
BEGIN;
INSERT INTO wal_probe VALUES (1);
\! touch "$PGFS_TEST_FAIL_NEXT_FLUSH"
COMMIT;
SQL
then
    echo "FAIL: COMMIT succeeded after a failed WAL flush" >&2
    exit 1
fi
if [ -e "$PGFS_TEST_FAIL_NEXT_FLUSH" ] ||
   ! grep -Eq 'PANIC: .*could not fsync file "([0-9A-F]{24})": Input/output error' "$WORK/primary.log"; then
    tail -30 "$WORK/primary.log" >&2
    exit 1
fi
echo "WAL fsync failure raised PANIC without acknowledging COMMIT"
