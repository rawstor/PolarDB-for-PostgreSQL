/*-------------------------------------------------------------------------
 *
 * polar_rawstor_proto.h
 *	  Wire protocol between polar_rawstor VFS client and rawstor-pgfsd.
 *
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
 *
 * IDENTIFICATION
 *	  src/include/polar_vfs/polar_rawstor_proto.h
 *
 *-------------------------------------------------------------------------
 */
#ifndef RAWSTOR_PGFS_PROTO_H
#define RAWSTOR_PGFS_PROTO_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PGFS_REQ_MAGIC  0x52504653U /* "RPFS" */
#define PGFS_RESP_MAGIC 0x52504654U /* "RPFT" */

#define PGFS_DEFAULT_SOCK "/run/rawstor-pgfsd/pgfsd.sock"

/* Mount flags mirroring PolarDB POLAR_VFS_* flags */
#define PGFS_MNT_RD            0x10000
#define PGFS_MNT_RDWR          0x20000
#define PGFS_MNT_PAXOS_BYFORCE 0x40000
#define PGFS_MNT_TOOL          0x80000

enum PgfsOp {
	PGFS_OP_MOUNT = 1,
	PGFS_OP_REMOUNT = 2,
	PGFS_OP_UMOUNT = 3,
	PGFS_OP_OPEN = 4,
	PGFS_OP_CLOSE = 5,
	PGFS_OP_READ = 6,
	PGFS_OP_WRITE = 7,
	PGFS_OP_PREAD = 8,
	PGFS_OP_PWRITE = 9,
	PGFS_OP_LSEEK = 10,
	PGFS_OP_STAT = 11,
	PGFS_OP_FSTAT = 12,
	PGFS_OP_ACCESS = 13,
	PGFS_OP_FSYNC = 14,
	PGFS_OP_UNLINK = 15,
	PGFS_OP_RENAME = 16,
	PGFS_OP_FALLOCATE = 17,
	PGFS_OP_FTRUNCATE = 18,
	PGFS_OP_TRUNCATE = 19,
	PGFS_OP_LISTDIR = 20,
	PGFS_OP_MKDIR = 21,
	PGFS_OP_RMDIR = 22,
	PGFS_OP_CHMOD = 23,
	PGFS_OP_PING = 24,
	PGFS_OP_SHM_ATTACH = 25
};

#define PGFS_SHM_DATA_CAP (256U * 1024U)

enum PgfsShmState {
	PGFS_SHM_IDLE = 0,
	PGFS_SHM_REQ  = 1,
	PGFS_SHM_RESP = 2,
	PGFS_SHM_DEAD = 3
};

struct PgfsReqHeader {
	uint32_t magic;
	uint16_t op;
	uint16_t reserved;
	int32_t  fd;
	int32_t  arg1;		/* open flags / mode / whence / fallocate mode */
	int64_t  offset;	/* offset, or mode for open, or new_len for truncate */
	uint64_t instance_id;	/* daemon instance token returned by PGFS_OP_OPEN */
	uint32_t len;		/* requested read len or fallocate len */
	uint32_t path1_len;
	uint32_t path2_len;
	uint32_t payload_len;
};

struct PgfsRespHeader {
	uint32_t magic;
	int32_t  err;		/* 0 on success, positive errno on error */
	int64_t  ret;		/* return value (fd, bytes, offset, 0) */
	uint64_t instance_id;	/* daemon instance token */
	uint32_t payload_len;
	uint32_t reserved;
};

struct PgfsShmSlot {
	uint32_t state;		/* atomic PgfsShmState (futex word) */
	uint32_t worker_sleeping;	/* atomic: 1 if worker needs eventfd kick */
	uint32_t client_sleeping;	/* atomic: 1 if client needs futex wake */
	uint32_t reserved;
	struct PgfsReqHeader  req;
	struct PgfsRespHeader resp;
	uint8_t  data[PGFS_SHM_DATA_CAP];
};

struct PgfsStat {
	uint64_t st_ino;
	uint64_t st_size;
	uint64_t st_blocks;
	int64_t  st_mtime_sec;
	uint32_t st_mode;
	uint32_t st_nlink;
	uint32_t st_blksize;
	uint32_t reserved;
};

/* Packed directory entry in PGFS_OP_LISTDIR response payload:
 *   struct PgfsDirEntryHeader + name[name_len] (no NUL)
 */
struct PgfsDirEntryHeader {
	uint64_t d_ino;
	uint8_t  d_type;
	uint8_t  reserved;
	uint16_t name_len;
};

#ifdef __cplusplus
}
#endif

#endif /* RAWSTOR_PGFS_PROTO_H */
