/*-------------------------------------------------------------------------
 *
 * polar_rawstor.c
 *	  PolarDB VFS backend over rawstor-pgfsd (librawstor).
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
 *	  src/polar_vfs/polar_rawstor.c
 *
 *-------------------------------------------------------------------------
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#ifndef FRONTEND
#include "postgres.h"
#else
#include "postgres_fe.h"
#endif

#include <errno.h>

#include "polar_vfs/polar_rawstor.h"

char	   *polar_rawstor_socket = NULL;

#ifdef __linux__

#include <dirent.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <linux/memfd.h>
#include <poll.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#ifndef F_ADD_SEALS
#define F_ADD_SEALS 1033
#endif
#ifndef F_SEAL_SEAL
#define F_SEAL_SEAL 0x0001
#endif
#ifndef F_SEAL_SHRINK
#define F_SEAL_SHRINK 0x0002
#endif
#ifndef F_SEAL_GROW
#define F_SEAL_GROW 0x0004
#endif

#include "polar_vfs/polar_rawstor_proto.h"

static int	rawstor_sock_fd = -1;
static int	rawstor_shm_fd = -1;
static int	rawstor_kick_efd = -1;
static struct PgfsShmSlot *rawstor_shm = NULL;
static pid_t rawstor_sock_pid = 0;

typedef struct RawstorHandle
{
	int32_t		daemon_fd;
	uint64_t	instance_id;
	bool		in_use;
} RawstorHandle;

static RawstorHandle *rawstor_handles = NULL;
static int	rawstor_handles_cap = 0;

static int
rawstor_reserve_handle(void)
{
	int			i;
	int			new_cap;
	RawstorHandle *grown;

	for (i = 0; i < rawstor_handles_cap; i++)
	{
		if (!rawstor_handles[i].in_use)
			return i;
	}
	new_cap = rawstor_handles_cap > 0 ? rawstor_handles_cap * 2 : 64;
	grown = (RawstorHandle *) realloc(rawstor_handles,
									  (size_t) new_cap * sizeof(RawstorHandle));
	if (!grown)
		return -1;
	memset(grown + rawstor_handles_cap, 0,
		   (size_t) (new_cap - rawstor_handles_cap) * sizeof(RawstorHandle));
	i = rawstor_handles_cap;
	rawstor_handles = grown;
	rawstor_handles_cap = new_cap;
	return i;
}

static RawstorHandle *
rawstor_lookup_handle(int h)
{
	if (h < 0 || h >= rawstor_handles_cap || !rawstor_handles[h].in_use)
		return NULL;
	return &rawstor_handles[h];
}

typedef struct RawstorDirEntry
{
	uint64_t	d_ino;
	uint8_t		d_type;
	char		d_name[256];
} RawstorDirEntry;

typedef struct RawstorDir
{
	RawstorDirEntry *entries;
	size_t		count;
	size_t		pos;
	struct dirent cur;
} RawstorDir;

static const char *
get_sock_path(void)
{
	const char *env = getenv("RAWSTOR_PGFSD_SOCK");

	if (env && env[0] != '\0')
		return env;
	if (polar_rawstor_socket && polar_rawstor_socket[0] != '\0')
		return polar_rawstor_socket;
	return PGFS_DEFAULT_SOCK;
}

static void
rawstor_disconnect(void)
{
	if (rawstor_shm != NULL)
	{
		munmap(rawstor_shm, sizeof(struct PgfsShmSlot));
		rawstor_shm = NULL;
	}
	if (rawstor_shm_fd >= 0)
	{
		close(rawstor_shm_fd);
		rawstor_shm_fd = -1;
	}
	if (rawstor_kick_efd >= 0)
	{
		close(rawstor_kick_efd);
		rawstor_kick_efd = -1;
	}
	if (rawstor_sock_fd >= 0)
	{
		close(rawstor_sock_fd);
		rawstor_sock_fd = -1;
	}
	rawstor_sock_pid = 0;
}

static void
rawstor_try_attach_shm(int sfd)
{
	int			mfd;
	int			kick_fd = -1;
	struct PgfsShmSlot *slot;
	struct PgfsReqHeader req;
	struct PgfsRespHeader resp;
	struct msghdr msg;
	struct iovec iov;
	union
	{
		char		buf[CMSG_SPACE(sizeof(int))];
		struct cmsghdr align;
	}			cmsg_u;
	struct cmsghdr *cmsg;
	ssize_t		n;

	mfd = (int) syscall(SYS_memfd_create, "pgfs_shm",
						(unsigned int) (MFD_CLOEXEC | MFD_ALLOW_SEALING));
	if (mfd < 0)
		return;
	if (ftruncate(mfd, (off_t) sizeof(struct PgfsShmSlot)) < 0 ||
		fcntl(mfd, F_ADD_SEALS, F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL) < 0)
	{
		close(mfd);
		return;
	}
	slot = (struct PgfsShmSlot *) mmap(NULL, sizeof(struct PgfsShmSlot),
									   PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
	if (slot == MAP_FAILED)
	{
		close(mfd);
		return;
	}
	memset(slot, 0, sizeof(struct PgfsShmSlot));

	memset(&req, 0, sizeof(req));
	req.magic = PGFS_REQ_MAGIC;
	req.op = PGFS_OP_SHM_ATTACH;
	req.len = (uint32_t) sizeof(struct PgfsShmSlot);

	memset(&msg, 0, sizeof(msg));
	iov.iov_base = &req;
	iov.iov_len = sizeof(req);
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	memset(&cmsg_u, 0, sizeof(cmsg_u));
	msg.msg_control = cmsg_u.buf;
	msg.msg_controllen = sizeof(cmsg_u.buf);
	cmsg = CMSG_FIRSTHDR(&msg);
	cmsg->cmsg_level = SOL_SOCKET;
	cmsg->cmsg_type = SCM_RIGHTS;
	cmsg->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(cmsg), &mfd, sizeof(int));

	do
		n = sendmsg(sfd, &msg, MSG_NOSIGNAL);
	while (n < 0 && errno == EINTR);
	if (n != (ssize_t) sizeof(req))
		goto fail_disconnect;

	{
		size_t		got = 0;

		while (got < sizeof(resp))
		{
			memset(&msg, 0, sizeof(msg));
			iov.iov_base = ((uint8_t *) &resp) + got;
			iov.iov_len = sizeof(resp) - got;
			msg.msg_iov = &iov;
			msg.msg_iovlen = 1;
			memset(&cmsg_u, 0, sizeof(cmsg_u));
			msg.msg_control = cmsg_u.buf;
			msg.msg_controllen = sizeof(cmsg_u.buf);

			do
				n = recvmsg(sfd, &msg, MSG_CMSG_CLOEXEC);
			while (n < 0 && errno == EINTR);
			if (n <= 0)
				goto fail_disconnect;

			for (cmsg = CMSG_FIRSTHDR(&msg); cmsg != NULL; cmsg = CMSG_NXTHDR(&msg, cmsg))
			{
				if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS)
				{
					size_t		nfds = (cmsg->cmsg_len - CMSG_LEN(0)) / sizeof(int);
					size_t		i;

					for (i = 0; i < nfds; i++)
					{
						int			rfd;

						memcpy(&rfd, CMSG_DATA(cmsg) + i * sizeof(int), sizeof(int));
						if (kick_fd < 0)
							kick_fd = rfd;
						else
							close(rfd);
					}
				}
			}
			got += (size_t) n;
		}
	}
	if (resp.magic != PGFS_RESP_MAGIC || resp.payload_len != 0)
		goto fail_disconnect;
	if (resp.err != 0)
		goto fail_keep_sock;
	if (kick_fd < 0)
		goto fail_disconnect;

	rawstor_shm_fd = mfd;
	rawstor_kick_efd = kick_fd;
	rawstor_shm = slot;
	return;

fail_disconnect:
	rawstor_disconnect();
	errno = EIO;
fail_keep_sock:
	if (kick_fd >= 0)
		close(kick_fd);
	munmap(slot, sizeof(struct PgfsShmSlot));
	close(mfd);
}

static int
rawstor_ensure_connected(void)
{
	pid_t		cur_pid = getpid();
	int			fd;
	struct sockaddr_un addr;

	if (rawstor_sock_fd >= 0 && rawstor_sock_pid == cur_pid)
		return rawstor_sock_fd;

	/* After fork(), drop inherited socket/shm mappings cleanly. */
	rawstor_disconnect();

	fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (fd < 0)
		return -1;

	memset(&addr, 0, sizeof(addr));
	addr.sun_family = AF_UNIX;
	strncpy(addr.sun_path, get_sock_path(), sizeof(addr.sun_path) - 1);

	if (connect(fd, (struct sockaddr *) &addr, sizeof(addr)) < 0)
	{
		int			saved = errno;

		close(fd);
		errno = saved;
		return -1;
	}

	{
		struct ucred cred;
		socklen_t	cred_len = sizeof(cred);

		if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &cred_len) < 0 ||
			cred_len != sizeof(cred) ||
			cred.uid != geteuid())
		{
			close(fd);
			errno = EACCES;
			return -1;
		}
	}

	rawstor_sock_fd = fd;
	rawstor_sock_pid = cur_pid;
	rawstor_try_attach_shm(fd);
	return rawstor_sock_fd;
}

static int
writev_all(int fd, struct iovec *iov, int iovcnt)
{
	int			idx = 0;

	while (idx < iovcnt)
	{
		struct msghdr msg;
		ssize_t		n;

		memset(&msg, 0, sizeof(msg));
		msg.msg_iov = &iov[idx];
		msg.msg_iovlen = iovcnt - idx;
		n = sendmsg(fd, &msg, MSG_NOSIGNAL);
		if (n < 0)
		{
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (n == 0)
		{
			errno = EPIPE;
			return -1;
		}
		while (idx < iovcnt && (size_t) n >= iov[idx].iov_len)
		{
			n -= (ssize_t) iov[idx].iov_len;
			idx++;
		}
		if (idx < iovcnt && n > 0)
		{
			iov[idx].iov_base = (uint8_t *) iov[idx].iov_base + n;
			iov[idx].iov_len -= (size_t) n;
		}
	}
	return 0;
}

static int
read_all(int fd, void *buf, size_t len)
{
	uint8_t    *p = (uint8_t *) buf;

	while (len > 0)
	{
		ssize_t		n = recv(fd, p, len, 0);

		if (n < 0)
		{
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (n == 0)
		{
			errno = ECONNRESET;
			return -1;
		}
		p += n;
		len -= (size_t) n;
	}
	return 0;
}

static int
rawstor_rpc_shm(int sfd, const struct PgfsReqHeader *req,
				const char *p1, const char *p2, const void *payload,
				struct PgfsRespHeader *resp, void *out_buf, size_t out_cap)
{
	struct PgfsShmSlot *slot = rawstor_shm;
	uint8_t    *dst = slot->data;
	int			spins;

	slot->req = *req;
	if (req->path1_len > 0)
	{
		memcpy(dst, p1, req->path1_len);
		dst += req->path1_len;
	}
	if (req->path2_len > 0)
	{
		memcpy(dst, p2, req->path2_len);
		dst += req->path2_len;
	}
	if (req->payload_len > 0)
		memcpy(dst, payload, req->payload_len);

	__atomic_store_n(&slot->state, PGFS_SHM_REQ, __ATOMIC_SEQ_CST);
	if (__atomic_load_n(&slot->worker_sleeping, __ATOMIC_SEQ_CST) != 0)
	{
		uint64_t	one = 1;
		ssize_t		wr = write(rawstor_kick_efd, &one, sizeof(one));

		(void) wr;
	}

	for (spins = 0; spins < 800; spins++)
	{
		if (__atomic_load_n(&slot->state, __ATOMIC_ACQUIRE) != PGFS_SHM_REQ)
			break;
#if defined(__x86_64__) || defined(__i386__)
		__builtin_ia32_pause();
#endif
	}

	while (__atomic_load_n(&slot->state, __ATOMIC_ACQUIRE) == PGFS_SHM_REQ)
	{
		struct timespec ts = {0, 500000000L};

		__atomic_store_n(&slot->client_sleeping, 1, __ATOMIC_SEQ_CST);
		if (__atomic_load_n(&slot->state, __ATOMIC_SEQ_CST) != PGFS_SHM_REQ)
		{
			__atomic_store_n(&slot->client_sleeping, 0, __ATOMIC_RELAXED);
			break;
		}
		syscall(SYS_futex, &slot->state, FUTEX_WAIT, PGFS_SHM_REQ, &ts, NULL, 0);
		__atomic_store_n(&slot->client_sleeping, 0, __ATOMIC_RELAXED);

		if (__atomic_load_n(&slot->state, __ATOMIC_ACQUIRE) == PGFS_SHM_REQ)
		{
			struct pollfd pfd = {sfd, POLLHUP | POLLERR, 0};

			if (poll(&pfd, 1, 0) > 0 && (pfd.revents & (POLLHUP | POLLERR)))
			{
				rawstor_disconnect();
				errno = ECONNRESET;
				return -1;
			}
		}
	}

	if (__atomic_load_n(&slot->state, __ATOMIC_ACQUIRE) != PGFS_SHM_RESP)
	{
		rawstor_disconnect();
		errno = ECONNRESET;
		return -1;
	}

	*resp = slot->resp;
	if (resp->payload_len > 0 && out_buf && resp->payload_len <= out_cap)
		memcpy(out_buf, slot->data, resp->payload_len);
	__atomic_store_n(&slot->state, PGFS_SHM_IDLE, __ATOMIC_RELEASE);

	if (resp->err != 0)
	{
		errno = resp->err;
		return -1;
	}
	return 0;
}

static int
rawstor_rpc(uint16_t op, int32_t fd, int32_t arg1, int64_t offset,
			uint32_t len, const char *p1, const char *p2,
			const void *payload, uint32_t payload_len,
			struct PgfsRespHeader *resp, void *out_buf, size_t out_cap,
			void **out_alloc)
{
	int			sfd;
	struct PgfsReqHeader req;
	uint32_t	p1_len = p1 ? (uint32_t) strlen(p1) : 0;
	uint32_t	p2_len = p2 ? (uint32_t) strlen(p2) : 0;
	struct iovec iov[4];
	int			niov = 0;

	int32_t		daemon_fd = fd;
	uint64_t	instance_id = 0;

	if (out_alloc)
		*out_alloc = NULL;

	if (fd >= 0)
	{
		RawstorHandle *hdl = rawstor_lookup_handle(fd);

		if (hdl == NULL)
		{
			errno = EBADF;
			return -1;
		}
		daemon_fd = hdl->daemon_fd;
		instance_id = hdl->instance_id;
	}

	sfd = rawstor_ensure_connected();
	if (sfd < 0)
		return -1;

	memset(&req, 0, sizeof(req));
	req.magic = PGFS_REQ_MAGIC;
	req.op = op;
	req.fd = daemon_fd;
	req.arg1 = arg1;
	req.offset = offset;
	req.instance_id = instance_id;
	req.len = len;
	req.path1_len = p1_len;
	req.path2_len = p2_len;
	req.payload_len = payload_len;

	if (rawstor_shm != NULL && out_alloc == NULL &&
		(size_t) p1_len + (size_t) p2_len + (size_t) payload_len <= PGFS_SHM_DATA_CAP &&
		out_cap <= PGFS_SHM_DATA_CAP &&
		op != PGFS_OP_LISTDIR && op != PGFS_OP_MOUNT &&
		op != PGFS_OP_REMOUNT && op != PGFS_OP_UMOUNT)
		return rawstor_rpc_shm(sfd, &req, p1, p2, payload, resp, out_buf, out_cap);

	iov[niov].iov_base = &req;
	iov[niov++].iov_len = sizeof(req);
	if (p1_len > 0)
	{
		iov[niov].iov_base = (void *) p1;
		iov[niov++].iov_len = p1_len;
	}
	if (p2_len > 0)
	{
		iov[niov].iov_base = (void *) p2;
		iov[niov++].iov_len = p2_len;
	}
	if (payload_len > 0)
	{
		iov[niov].iov_base = (void *) payload;
		iov[niov++].iov_len = payload_len;
	}

	if (writev_all(sfd, iov, niov) < 0 ||
		read_all(sfd, resp, sizeof(*resp)) < 0 ||
		resp->magic != PGFS_RESP_MAGIC)
	{
		int			saved = errno ? errno : EIO;

		rawstor_disconnect();
		errno = saved;
		return -1;
	}

	if (resp->payload_len > 0)
	{
		void	   *dst = (out_buf && resp->payload_len <= out_cap) ? out_buf : malloc(resp->payload_len);

		if (!dst)
		{
			rawstor_disconnect();
			errno = ENOMEM;
			return -1;
		}
		if (read_all(sfd, dst, resp->payload_len) < 0)
		{
			int			saved = errno;

			if (dst != out_buf)
				free(dst);
			rawstor_disconnect();
			errno = saved;
			return -1;
		}
		if (dst != out_buf)
		{
			if (out_alloc)
				*out_alloc = dst;
			else
				free(dst);
		}
	}

	if (resp->err != 0)
	{
		errno = resp->err;
		return -1;
	}
	return 0;
}

static int
rawstor_env_init(void)
{
	return 0;
}

static int
rawstor_env_destroy(void)
{
	rawstor_disconnect();
	return 0;
}

static int
rawstor_mount(vfs_mount_arg_t *mount_arg)
{
	struct PgfsRespHeader resp;
	pfsd_mount_arg_t *parg = (pfsd_mount_arg_t *) mount_arg->mount_arg;
	const char *dname = (parg && parg->pbdname) ? parg->pbdname : "pg1";
	int			flags = parg ? parg->flags : PGFS_MNT_RDWR;

	return rawstor_rpc(PGFS_OP_MOUNT, -1, flags, 0, 0, dname, NULL,
					   NULL, 0, &resp, NULL, 0, NULL);
}

static int
rawstor_remount(vfs_mount_arg_t *remount_arg)
{
	struct PgfsRespHeader resp;
	pfsd_mount_arg_t *parg = (pfsd_mount_arg_t *) remount_arg->mount_arg;
	const char *dname = (parg && parg->pbdname) ? parg->pbdname : "pg1";
	int			flags = parg ? parg->flags : (PGFS_MNT_RDWR | PGFS_MNT_PAXOS_BYFORCE);

	return rawstor_rpc(PGFS_OP_REMOUNT, -1, flags, 0, 0, dname, NULL,
					   NULL, 0, &resp, NULL, 0, NULL);
}

static int
rawstor_umount(char *ftype, const char *pbdname)
{
	struct PgfsRespHeader resp;
	int			flags = 0;
	int			rc;
	int			saved_errno;

	(void) ftype;
	(void) pbdname;
	if (rawstor_sock_fd < 0)
		return 0;
#ifdef FRONTEND
	flags = PGFS_MNT_TOOL;
#endif
	rc = rawstor_rpc(PGFS_OP_UMOUNT, -1, flags, 0, 0, NULL, NULL,
					 NULL, 0, &resp, NULL, 0, NULL);
	saved_errno = errno;
	rawstor_disconnect();
	if (rc < 0)
		errno = saved_errno;
	return rc;
}

static int
rawstor_open(const char *path, int flags, mode_t mode)
{
	struct PgfsRespHeader resp;
	int			h;

	h = rawstor_reserve_handle();
	if (h < 0)
	{
		errno = ENOMEM;
		return -1;
	}
	if (rawstor_rpc(PGFS_OP_OPEN, -1, flags, (int64_t) mode, 0, path, NULL,
					NULL, 0, &resp, NULL, 0, NULL) < 0)
		return -1;
	rawstor_handles[h].daemon_fd = (int32_t) resp.ret;
	rawstor_handles[h].instance_id = resp.instance_id;
	rawstor_handles[h].in_use = true;
	return h;
}

static int
rawstor_creat(const char *path, mode_t mode)
{
	return rawstor_open(path, O_CREAT | O_WRONLY | O_TRUNC, mode);
}

static int
rawstor_close(int fd)
{
	struct PgfsRespHeader resp;
	int			rc;
	int			saved;

	if (rawstor_lookup_handle(fd) == NULL)
	{
		errno = EBADF;
		return -1;
	}
	rc = rawstor_rpc(PGFS_OP_CLOSE, fd, 0, 0, 0, NULL, NULL,
					 NULL, 0, &resp, NULL, 0, NULL);
	saved = errno;
	rawstor_handles[fd].in_use = false;
	rawstor_handles[fd].daemon_fd = -1;
	rawstor_handles[fd].instance_id = 0;
	if (rc < 0)
		errno = saved;
	return rc;
}

static ssize_t
rawstor_read_common(uint16_t op, int fd, void *buf, size_t len, off_t offset)
{
	struct PgfsRespHeader resp;
	uint8_t    *dst = (uint8_t *) buf;
	size_t		done = 0;

	while (done < len)
	{
		size_t		chunk = len - done;

		if (chunk > PGFS_SHM_DATA_CAP)
			chunk = PGFS_SHM_DATA_CAP;
		if (rawstor_rpc(op, fd, 0, (int64_t) (offset + (off_t) done),
						(uint32_t) chunk, NULL, NULL, NULL, 0,
						&resp, dst + done, chunk, NULL) < 0)
			return done > 0 ? (ssize_t) done : -1;
		done += (size_t) resp.ret;
		if ((size_t) resp.ret < chunk)
			break;
	}
	return (ssize_t) done;
}

static ssize_t
rawstor_write_common(uint16_t op, int fd, const void *buf, size_t len, off_t offset)
{
	struct PgfsRespHeader resp;
	const uint8_t *src = (const uint8_t *) buf;
	size_t		done = 0;

	while (done < len)
	{
		size_t		chunk = len - done;

		if (chunk > PGFS_SHM_DATA_CAP)
			chunk = PGFS_SHM_DATA_CAP;
		if (rawstor_rpc(op, fd, 0, (int64_t) (offset + (off_t) done),
						(uint32_t) chunk, NULL, NULL, src + done, (uint32_t) chunk,
						&resp, NULL, 0, NULL) < 0)
			return done > 0 ? (ssize_t) done : -1;
		done += (size_t) resp.ret;
		if ((size_t) resp.ret < chunk)
			break;
	}
	return (ssize_t) done;
}

static ssize_t
rawstor_read(int fd, void *buf, size_t len)
{
	return rawstor_read_common(PGFS_OP_READ, fd, buf, len, 0);
}

static ssize_t
rawstor_write(int fd, const void *buf, size_t len)
{
	return rawstor_write_common(PGFS_OP_WRITE, fd, buf, len, 0);
}

static ssize_t
rawstor_pread(int fd, void *buf, size_t len, off_t offset)
{
	return rawstor_read_common(PGFS_OP_PREAD, fd, buf, len, offset);
}

static ssize_t
rawstor_pwrite(int fd, const void *buf, size_t len, off_t offset)
{
	return rawstor_write_common(PGFS_OP_PWRITE, fd, buf, len, offset);
}

static ssize_t
rawstor_preadv(int fd, const struct iovec *iov, int iovcnt, off_t offset)
{
	size_t		total = 0;
	int			i;

	for (i = 0; i < iovcnt; i++)
	{
		ssize_t		n;

		if (iov[i].iov_len == 0)
			continue;
		n = rawstor_pread(fd, iov[i].iov_base, iov[i].iov_len, offset + (off_t) total);
		if (n < 0)
			return total > 0 ? (ssize_t) total : -1;
		total += (size_t) n;
		if ((size_t) n < iov[i].iov_len)
			break;
	}
	return (ssize_t) total;
}

static ssize_t
rawstor_pwritev(int fd, const struct iovec *iov, int iovcnt, off_t offset)
{
	size_t		total = 0;
	int			i;

	for (i = 0; i < iovcnt; i++)
	{
		ssize_t		n;

		if (iov[i].iov_len == 0)
			continue;
		n = rawstor_pwrite(fd, iov[i].iov_base, iov[i].iov_len, offset + (off_t) total);
		if (n < 0)
			return total > 0 ? (ssize_t) total : -1;
		total += (size_t) n;
		if ((size_t) n < iov[i].iov_len)
			break;
	}
	return (ssize_t) total;
}

static void
pgfs_stat_to_posix(const struct PgfsStat *in, struct stat *out)
{
	memset(out, 0, sizeof(*out));
	out->st_ino = (ino_t) in->st_ino;
	out->st_mode = (mode_t) in->st_mode;
	out->st_nlink = (nlink_t) in->st_nlink;
	out->st_size = (off_t) in->st_size;
	out->st_blksize = (blksize_t) in->st_blksize;
	out->st_blocks = (blkcnt_t) in->st_blocks;
	out->st_mtime = out->st_atime = out->st_ctime = (time_t) in->st_mtime_sec;
}

static int
rawstor_stat(const char *path, struct stat *buf)
{
	struct PgfsRespHeader resp;
	struct PgfsStat st;

	if (rawstor_rpc(PGFS_OP_STAT, -1, 0, 0, 0, path, NULL,
					NULL, 0, &resp, &st, sizeof(st), NULL) < 0)
		return -1;
	pgfs_stat_to_posix(&st, buf);
	return 0;
}

static int
rawstor_fstat(int fd, struct stat *buf)
{
	struct PgfsRespHeader resp;
	struct PgfsStat st;

	if (rawstor_rpc(PGFS_OP_FSTAT, fd, 0, 0, 0, NULL, NULL,
					NULL, 0, &resp, &st, sizeof(st), NULL) < 0)
		return -1;
	pgfs_stat_to_posix(&st, buf);
	return 0;
}

static off_t
rawstor_lseek(int fd, off_t offset, int whence)
{
	struct PgfsRespHeader resp;

	return rawstor_rpc(PGFS_OP_LSEEK, fd, whence, (int64_t) offset, 0, NULL, NULL,
					   NULL, 0, &resp, NULL, 0, NULL) < 0 ? (off_t) -1 : (off_t) resp.ret;
}

static int
rawstor_access(const char *path, int mode)
{
	struct PgfsRespHeader resp;

	return rawstor_rpc(PGFS_OP_ACCESS, -1, mode, 0, 0, path, NULL,
					   NULL, 0, &resp, NULL, 0, NULL);
}

static int
rawstor_fsync(int fd)
{
	struct PgfsRespHeader resp;

	return rawstor_rpc(PGFS_OP_FSYNC, fd, 0, 0, 0, NULL, NULL,
					   NULL, 0, &resp, NULL, 0, NULL);
}

static int
rawstor_unlink(const char *path)
{
	struct PgfsRespHeader resp;

	return rawstor_rpc(PGFS_OP_UNLINK, -1, 0, 0, 0, path, NULL,
					   NULL, 0, &resp, NULL, 0, NULL);
}

static int
rawstor_rename(const char *oldpath, const char *newpath)
{
	struct PgfsRespHeader resp;

	return rawstor_rpc(PGFS_OP_RENAME, -1, 0, 0, 0, oldpath, newpath,
					   NULL, 0, &resp, NULL, 0, NULL);
}

static int
rawstor_fallocate_range(int fd, int mode, off_t offset, off_t len)
{
	struct PgfsRespHeader resp;
	uint64_t	cur_off;
	uint64_t	rem;
	const uint64_t max_chunk = (1ULL << 30); /* 1 GiB aligned chunk */

	if (offset < 0 || len < 0)
	{
		errno = EINVAL;
		return -1;
	}
	if (len == 0)
		return 0;

	cur_off = (uint64_t) offset;
	rem = (uint64_t) len;
	while (rem > 0)
	{
		uint32_t	chunk = (uint32_t) (rem > max_chunk ? max_chunk : rem);

		if (rawstor_rpc(PGFS_OP_FALLOCATE, fd, mode, (int64_t) cur_off, chunk,
						NULL, NULL, NULL, 0, &resp, NULL, 0, NULL) < 0)
			return -1;
		cur_off += chunk;
		rem -= chunk;
	}
	return 0;
}

static int
rawstor_posix_fallocate(int fd, off_t offset, off_t len)
{
	if (offset < 0 || len <= 0)
		return EINVAL;
	return rawstor_fallocate_range(fd, 0, offset, len) < 0 ? errno : 0;
}

static int
rawstor_fallocate(int fd, int mode, off_t offset, off_t len)
{
	return rawstor_fallocate_range(fd, mode, offset, len);
}

static int
rawstor_ftruncate(int fd, off_t len)
{
	struct PgfsRespHeader resp;

	return rawstor_rpc(PGFS_OP_FTRUNCATE, fd, 0, (int64_t) len, 0, NULL, NULL,
					   NULL, 0, &resp, NULL, 0, NULL);
}

static int
rawstor_truncate(const char *path, off_t len)
{
	struct PgfsRespHeader resp;

	return rawstor_rpc(PGFS_OP_TRUNCATE, -1, 0, (int64_t) len, 0, path, NULL,
					   NULL, 0, &resp, NULL, 0, NULL);
}

static DIR *
rawstor_opendir(const char *path)
{
	struct PgfsRespHeader resp;
	void	   *raw = NULL;
	RawstorDir *d;
	size_t		pos = 0;
	size_t		cap = 16;

	if (rawstor_rpc(PGFS_OP_LISTDIR, -1, 0, 0, 0, path, NULL,
					NULL, 0, &resp, NULL, 0, &raw) < 0)
		return NULL;

	d = (RawstorDir *) calloc(1, sizeof(RawstorDir));
	if (!d || !(d->entries = (RawstorDirEntry *) calloc(cap, sizeof(RawstorDirEntry))))
	{
		free(d);
		free(raw);
		errno = ENOMEM;
		return NULL;
	}

	while (raw && pos + sizeof(struct PgfsDirEntryHeader) <= resp.payload_len)
	{
		struct PgfsDirEntryHeader dh;
		size_t		nlen;

		memcpy(&dh, (uint8_t *) raw + pos, sizeof(dh));
		pos += sizeof(dh);
		if (pos + dh.name_len > resp.payload_len)
			break;
		if (d->count == cap)
		{
			RawstorDirEntry *ne;

			cap *= 2;
			ne = (RawstorDirEntry *) realloc(d->entries, cap * sizeof(RawstorDirEntry));
			if (!ne)
			{
				free(d->entries);
				free(d);
				free(raw);
				errno = ENOMEM;
				return NULL;
			}
			d->entries = ne;
		}
		d->entries[d->count].d_ino = dh.d_ino;
		d->entries[d->count].d_type = dh.d_type;
		nlen = dh.name_len < 255 ? dh.name_len : 255;
		memcpy(d->entries[d->count].d_name, (uint8_t *) raw + pos, nlen);
		d->entries[d->count].d_name[nlen] = '\0';
		d->count++;
		pos += dh.name_len;
	}
	free(raw);
	return (DIR *) d;
}

static struct dirent *
rawstor_readdir(DIR *dir)
{
	RawstorDir *d = (RawstorDir *) dir;

	if (!d || d->pos >= d->count)
		return NULL;

	memset(&d->cur, 0, sizeof(d->cur));
	d->cur.d_ino = (ino_t) d->entries[d->pos].d_ino;
	d->cur.d_type = d->entries[d->pos].d_type;
	strncpy(d->cur.d_name, d->entries[d->pos].d_name, sizeof(d->cur.d_name) - 1);
	d->pos++;
	return &d->cur;
}

static int
rawstor_closedir(DIR *dir)
{
	RawstorDir *d = (RawstorDir *) dir;

	if (d)
	{
		free(d->entries);
		free(d);
	}
	return 0;
}

static int
rawstor_mkdir(const char *path, mode_t mode)
{
	struct PgfsRespHeader resp;

	return rawstor_rpc(PGFS_OP_MKDIR, -1, (int32_t) mode, 0, 0, path, NULL,
					   NULL, 0, &resp, NULL, 0, NULL);
}

static int
rawstor_rmdir(const char *path)
{
	struct PgfsRespHeader resp;

	return rawstor_rpc(PGFS_OP_RMDIR, -1, 0, 0, 0, path, NULL,
					   NULL, 0, &resp, NULL, 0, NULL);
}

static int
rawstor_chmod(const char *path, mode_t mode)
{
	struct PgfsRespHeader resp;

	return rawstor_rpc(PGFS_OP_CHMOD, -1, (int32_t) mode, 0, 0, path, NULL,
					   NULL, 0, &resp, NULL, 0, NULL);
}

static PolarVFSKind
rawstor_vfs_type(int fd)
{
	(void) fd;
	return POLAR_VFS_RAWSTOR;
}

const vfs_mgr polar_vfs_rawstor = {
	.vfs_env_init = rawstor_env_init,
	.vfs_env_destroy = rawstor_env_destroy,
	.vfs_mount = rawstor_mount,
	.vfs_remount = rawstor_remount,
	.vfs_umount = rawstor_umount,
	.vfs_open = rawstor_open,
	.vfs_creat = rawstor_creat,
	.vfs_close = rawstor_close,
	.vfs_read = rawstor_read,
	.vfs_write = rawstor_write,
	.vfs_pread = rawstor_pread,
	.vfs_preadv = rawstor_preadv,
	.vfs_pwrite = rawstor_pwrite,
	.vfs_pwritev = rawstor_pwritev,
	.vfs_stat = rawstor_stat,
	.vfs_fstat = rawstor_fstat,
	.vfs_lstat = rawstor_stat,
	.vfs_lseek = rawstor_lseek,
	.vfs_access = rawstor_access,
	.vfs_fsync = rawstor_fsync,
	.vfs_unlink = rawstor_unlink,
	.vfs_rename = rawstor_rename,
	.vfs_posix_fallocate = rawstor_posix_fallocate,
	.vfs_fallocate = rawstor_fallocate,
	.vfs_ftruncate = rawstor_ftruncate,
	.vfs_truncate = rawstor_truncate,
	.vfs_opendir = rawstor_opendir,
	.vfs_readdir = rawstor_readdir,
	.vfs_closedir = rawstor_closedir,
	.vfs_mkdir = rawstor_mkdir,
	.vfs_rmdir = rawstor_rmdir,
	.vfs_chmod = rawstor_chmod,
	.vfs_type = rawstor_vfs_type,
};

#else							/* !__linux__ */

static int rawstor_unsup_env(void) { errno = ENOTSUP; return -1; }
static int rawstor_unsup_mount(vfs_mount_arg_t *arg) { (void) arg; errno = ENOTSUP; return -1; }
static int rawstor_unsup_umount(char *f, const char *p) { (void) f; (void) p; errno = ENOTSUP; return -1; }
static int rawstor_unsup_open(const char *p, int f, mode_t m) { (void) p; (void) f; (void) m; errno = ENOTSUP; return -1; }
static int rawstor_unsup_creat(const char *p, mode_t m) { (void) p; (void) m; errno = ENOTSUP; return -1; }
static int rawstor_unsup_fd(int fd) { (void) fd; errno = ENOTSUP; return -1; }
static ssize_t rawstor_unsup_read(int fd, void *b, size_t l) { (void) fd; (void) b; (void) l; errno = ENOTSUP; return -1; }
static ssize_t rawstor_unsup_write(int fd, const void *b, size_t l) { (void) fd; (void) b; (void) l; errno = ENOTSUP; return -1; }
static ssize_t rawstor_unsup_pread(int fd, void *b, size_t l, off_t o) { (void) fd; (void) b; (void) l; (void) o; errno = ENOTSUP; return -1; }
static ssize_t rawstor_unsup_preadv(int fd, const struct iovec *v, int c, off_t o) { (void) fd; (void) v; (void) c; (void) o; errno = ENOTSUP; return -1; }
static ssize_t rawstor_unsup_pwrite(int fd, const void *b, size_t l, off_t o) { (void) fd; (void) b; (void) l; (void) o; errno = ENOTSUP; return -1; }
static ssize_t rawstor_unsup_pwritev(int fd, const struct iovec *v, int c, off_t o) { (void) fd; (void) v; (void) c; (void) o; errno = ENOTSUP; return -1; }
static int rawstor_unsup_stat(const char *p, struct stat *s) { (void) p; (void) s; errno = ENOTSUP; return -1; }
static int rawstor_unsup_fstat(int fd, struct stat *s) { (void) fd; (void) s; errno = ENOTSUP; return -1; }
static off_t rawstor_unsup_lseek(int fd, off_t o, int w) { (void) fd; (void) o; (void) w; errno = ENOTSUP; return -1; }
static int rawstor_unsup_access(const char *p, int m) { (void) p; (void) m; errno = ENOTSUP; return -1; }
static int rawstor_unsup_path(const char *p) { (void) p; errno = ENOTSUP; return -1; }
static int rawstor_unsup_rename(const char *a, const char *b) { (void) a; (void) b; errno = ENOTSUP; return -1; }
static int rawstor_unsup_pfalloc(int fd, off_t o, off_t l) { (void) fd; (void) o; (void) l; errno = ENOTSUP; return -1; }
static int rawstor_unsup_falloc(int fd, int m, off_t o, off_t l) { (void) fd; (void) m; (void) o; (void) l; errno = ENOTSUP; return -1; }
static int rawstor_unsup_ftrunc(int fd, off_t l) { (void) fd; (void) l; errno = ENOTSUP; return -1; }
static int rawstor_unsup_trunc(const char *p, off_t l) { (void) p; (void) l; errno = ENOTSUP; return -1; }
static DIR *rawstor_unsup_opendir(const char *p) { (void) p; errno = ENOTSUP; return NULL; }
static struct dirent *rawstor_unsup_readdir(DIR *d) { (void) d; errno = ENOTSUP; return NULL; }
static int rawstor_unsup_closedir(DIR *d) { (void) d; errno = ENOTSUP; return -1; }
static int rawstor_unsup_mode(const char *p, mode_t m) { (void) p; (void) m; errno = ENOTSUP; return -1; }
static PolarVFSKind rawstor_unsup_vfs_type(int fd) { (void) fd; return POLAR_VFS_RAWSTOR; }

const vfs_mgr polar_vfs_rawstor = {
	.vfs_env_init = rawstor_unsup_env,
	.vfs_env_destroy = rawstor_unsup_env,
	.vfs_mount = rawstor_unsup_mount,
	.vfs_remount = rawstor_unsup_mount,
	.vfs_umount = rawstor_unsup_umount,
	.vfs_open = rawstor_unsup_open,
	.vfs_creat = rawstor_unsup_creat,
	.vfs_close = rawstor_unsup_fd,
	.vfs_read = rawstor_unsup_read,
	.vfs_write = rawstor_unsup_write,
	.vfs_pread = rawstor_unsup_pread,
	.vfs_preadv = rawstor_unsup_preadv,
	.vfs_pwrite = rawstor_unsup_pwrite,
	.vfs_pwritev = rawstor_unsup_pwritev,
	.vfs_stat = rawstor_unsup_stat,
	.vfs_fstat = rawstor_unsup_fstat,
	.vfs_lstat = rawstor_unsup_stat,
	.vfs_lseek = rawstor_unsup_lseek,
	.vfs_access = rawstor_unsup_access,
	.vfs_fsync = rawstor_unsup_fd,
	.vfs_unlink = rawstor_unsup_path,
	.vfs_rename = rawstor_unsup_rename,
	.vfs_posix_fallocate = rawstor_unsup_pfalloc,
	.vfs_fallocate = rawstor_unsup_falloc,
	.vfs_ftruncate = rawstor_unsup_ftrunc,
	.vfs_truncate = rawstor_unsup_trunc,
	.vfs_opendir = rawstor_unsup_opendir,
	.vfs_readdir = rawstor_unsup_readdir,
	.vfs_closedir = rawstor_unsup_closedir,
	.vfs_mkdir = rawstor_unsup_mode,
	.vfs_rmdir = rawstor_unsup_path,
	.vfs_chmod = rawstor_unsup_mode,
	.vfs_type = rawstor_unsup_vfs_type,
};

#endif							/* __linux__ */
