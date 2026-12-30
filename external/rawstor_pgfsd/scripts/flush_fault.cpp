// Copyright (c) 2026, RawStor
// Licensed under the Apache License, Version 2.0 (see http://www.apache.org/licenses/LICENSE-2.0).
// Link only into the test daemon. Fail one flush on the exact writing handle.
#include <rawstor/object.h>
#include <atomic>
#include <cerrno>
#include <cstring>
#include <cstdlib>
#include <unistd.h>

static std::atomic<RawstorObject*> pending{nullptr};

extern "C" {
decltype(rawstor_object_pwrite) __real_rawstor_object_pwrite;
decltype(rawstor_object_flush) __real_rawstor_object_flush;

int __wrap_rawstor_object_pwrite(RawstorObject* obj, const void* buf, size_t len,
                                 uint64_t off, bool sync, int (*cb)(size_t, int, void*), void* arg) noexcept {
    constexpr char marker[] = "pgfs-test-flush-error";
    if (!sync && len == sizeof(marker) - 1 && !memcmp(buf, marker, len))
        pending.store(obj);
    return __real_rawstor_object_pwrite(obj, buf, len, off, sync, cb, arg);
}

int __wrap_rawstor_object_flush(RawstorObject* obj, int (*cb)(ssize_t, void*), void* arg) noexcept {
    const char* flag = std::getenv("PGFS_TEST_FAIL_NEXT_FLUSH");
    if (flag && unlink(flag) == 0) return -EIO;
    auto* expected = obj;
    if (pending.compare_exchange_strong(expected, nullptr)) return -EIO;
    return __real_rawstor_object_flush(obj, cb, arg);
}
}
