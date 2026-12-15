"""openat2(2) through ctypes: the kernel confines the whole lookup to the root."""

from __future__ import annotations

import ctypes
import errno
import os
import platform
import sys

O_PATH: int = getattr(os, "O_PATH", 0)

RESOLVE_NO_XDEV = 0x01
RESOLVE_NO_MAGICLINKS = 0x02
RESOLVE_NO_SYMLINKS = 0x04
RESOLVE_BENEATH = 0x08
RESOLVE_IN_ROOT = 0x10

#: openat2 has the same number on every Linux architecture (added in 5.6).
SYS_OPENAT2 = 437

#: How often to retry when the kernel reports a concurrent rename (EAGAIN).
EAGAIN_RETRIES = 128


class _OpenHow(ctypes.Structure):
    _fields_ = [
        ("flags", ctypes.c_uint64),
        ("mode", ctypes.c_uint64),
        ("resolve", ctypes.c_uint64),
    ]


_syscall = None
if sys.platform.startswith("linux") and platform.python_implementation() != "PyPy":
    try:
        _libc = ctypes.CDLL(None, use_errno=True)
        _syscall = _libc.syscall
        _syscall.restype = ctypes.c_long
    except (OSError, AttributeError):  # pragma: no cover - static or odd libc
        _syscall = None


def openat2(dirfd: int, path: str, flags: int, mode: int, resolve: int) -> int:
    """Call openat2; raise OSError as os.open does (EAGAIN is retried)."""
    if _syscall is None:  # pragma: no cover
        raise OSError(errno.ENOSYS, "openat2 is unavailable")
    tmpfile = getattr(os, "O_TMPFILE", 0)
    creates = flags & os.O_CREAT or (tmpfile and flags & tmpfile == tmpfile)
    how = _OpenHow(flags, mode if creates else 0, resolve)
    raw = os.fsencode(path)
    for _ in range(EAGAIN_RETRIES):
        fd = _syscall(
            ctypes.c_long(SYS_OPENAT2),
            ctypes.c_int(dirfd),
            ctypes.c_char_p(raw),
            ctypes.byref(how),
            ctypes.c_size_t(ctypes.sizeof(how)),
        )
        if fd >= 0:
            return int(fd)
        err = ctypes.get_errno()
        if err == errno.EINTR:
            continue
        if err != errno.EAGAIN:
            raise OSError(err, os.strerror(err), path)
    raise OSError(errno.EAGAIN, "openat2 kept seeing concurrent renames", path)


def available(dirfd: int) -> bool:
    """True if openat2 with RESOLVE_BENEATH works here (not ENOSYS or seccomp-blocked)."""
    if _syscall is None:
        return False
    try:
        fd = openat2(dirfd, ".", O_PATH | os.O_DIRECTORY | os.O_CLOEXEC, 0, RESOLVE_BENEATH)
    except OSError:
        return False
    os.close(fd)
    return True
