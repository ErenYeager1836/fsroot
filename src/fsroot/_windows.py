"""The Windows backend.

Windows has no ``openat``, and CPython does not expose ``NtCreateFile``'s
``RootDirectory`` handle, so this backend confines paths in three layers:

1. Names Windows rewrites or treats specially are refused up front: drive
   letters, ``\\\\?\\`` and UNC prefixes, alternate data streams (``:``),
   reserved device names (``CON``, ``NUL``, ``COM1`` ...) and names with a
   trailing dot or space.
2. The path is resolved one component at a time. Every reparse point met on
   the way (symbolic link, junction, mount point) is resolved and must land
   inside the root, or the call fails with :class:`PathEscapeError`.
3. After a file is opened, the path the *handle* really refers to is read
   back with ``GetFinalPathNameByHandleW``. If it is outside the root the
   handle is closed and the call fails, so a reparse point swapped in during
   the call cannot hand back an outside file.

The root directory itself is held open without ``FILE_SHARE_DELETE`` for the
Root's lifetime, so it cannot be renamed or deleted under the Root.

The remaining gap is documented in THREAT_MODEL.md: a local attacker who can
swap a directory inside the root for a junction while a call is running can
make a namespace operation (create, mkdir, rename, delete) land outside the
root for that one call. Opening and reading are protected by layer 3.
"""

from __future__ import annotations

import contextlib
import ctypes
import errno
import os
import stat
from collections import deque
from collections.abc import Iterator

from ._errors import PathEscapeError
from ._paths import MAX_SYMLINKS, check_windows_component, last, split

FILE_ATTRIBUTE_REPARSE_POINT = 0x400
_O_BINARY: int = getattr(os, "O_BINARY", 0)
_O_NOINHERIT: int = getattr(os, "O_NOINHERIT", 0)


def _kernel32() -> ctypes.WinDLL:  # type: ignore[name-defined]
    from ctypes import wintypes

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
    k32.GetFinalPathNameByHandleW.argtypes = [
        wintypes.HANDLE,
        wintypes.LPWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
    ]
    k32.GetFinalPathNameByHandleW.restype = wintypes.DWORD
    k32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    k32.CreateFileW.restype = wintypes.HANDLE
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    return k32


def _strip_prefix(p: str) -> str:
    if p.startswith("\\\\?\\UNC\\"):
        return "\\\\" + p[8:]
    if p.startswith("\\\\?\\"):
        return p[4:]
    return p


def _is_reparse(st: os.stat_result) -> bool:
    return bool(getattr(st, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT)


class WindowsBackend:
    name = "windows"

    def __init__(self, root: str) -> None:
        self._k32 = _kernel32()
        real = os.path.realpath(root)
        if not os.path.isdir(real):
            raise NotADirectoryError(errno.ENOTDIR, os.strerror(errno.ENOTDIR), root)
        # Pin the root: no FILE_SHARE_DELETE means nobody can rename or delete it.
        handle = self._k32.CreateFileW(
            real,
            0x0001,  # FILE_LIST_DIRECTORY
            0x0001 | 0x0002,  # FILE_SHARE_READ | FILE_SHARE_WRITE
            None,
            3,  # OPEN_EXISTING
            0x02000000,  # FILE_FLAG_BACKUP_SEMANTICS (needed for directories)
            None,
        )
        if handle in (None, ctypes.c_void_p(-1).value):
            raise ctypes.WinError(ctypes.get_last_error())  # type: ignore[attr-defined]
        self._handle = handle
        self.root = self._final_path(handle)
        self._key = os.path.normcase(self.root.rstrip("\\"))

    # -- helpers ------------------------------------------------------------

    def _final_path(self, handle: int) -> str:
        buf = ctypes.create_unicode_buffer(32768)
        n = self._k32.GetFinalPathNameByHandleW(handle, buf, 32768, 0)
        if n == 0:
            raise ctypes.WinError(ctypes.get_last_error())  # type: ignore[attr-defined]
        return _strip_prefix(buf.value)

    def _inside(self, full: str) -> list[str] | None:
        """Components of ``full`` below the root, or None if it is outside."""
        key = os.path.normcase(full.rstrip("\\"))
        if key == self._key:
            return []
        if key.startswith(self._key + "\\"):
            return full.rstrip("\\")[len(self._key) + 1 :].split("\\")
        return None

    def _join(self, names: list[str]) -> str:
        return os.path.join(self.root, *names) if names else self.root

    def _names(self, path: str, parts: list[str], follow: bool) -> list[str]:
        dir_parts, final = last(parts)
        queue = deque(dir_parts)
        if final != ".":
            queue.append(final)
        names: list[str] = []
        links = 0
        while queue:
            part = queue.popleft()
            if part in ("", "."):
                continue
            if part == "..":
                if not names:
                    raise PathEscapeError(path)
                names.pop()
                continue
            check_windows_component(path, part)
            candidate = self._join([*names, part])
            is_final = not queue
            try:
                st = os.lstat(candidate)
            except FileNotFoundError:
                names.append(part)
                continue
            if _is_reparse(st) and (follow or not is_final):
                links += 1
                if links > MAX_SYMLINKS:
                    raise OSError(errno.ELOOP, os.strerror(errno.ELOOP), path)
                inside = self._inside(os.path.realpath(candidate))
                if inside is None:
                    raise PathEscapeError(path)
                names = inside
                continue
            names.append(part)
        return names

    def full(self, path: str, parts: list[str], follow: bool) -> str:
        return self._join(self._names(path, parts, follow))

    def resolve(self, path: str, parts: list[str], follow: bool) -> str:
        return "/".join(self._names(path, parts, follow)) or "."

    # -- files --------------------------------------------------------------

    def open(self, path: str, parts: list[str], flags: int, mode: int) -> int:
        import msvcrt

        full = self.full(path, parts, True)
        try:
            fd = os.open(full, flags | _O_BINARY | _O_NOINHERIT, mode)
        except OSError as e:
            raise OSError(e.errno, e.strerror, path) from None
        try:
            real = self._final_path(msvcrt.get_osfhandle(fd))  # type: ignore[attr-defined]
        except OSError:
            os.close(fd)
            raise
        if self._inside(real) is None:
            os.close(fd)
            raise PathEscapeError(path, "opened file is outside the root")
        return fd

    def stat(self, path: str, parts: list[str], follow: bool) -> os.stat_result:
        result: os.stat_result = self._call(path, lambda: os.lstat(self.full(path, parts, follow)))
        return result

    def chmod(self, path: str, parts: list[str], mode: int, follow: bool) -> None:
        full = self.full(path, parts, follow)
        self._call(path, lambda: os.chmod(full, mode))

    def utime(self, path: str, parts: list[str], ns: tuple[int, int] | None, follow: bool) -> None:
        full = self.full(path, parts, follow)
        if ns is None:
            self._call(path, lambda: os.utime(full))
        else:
            self._call(path, lambda: os.utime(full, ns=ns))

    def readlink(self, path: str, parts: list[str]) -> str:
        full = self.full(path, parts, False)
        return str(self._call(path, lambda: os.readlink(full)))

    def mkdir(self, path: str, parts: list[str], mode: int) -> None:
        full = self.full(path, parts, False)
        self._call(path, lambda: os.mkdir(full, mode))

    def unlink(self, path: str, parts: list[str]) -> None:
        full = self.full(path, parts, False)
        self._call(path, lambda: os.unlink(full))

    def rmdir(self, path: str, parts: list[str]) -> None:
        if last(parts) == ([], "."):
            raise PermissionError(errno.EBUSY, "refusing to remove the root itself", path)
        full = self.full(path, parts, False)
        self._call(path, lambda: os.rmdir(full))

    def symlink(self, target: str, path: str, parts: list[str]) -> None:
        split(target)  # refuse absolute and drive targets up front
        full = self.full(path, parts, False)
        is_dir = os.path.isdir(os.path.join(os.path.dirname(full), target))
        self._call(path, lambda: os.symlink(target.replace("/", "\\"), full, target_is_directory=is_dir))

    def rename(self, src: str, sparts: list[str], dst: str, dparts: list[str]) -> None:
        s, d = self.full(src, sparts, False), self.full(dst, dparts, False)
        self._call(src, lambda: os.replace(s, d))

    def link(self, src: str, sparts: list[str], dst: str, dparts: list[str]) -> None:
        s, d = self.full(src, sparts, False), self.full(dst, dparts, False)
        self._call(src, lambda: os.link(s, d))

    # -- directories --------------------------------------------------------

    @contextlib.contextmanager
    def scandir(self, path: str, parts: list[str]) -> Iterator[Iterator[os.DirEntry[str]]]:
        full = self.full(path, parts, True)
        with os.scandir(full) as it:
            yield it

    def listdir(self, path: str, parts: list[str]) -> list[str]:
        full = self.full(path, parts, True)
        return list(self._call(path, lambda: os.listdir(full)))  # type: ignore[call-overload]

    def walk(self, path: str, parts: list[str], topdown: bool) -> Iterator[tuple[str, list[str], list[str]]]:
        names = self._names(path, parts, True)
        yield from self._walk(names, topdown)

    def _walk(self, names: list[str], topdown: bool) -> Iterator[tuple[str, list[str], list[str]]]:
        dirs: list[str] = []
        files: list[str] = []
        with os.scandir(self._join(names)) as it:
            for entry in it:
                st = entry.stat(follow_symlinks=False)
                if stat.S_ISDIR(st.st_mode) and not _is_reparse(st):
                    dirs.append(entry.name)
                else:
                    files.append(entry.name)
        top = "/".join(names) or "."
        if topdown:
            yield top, dirs, files
        for d in dirs:
            with contextlib.suppress(FileNotFoundError):
                yield from self._walk([*names, d], topdown)
        if not topdown:
            yield top, dirs, files

    def rmtree(self, path: str, parts: list[str]) -> None:
        names = self._names(path, parts, False)
        if not names or last(parts)[1] == ".":
            raise PermissionError(errno.EBUSY, "refusing to remove the root or a '..' path", path)
        full = self._join(names)
        st = os.lstat(full)
        if _is_reparse(st):
            raise OSError(errno.ENOTDIR, "cannot call rmtree on a symbolic link or junction", path)
        for top, dirs, files in self._walk(names, False):
            base = self._join([] if top == "." else top.split("/"))
            for f in files:
                p = os.path.join(base, f)
                if stat.S_ISDIR(os.lstat(p).st_mode):
                    os.rmdir(p)  # a directory junction or symlink: remove the link only
                else:
                    os.chmod(p, stat.S_IWRITE)
                    os.unlink(p)
            for d in dirs:
                os.rmdir(os.path.join(base, d))
        os.rmdir(full)

    @staticmethod
    def _call(path: str, fn):  # type: ignore[no-untyped-def]
        try:
            return fn()
        except PathEscapeError:
            raise
        except OSError as e:
            raise OSError(e.errno, e.strerror, path) from None

    def close(self) -> None:
        self._k32.CloseHandle(self._handle)
