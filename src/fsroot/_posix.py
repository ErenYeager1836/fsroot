"""The POSIX backends: every lookup starts from a directory file descriptor.

Two resolvers share one set of operations:

* ``openat2``: Linux 5.6+. The kernel resolves the path with
  ``RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS`` and fails with ``EXDEV`` if any
  step (``..``, an absolute path, a symbolic link, a concurrent rename) would
  leave the root.
* ``walk``: any POSIX system. fsroot resolves the path one component at a
  time with ``openat(O_NOFOLLOW | O_DIRECTORY)``, keeps the open directory
  descriptors on a stack, implements ``..`` by popping that stack, and
  expands symbolic links itself with ``readlinkat``. A name is never looked up
  through a string path, so swapping a directory for a symbolic link between
  two steps cannot redirect the lookup: the next ``openat`` either sees the
  link (and fsroot expands it under the same rules) or fails.

Every operation then acts on ``(parent descriptor, final name)`` with the
no-follow form of the system call, so the final name is never followed by
the kernel outside fsroot's checks.
"""

from __future__ import annotations

import contextlib
import errno
import os
import stat
import sys
from collections import deque
from collections.abc import Iterator
from typing import Callable

from . import _linux
from ._errors import PathEscapeError
from ._paths import MAX_SYMLINKS, last, split_link

LINUX = sys.platform.startswith("linux")
O_PATH = _linux.O_PATH
O_CLOEXEC: int = getattr(os, "O_CLOEXEC", 0)
O_DIRECTORY: int = getattr(os, "O_DIRECTORY", 0)
O_NOFOLLOW: int = getattr(os, "O_NOFOLLOW", 0)
O_NONBLOCK: int = getattr(os, "O_NONBLOCK", 0)
#: Directory handles only used as *at() anchors: O_PATH needs no read permission.
O_DIR_ANCHOR = (O_PATH or os.O_RDONLY) | O_DIRECTORY | O_CLOEXEC
O_DIR_READ = os.O_RDONLY | O_DIRECTORY | O_CLOEXEC
#: errno values for "the final component is a symbolic link" under O_NOFOLLOW.
#: FreeBSD returns EMLINK, NetBSD EFTYPE, everyone else ELOOP.
_LINK_ERRNOS = {errno.ELOOP, errno.EMLINK, getattr(errno, "EFTYPE", errno.ELOOP)}
#: How often one lookup may be repeated because another process changed it.
MAX_RETRIES = 64
RESOLVE = _linux.RESOLVE_BENEATH | _linux.RESOLVE_NO_MAGICLINKS


def _close(fd: int) -> None:
    with contextlib.suppress(OSError):
        os.close(fd)


class PosixBackend:
    """Operations on one root directory descriptor."""

    def __init__(self, fd: int, *, use_openat2: bool | None = None) -> None:
        self.fd = fd
        if use_openat2 is None:
            use_openat2 = _linux.available(fd)
        elif use_openat2 and not _linux.available(fd):
            raise OSError(errno.ENOSYS, "openat2(RESOLVE_BENEATH) is not available here")
        self.use_openat2 = use_openat2
        self.name = "openat2" if use_openat2 else "walk"

    # -- resolution ---------------------------------------------------------

    def walk_dirs(self, path: str, parts: list[str]) -> tuple[int, list[str]]:
        """Open the directory named by ``parts`` (all followed) one step at a time.

        Returns an owned descriptor and the canonical names from the root.
        """
        stack = [os.dup(self.fd)]
        names: list[str] = []
        queue = deque(parts)
        links = retries = 0
        try:
            while queue:
                part = queue.popleft()
                if part in ("", "."):
                    continue
                if part == "..":
                    if len(stack) == 1:
                        raise PathEscapeError(path)
                    os.close(stack.pop())
                    names.pop()
                    continue
                try:
                    fd = os.open(part, O_DIR_ANCHOR | O_NOFOLLOW, dir_fd=stack[-1])
                except OSError as e:
                    if e.errno not in _LINK_ERRNOS and e.errno != errno.ENOTDIR:
                        raise
                    try:
                        target = os.readlink(part, dir_fd=stack[-1])
                    except OSError as le:
                        # The entry changed between openat and readlinkat
                        # (swapped for a directory or another link): look it
                        # up again, a bounded number of times.
                        retries += 1
                        now = _kind(part, stack[-1])
                        if retries <= MAX_RETRIES and now in ("dir", "link"):
                            queue.appendleft(part)
                            continue
                        if now == "missing":
                            raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), path) from None
                        raise OSError(e.errno, f"{e.strerror} (readlink: {le.strerror})", path) from None
                    links += 1
                    if links > MAX_SYMLINKS:
                        raise OSError(errno.ELOOP, os.strerror(errno.ELOOP), path) from None
                    queue.extendleft(reversed(split_link(path, target)))
                    continue
                if O_PATH and not stat.S_ISDIR(os.fstat(fd).st_mode):
                    # O_PATH|O_DIRECTORY on a non-directory fails, but be explicit.
                    os.close(fd)
                    raise NotADirectoryError(errno.ENOTDIR, os.strerror(errno.ENOTDIR), path)
                stack.append(fd)
                names.append(part)
            return stack.pop(), names
        finally:
            for fd in stack:
                _close(fd)

    def parent(self, path: str, dir_parts: list[str]) -> int:
        """An owned anchor descriptor for the directory ``dir_parts``."""
        if self.use_openat2:
            rel = "/".join(dir_parts) or "."
            try:
                return _linux.openat2(self.fd, rel, O_DIR_ANCHOR, 0, RESOLVE)
            except OSError as e:
                if e.errno == errno.EXDEV:
                    raise PathEscapeError(path) from None
                raise OSError(e.errno, e.strerror, path) from None
        return self.walk_dirs(path, dir_parts)[0]

    def locate(self, path: str, parts: list[str], follow: bool) -> tuple[int, str, list[str]]:
        """Resolve to ``(parent fd, final name, parent's components)``.

        With ``follow``, a final symbolic link is expanded (under the same
        rules), so the returned name was not a link when it was checked.
        """
        for _ in range(MAX_SYMLINKS + MAX_RETRIES + 1):
            dir_parts, name = last(parts)
            pfd = self.parent(path, dir_parts)
            if not follow or name == ".":
                return pfd, name, dir_parts
            try:
                st = os.stat(name, dir_fd=pfd, follow_symlinks=False)
                if not stat.S_ISLNK(st.st_mode):
                    return pfd, name, dir_parts
                target = os.readlink(name, dir_fd=pfd)
            except FileNotFoundError:
                return pfd, name, dir_parts
            except OSError as e:
                _close(pfd)
                if e.errno == errno.EINVAL:  # no longer a link: look again
                    continue
                raise
            except BaseException:
                _close(pfd)
                raise
            _close(pfd)
            parts = dir_parts + split_link(path, target)
        raise OSError(errno.ELOOP, os.strerror(errno.ELOOP), path)

    def resolve(self, path: str, parts: list[str], follow: bool) -> str:
        """The canonical path relative to the root (``"."`` for the root)."""
        for _ in range(MAX_SYMLINKS + 1):
            dir_parts, name = last(parts)
            fd, names = self.walk_dirs(path, dir_parts)
            try:
                if name == ".":
                    return "/".join(names) or "."
                try:
                    st = os.stat(name, dir_fd=fd, follow_symlinks=False)
                except FileNotFoundError:
                    st = None
                if not follow or st is None or not stat.S_ISLNK(st.st_mode):
                    return "/".join([*names, name])
                target = os.readlink(name, dir_fd=fd)
            finally:
                os.close(fd)
            parts = dir_parts + split_link(path, target)
        raise OSError(errno.ELOOP, os.strerror(errno.ELOOP), path)

    # -- files --------------------------------------------------------------

    def open(self, path: str, parts: list[str], flags: int, mode: int) -> int:
        flags |= O_CLOEXEC
        if self.use_openat2:
            try:
                return _linux.openat2(self.fd, path, flags, mode, RESOLVE)
            except OSError as e:
                if e.errno == errno.EXDEV:
                    raise PathEscapeError(path) from None
                raise
        follow = not flags & O_NOFOLLOW
        for _ in range(MAX_RETRIES):
            pfd, name, _dirs = self.locate(path, parts, follow)
            try:
                return os.open(name, flags | O_NOFOLLOW, mode, dir_fd=pfd)
            except OSError as e:
                # The name became a symbolic link after locate() looked (or
                # flipped back again): resolve again, a bounded number of times.
                if not (follow and e.errno in _LINK_ERRNOS):
                    raise OSError(e.errno, e.strerror, path) from None
            finally:
                os.close(pfd)
        raise OSError(errno.ELOOP, os.strerror(errno.ELOOP), path)

    # -- metadata -----------------------------------------------------------

    def _at(self, path: str, parts: list[str], follow: bool, fn: Callable[[int, str], object]) -> object:
        pfd, name, _ = self.locate(path, parts, follow)
        try:
            return fn(pfd, name)
        except OSError as e:
            raise OSError(e.errno, e.strerror, path) from None
        finally:
            os.close(pfd)

    def stat(self, path: str, parts: list[str], follow: bool) -> os.stat_result:
        result = self._at(path, parts, follow, lambda d, n: os.stat(n, dir_fd=d, follow_symlinks=False))
        assert isinstance(result, os.stat_result)
        return result

    def chmod(self, path: str, parts: list[str], mode: int, follow: bool) -> None:
        def do(d: int, n: str) -> None:
            if not LINUX:
                os.chmod(n, mode, dir_fd=d, follow_symlinks=False)
                return
            # Linux has no lchmod: pin the inode with O_PATH|O_NOFOLLOW, then
            # change it through /proc (what fchmodat2 and libpathrs do).
            fd = os.open(n, O_PATH | O_NOFOLLOW | O_CLOEXEC, dir_fd=d)
            try:
                if stat.S_ISLNK(os.fstat(fd).st_mode):
                    raise OSError(errno.EOPNOTSUPP, "cannot chmod a symbolic link on Linux")
                try:
                    os.chmod(f"/proc/self/fd/{fd}", mode)
                except FileNotFoundError:  # pragma: no cover - no /proc
                    with_read = os.open(n, os.O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC, dir_fd=d)
                    try:
                        os.fchmod(with_read, mode)  # type: ignore[attr-defined,unused-ignore]
                    finally:
                        os.close(with_read)
            finally:
                os.close(fd)

        self._at(path, parts, follow, do)

    def utime(
        self,
        path: str,
        parts: list[str],
        ns: tuple[int, int] | None,
        follow: bool,
    ) -> None:
        def do(d: int, n: str) -> None:
            if ns is None:
                os.utime(n, dir_fd=d, follow_symlinks=False)
            else:
                os.utime(n, ns=ns, dir_fd=d, follow_symlinks=False)

        self._at(path, parts, follow, do)

    def readlink(self, path: str, parts: list[str]) -> str:
        result = self._at(path, parts, False, lambda d, n: os.readlink(n, dir_fd=d))
        assert isinstance(result, str)
        return result

    # -- namespace ----------------------------------------------------------

    def mkdir(self, path: str, parts: list[str], mode: int) -> None:
        self._at(path, parts, False, lambda d, n: os.mkdir(n, mode, dir_fd=d))

    def unlink(self, path: str, parts: list[str]) -> None:
        self._at(path, parts, False, lambda d, n: os.unlink(n, dir_fd=d))

    def rmdir(self, path: str, parts: list[str]) -> None:
        if last(parts) == ([], "."):
            raise PermissionError(errno.EBUSY, "refusing to remove the root itself", path)
        self._at(path, parts, False, lambda d, n: os.rmdir(n, dir_fd=d))

    def symlink(self, target: str, path: str, parts: list[str]) -> None:
        self._at(path, parts, False, lambda d, n: os.symlink(target, n, dir_fd=d))

    def _two(
        self,
        src: str,
        sparts: list[str],
        dst: str,
        dparts: list[str],
        fn: Callable[[int, str, int, str], None],
    ) -> None:
        sfd, sname, _ = self.locate(src, sparts, False)
        try:
            dfd, dname, _ = self.locate(dst, dparts, False)
            try:
                fn(sfd, sname, dfd, dname)
            except OSError as e:
                raise OSError(e.errno, e.strerror, src, None, dst) from None
            finally:
                os.close(dfd)
        finally:
            os.close(sfd)

    def rename(self, src: str, sparts: list[str], dst: str, dparts: list[str]) -> None:
        self._two(
            src, sparts, dst, dparts, lambda s, sn, d, dn: os.rename(sn, dn, src_dir_fd=s, dst_dir_fd=d)
        )

    def link(self, src: str, sparts: list[str], dst: str, dparts: list[str]) -> None:
        if os.link not in os.supports_follow_symlinks:  # pragma: no cover
            raise NotImplementedError("this platform cannot hard-link without following links")
        self._two(
            src,
            sparts,
            dst,
            dparts,
            lambda s, sn, d, dn: os.link(sn, dn, src_dir_fd=s, dst_dir_fd=d, follow_symlinks=False),
        )

    # -- directories --------------------------------------------------------

    def open_dir(self, path: str, parts: list[str]) -> int:
        """An owned, readable descriptor for a directory (followed)."""
        return self.open(path, parts, O_DIR_READ, 0)

    @contextlib.contextmanager
    def scandir(self, path: str, parts: list[str]) -> Iterator[Iterator[os.DirEntry[str]]]:
        fd = self.open_dir(path, parts)
        try:
            with os.scandir(fd) as it:
                yield it
        finally:
            os.close(fd)

    def listdir(self, path: str, parts: list[str]) -> list[str]:
        fd = self.open_dir(path, parts)
        try:
            return os.listdir(fd)
        finally:
            os.close(fd)

    def walk(self, path: str, parts: list[str], topdown: bool) -> Iterator[tuple[str, list[str], list[str]]]:
        top = self.resolve(path, parts, True)
        fd = self.open_dir(path, parts)
        try:
            yield from _fwalk(fd, top, topdown)
        finally:
            os.close(fd)

    def rmtree(self, path: str, parts: list[str]) -> None:
        dir_parts, name = last(parts)
        if name == ".":
            raise PermissionError(errno.EBUSY, "refusing to remove the root or a '..' path", path)
        pfd = self.parent(path, dir_parts)
        try:
            st = os.stat(name, dir_fd=pfd, follow_symlinks=False)
            if stat.S_ISLNK(st.st_mode):
                raise OSError(errno.ENOTDIR, "cannot call rmtree on a symbolic link", path)
            if not stat.S_ISDIR(st.st_mode):
                raise NotADirectoryError(errno.ENOTDIR, os.strerror(errno.ENOTDIR), path)
            _rmtree_at(pfd, name)
        finally:
            os.close(pfd)

    def close(self) -> None:
        os.close(self.fd)


def _kind(name: str, dir_fd: int) -> str:
    try:
        mode = os.stat(name, dir_fd=dir_fd, follow_symlinks=False).st_mode
    except FileNotFoundError:
        return "missing"
    except OSError:
        return "other"
    if stat.S_ISDIR(mode):
        return "dir"
    return "link" if stat.S_ISLNK(mode) else "other"


def _fwalk(fd: int, top: str, topdown: bool) -> Iterator[tuple[str, list[str], list[str]]]:
    dirs: list[str] = []
    files: list[str] = []
    with os.scandir(fd) as it:
        for entry in it:
            try:
                is_dir = entry.is_dir(follow_symlinks=False)
            except OSError:
                is_dir = False
            (dirs if is_dir else files).append(entry.name)
    if topdown:
        yield top, dirs, files
    for d in dirs:
        try:
            child = os.open(d, O_DIR_READ | O_NOFOLLOW, dir_fd=fd)
        except OSError:
            continue  # vanished or replaced by a link since the scan: skip
        try:
            yield from _fwalk(child, d if top == "." else f"{top}/{d}", topdown)
        finally:
            os.close(child)
    if not topdown:
        yield top, dirs, files


def _rmtree_at(pfd: int, name: str) -> None:
    try:
        fd = os.open(name, O_DIR_READ | O_NOFOLLOW, dir_fd=pfd)
    except OSError as e:
        if e.errno in _LINK_ERRNOS or e.errno == errno.ENOTDIR:
            os.unlink(name, dir_fd=pfd)  # it was swapped for a link or file: remove that
            return
        raise
    try:
        with os.scandir(fd) as it:
            entries = [(e.name, e.is_dir(follow_symlinks=False)) for e in it]
        for child, is_dir in entries:
            if is_dir:
                _rmtree_at(fd, child)
            else:
                try:
                    os.unlink(child, dir_fd=fd)
                except IsADirectoryError:
                    _rmtree_at(fd, child)
                except FileNotFoundError:
                    pass
    finally:
        os.close(fd)
    os.rmdir(name, dir_fd=pfd)
