from __future__ import annotations

import contextlib
import errno
import io
import locale
import os
import secrets
import stat
import sys
from collections.abc import Iterator
from typing import IO, TYPE_CHECKING, Any, Literal, Union, overload

from ._errors import PathEscapeError
from ._paths import WINDOWS, fspath, last, split, strip_trailing

if TYPE_CHECKING:
    from ._posix import PosixBackend
    from ._windows import WindowsBackend

    Backend = Union[PosixBackend, WindowsBackend]

StrPath = Union[str, "os.PathLike[str]"]
BackendName = Literal["auto", "openat2", "walk"]

_O_BINARY: int = getattr(os, "O_BINARY", 0)
_O_NOFOLLOW: int = getattr(os, "O_NOFOLLOW", 0)


def _flags(mode: str) -> int:
    """Translate an :func:`open` mode string into ``os.open`` flags."""
    chars = set(mode)
    if len(chars) != len(mode) or not chars <= set("rwaxbt+"):
        raise ValueError(f"invalid mode: {mode!r}")
    kind = chars & set("rwax")
    if len(kind) != 1 or ("b" in chars and "t" in chars):
        raise ValueError(f"invalid mode: {mode!r}")
    plus = "+" in chars
    access = os.O_RDWR if plus else (os.O_RDONLY if "r" in kind else os.O_WRONLY)
    extra = {
        "r": 0,
        "w": os.O_CREAT | os.O_TRUNC,
        "a": os.O_CREAT | os.O_APPEND,
        "x": os.O_CREAT | os.O_EXCL,
    }[kind.pop()]
    return access | extra | _O_BINARY


class Root:
    """A directory that every path given to this object is confined to.

    Paths are relative to the root. They may contain ``..`` and symbolic
    links, as long as resolving them never leaves the root; any path that
    would (``../x``, ``/etc/passwd``, a link to ``/``, a link swapped in by
    another process while the call runs) raises :class:`PathEscapeError`.

    The confinement is enforced where the file is opened, not by checking a
    string first, so there is no window between check and use:

    * Linux 5.6+: the kernel resolves each path with ``openat2`` and
      ``RESOLVE_BENEATH`` (backend ``"openat2"``).
    * Other POSIX systems, or Linux where openat2 is blocked: fsroot walks
      the path one ``openat(O_NOFOLLOW)`` at a time from the root's
      descriptor (backend ``"walk"``).
    * Windows: component-wise resolution plus a check of the path the opened
      handle really refers to (backend ``"windows"``). See THREAT_MODEL.md.

    A Root holds an open descriptor (or handle) for its directory. Close it
    with :meth:`close` or use it as a context manager. It is safe to share
    one Root between threads, except for closing it while calls run.
    """

    _backend: Backend

    def __init__(self, path: StrPath, *, backend: BackendName = "auto") -> None:
        self.path = fspath(path)
        if WINDOWS:
            if backend != "auto":
                raise ValueError(f"backend {backend!r} is not available on Windows")
            from ._windows import WindowsBackend

            self._backend = WindowsBackend(self.path)
            return
        from ._posix import O_DIR_READ, PosixBackend

        if backend not in ("auto", "openat2", "walk"):
            raise ValueError(f"unknown backend: {backend!r}")
        fd = os.open(self.path, O_DIR_READ)
        try:
            use = None if backend == "auto" else backend == "openat2"
            self._backend = PosixBackend(fd, use_openat2=use)
        except BaseException:
            os.close(fd)
            raise

    @classmethod
    def _from_backend(cls, path: str, backend: Backend) -> Root:
        self = cls.__new__(cls)
        self.path = path
        self._backend = backend
        return self

    def __repr__(self) -> str:
        return f"<fsroot.Root {self.path!r} backend={self.backend!r}>"

    def __enter__(self) -> Root:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    @property
    def backend(self) -> str:
        """``"openat2"``, ``"walk"`` or ``"windows"``: how paths are confined."""
        return self._backend.name

    def close(self) -> None:
        """Release the root's descriptor. Further calls raise ``ValueError``."""
        backend = self.__dict__.pop("_backend", None)
        if backend is not None:
            backend.close()

    @property
    def closed(self) -> bool:
        return "_backend" not in self.__dict__

    def fileno(self) -> int:
        """The root directory's descriptor (POSIX only)."""
        b = self._b()
        if WINDOWS:
            raise io.UnsupportedOperation("Windows roots have no file descriptor")
        return b.fd  # type: ignore[union-attr]

    def _b(self) -> Backend:
        try:
            return self._backend
        except AttributeError:
            raise ValueError("operation on a closed Root") from None

    def _p(self, path: StrPath, *, namespace: bool = False) -> tuple[Backend, str, list[str]]:
        b = self._b()
        p = fspath(path)
        if namespace:
            p = strip_trailing(p)
        return b, p, split(p)

    # -- opening ------------------------------------------------------------

    def open_fd(self, path: StrPath, flags: int, mode: int = 0o777) -> int:
        """Like :func:`os.open`, confined to the root. Returns a new descriptor.

        ``O_NOFOLLOW`` keeps its meaning: a final symbolic link is not
        followed and the call fails with ``ELOOP``.
        """
        b, p, parts = self._p(path)
        return b.open(p, parts, flags, mode)

    @overload
    def open(
        self,
        path: StrPath,
        mode: Literal["r", "w", "a", "x", "r+", "w+", "a+", "x+", "rt", "wt", "at", "xt"] = "r",
        buffering: int = -1,
        encoding: str | None = None,
        errors: str | None = None,
        newline: str | None = None,
        *,
        perm: int = 0o666,
    ) -> io.TextIOWrapper: ...
    @overload
    def open(
        self,
        path: StrPath,
        mode: Literal["rb", "wb", "ab", "xb", "r+b", "w+b", "a+b", "x+b", "rb+", "wb+", "ab+", "xb+"],
        buffering: int = -1,
        encoding: None = None,
        errors: None = None,
        newline: None = None,
        *,
        perm: int = 0o666,
    ) -> IO[bytes]: ...
    @overload
    def open(
        self,
        path: StrPath,
        mode: str,
        buffering: int = -1,
        encoding: str | None = None,
        errors: str | None = None,
        newline: str | None = None,
        *,
        perm: int = 0o666,
    ) -> IO[Any]: ...
    def open(
        self,
        path: StrPath,
        mode: str = "r",
        buffering: int = -1,
        encoding: str | None = None,
        errors: str | None = None,
        newline: str | None = None,
        *,
        perm: int = 0o666,
    ) -> IO[Any]:
        """Like the built-in :func:`open`, confined to the root.

        ``perm`` is the permission for a newly created file (before umask).
        """
        flags = _flags(mode)
        if "b" not in mode and encoding is None:
            encoding = "locale" if sys.version_info >= (3, 10) else None
        fd = self.open_fd(path, flags, perm)
        try:
            return open(fd, mode, buffering, encoding, errors, newline)
        except BaseException:
            os.close(fd)
            raise

    def read_bytes(self, path: StrPath) -> bytes:
        with self.open(path, "rb") as f:
            return f.read()

    def read_text(self, path: StrPath, encoding: str | None = None, errors: str | None = None) -> str:
        with self.open(path, "r", encoding=encoding, errors=errors) as f:
            return f.read()

    def write_bytes(self, path: StrPath, data: bytes, *, atomic: bool = False, perm: int = 0o666) -> int:
        """Write ``data`` to ``path``; with ``atomic=True``, through a temporary
        file in the same directory that is renamed over the target, so readers
        see the old or the new content and never a partial file."""
        if not atomic:
            with self.open(path, "wb", perm=perm) as f:
                return f.write(data)
        return self._atomic_write(path, data, perm)

    def write_text(
        self,
        path: StrPath,
        data: str,
        encoding: str | None = None,
        errors: str | None = None,
        newline: str | None = None,
        *,
        atomic: bool = False,
        perm: int = 0o666,
    ) -> int:
        if not atomic:
            with self.open(path, "w", encoding=encoding, errors=errors, newline=newline, perm=perm) as f:
                return f.write(data)
        buf = io.StringIO(newline=newline)
        buf.write(data)
        enc = encoding or locale.getpreferredencoding(False)
        self._atomic_write(path, buf.getvalue().encode(enc, errors or "strict"), perm)
        return len(data)

    def _atomic_write(self, path: StrPath, data: bytes, perm: int) -> int:
        b, p, parts = self._p(path)
        # Resolve a final symbolic link first, so the link's target is replaced
        # (as a plain write would do) and the link itself survives.
        target = b.resolve(p, parts, True)
        tparts = target.split("/")
        dir_parts, name = last(tparts)
        if last(parts)[1] == "." or name == "." or self.is_dir(target):
            raise IsADirectoryError(errno.EISDIR, os.strerror(errno.EISDIR), p)
        tmp = [*dir_parts, f".{name}.{secrets.token_hex(6)}.tmp"]
        tmp_s = "/".join(tmp)
        fd = b.open(tmp_s, tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_BINARY, perm)
        try:
            with open(fd, "wb", closefd=True) as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            b.rename(tmp_s, tmp, target, tparts)
        except BaseException:
            with contextlib.suppress(OSError):
                b.unlink(tmp_s, tmp)
            raise
        return len(data)

    # -- metadata -----------------------------------------------------------

    def stat(self, path: StrPath, *, follow_symlinks: bool = True) -> os.stat_result:
        b, p, parts = self._p(path)
        return b.stat(p, parts, follow_symlinks)

    def lstat(self, path: StrPath) -> os.stat_result:
        return self.stat(path, follow_symlinks=False)

    def exists(self, path: StrPath, *, follow_symlinks: bool = True) -> bool:
        """True if ``path`` exists inside the root.

        A path that escapes still raises :class:`PathEscapeError`: an escape
        attempt is reported, not reported as "missing".
        """
        try:
            self.stat(path, follow_symlinks=follow_symlinks)
        except (FileNotFoundError, NotADirectoryError):
            return False
        return True

    def _mode_is(self, path: StrPath, test: Any, follow: bool = True) -> bool:
        try:
            return bool(test(self.stat(path, follow_symlinks=follow).st_mode))
        except (FileNotFoundError, NotADirectoryError):
            return False

    def is_dir(self, path: StrPath) -> bool:
        return self._mode_is(path, stat.S_ISDIR)

    def is_file(self, path: StrPath) -> bool:
        return self._mode_is(path, stat.S_ISREG)

    def is_symlink(self, path: StrPath) -> bool:
        return self._mode_is(path, stat.S_ISLNK, follow=False)

    def chmod(self, path: StrPath, mode: int, *, follow_symlinks: bool = True) -> None:
        b, p, parts = self._p(path)
        b.chmod(p, parts, mode, follow_symlinks)

    def utime(
        self,
        path: StrPath,
        ns: tuple[int, int] | None = None,
        *,
        follow_symlinks: bool = True,
    ) -> None:
        """Set access and modification times (nanoseconds); ``None`` means now."""
        b, p, parts = self._p(path)
        b.utime(p, parts, ns, follow_symlinks)

    def readlink(self, path: StrPath) -> str:
        b, p, parts = self._p(path)
        return b.readlink(p, parts)

    def resolve(self, path: StrPath, *, follow_symlinks: bool = True) -> str:
        """The canonical form of ``path`` relative to the root, with every
        symbolic link and ``..`` resolved; ``"."`` is the root. Missing final
        components are kept as written."""
        b, p, parts = self._p(path)
        return b.resolve(p, parts, follow_symlinks)

    # -- namespace ----------------------------------------------------------

    def mkdir(
        self, path: StrPath, mode: int = 0o777, *, parents: bool = False, exist_ok: bool = False
    ) -> None:
        b, p, parts = self._p(path, namespace=True)
        try:
            try:
                b.mkdir(p, parts, mode)
            except FileNotFoundError:
                if not parents:
                    raise
                for i in range(1, len(parts)):
                    if parts[i - 1] in ("", ".", ".."):
                        continue
                    with contextlib.suppress(FileExistsError):
                        b.mkdir("/".join(parts[:i]), parts[:i], mode)
                b.mkdir(p, parts, mode)
        except FileExistsError:
            if not exist_ok or not self.is_dir(p):
                raise

    def makedirs(self, path: StrPath, mode: int = 0o777, *, exist_ok: bool = True) -> None:
        self.mkdir(path, mode, parents=True, exist_ok=exist_ok)

    def remove(self, path: StrPath) -> None:
        """Remove a file or symbolic link (never what a link points to)."""
        b, p, parts = self._p(path, namespace=True)
        b.unlink(p, parts)

    unlink = remove

    def rmdir(self, path: StrPath) -> None:
        b, p, parts = self._p(path, namespace=True)
        b.rmdir(p, parts)

    def rmtree(self, path: StrPath) -> None:
        """Delete a directory tree. Symbolic links inside it are removed, never
        followed, even if they are swapped in while the tree is deleted."""
        b, p, parts = self._p(path, namespace=True)
        b.rmtree(p, parts)

    def rename(self, src: StrPath, dst: StrPath) -> None:
        """Rename ``src`` to ``dst`` inside the root, replacing ``dst`` if it
        exists (like :func:`os.replace`). Links themselves are renamed."""
        b, s, sparts = self._p(src, namespace=True)
        d = strip_trailing(fspath(dst))
        b.rename(s, sparts, d, split(d))

    replace = rename

    def symlink(self, target: str, path: StrPath) -> None:
        """Create a symbolic link at ``path`` pointing to ``target``.

        ``target`` is stored as given; it is only data. Following the link
        later through this Root is confined like any other path.
        """
        b, p, parts = self._p(path, namespace=True)
        if not isinstance(target, str):
            raise TypeError("symlink target must be str")
        b.symlink(target, p, parts)

    def link(self, src: StrPath, dst: StrPath) -> None:
        """Create a hard link ``dst`` to the file ``src`` (a link at ``src`` is
        linked itself, not followed)."""
        b, s, sparts = self._p(src, namespace=True)
        d = strip_trailing(fspath(dst))
        b.link(s, sparts, d, split(d))

    # -- directories --------------------------------------------------------

    def listdir(self, path: StrPath = ".") -> list[str]:
        b, p, parts = self._p(path)
        return b.listdir(p, parts)

    @contextlib.contextmanager
    def scandir(self, path: StrPath = ".") -> Iterator[Iterator[os.DirEntry[str]]]:
        """``with root.scandir("d") as it:`` iterates :class:`os.DirEntry` objects."""
        b, p, parts = self._p(path)
        with b.scandir(p, parts) as it:
            yield it

    def walk(self, top: StrPath = ".", *, topdown: bool = True) -> Iterator[tuple[str, list[str], list[str]]]:
        """Like :func:`os.walk`, with paths relative to the root. Symbolic
        links to directories are listed with the files and never entered."""
        b, p, parts = self._p(top)
        return b.walk(p, parts, topdown)

    def open_root(self, path: StrPath) -> Root:
        """A new Root for a subdirectory: paths given to it cannot leave it."""
        b, p, parts = self._p(path)
        if WINDOWS:
            from ._windows import WindowsBackend

            assert isinstance(b, WindowsBackend)
            return Root._from_backend(p, WindowsBackend(b.full(p, parts, True)))
        from ._posix import PosixBackend

        assert isinstance(b, PosixBackend)
        fd = b.open_dir(p, parts)
        return Root._from_backend(p, PosixBackend(fd, use_openat2=b.use_openat2))


def open_root(path: StrPath, *, backend: BackendName = "auto") -> Root:
    """Open ``path`` as a :class:`Root`."""
    return Root(path, backend=backend)


__all__ = ["PathEscapeError", "Root", "open_root"]
