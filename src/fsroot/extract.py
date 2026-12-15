"""Extract tar and zip archives into a :class:`~fsroot.Root`.

Every member is written through the Root, so no member name, symbolic link,
hard link or combination of them can place a file outside the destination:
the confinement is checked when each file is opened, not by inspecting names
first. That is the difference from :mod:`tarfile`'s ``data`` filter, which
checks member names and link targets as strings with :func:`os.path.realpath`
before extraction and was bypassed that way in 2025 (CVE-2025-4138,
CVE-2025-4330, CVE-2025-4517).

On top of that, extraction enforces size and count limits on the bytes
actually written (decompression bombs), refuses device files and FIFOs,
strips setuid/setgid/sticky and group/other write bits, and by default
refuses symbolic links that resolve outside the destination, so the tree it
leaves behind is also safe for tools that do not use fsroot.
"""

from __future__ import annotations

import errno
import os
import posixpath
import stat
import tarfile
import time
import zipfile
from collections.abc import Iterator
from dataclasses import dataclass, field
from typing import IO, Literal, Union

from ._errors import PathEscapeError
from ._root import Root, StrPath

CHUNK = 1 << 16
_O_NOFOLLOW: int = getattr(os, "O_NOFOLLOW", 0)
_O_BINARY: int = getattr(os, "O_BINARY", 0)

SymlinkPolicy = Literal["inside", "any", "skip"]
ArchiveSource = Union[StrPath, IO[bytes]]


class ArchiveError(Exception):
    """An archive member was refused. ``member`` names it."""

    def __init__(self, member: str, reason: str) -> None:
        super().__init__(f"{member}: {reason}")
        self.member = member
        self.reason = reason


class LimitExceeded(ArchiveError):
    """A size or count limit was reached; extraction stopped."""


@dataclass(frozen=True)
class Limits:
    """Ceilings on what one extraction may write. ``None`` disables a limit."""

    #: Maximum number of members (files, directories and links).
    max_members: int | None = 100_000
    #: Maximum bytes written in total, counted as written, not from headers.
    max_total_bytes: int | None = 1 << 30
    #: Maximum bytes for one file.
    max_file_bytes: int | None = None
    #: Zip only: maximum expansion of a member over its compressed size,
    #: checked once the member has produced more than 1 MiB.
    max_ratio: float | None = 250.0


DEFAULT_LIMITS = Limits()


@dataclass
class Report:
    """What an extraction did."""

    files: int = 0
    dirs: int = 0
    symlinks: int = 0
    hardlinks: int = 0
    bytes_written: int = 0
    #: ``(member, reason)`` for every member refused with ``on_unsafe="skip"``.
    skipped: list[tuple[str, str]] = field(default_factory=list)


@dataclass
class _Member:
    name: str
    kind: Literal["file", "dir", "symlink", "hardlink", "other"]
    mode: int
    mtime: float | None
    linkname: str = ""
    size: int = 0
    compressed: int = 0


class _Extractor:
    def __init__(
        self,
        root: Root,
        limits: Limits,
        symlinks: SymlinkPolicy,
        hardlinks: bool,
        preserve_mode: bool,
        preserve_mtime: bool,
        on_unsafe: Literal["raise", "skip"],
    ) -> None:
        self.root = root
        self.limits = limits
        self.symlinks = symlinks
        self.hardlinks = hardlinks
        self.preserve_mode = preserve_mode
        self.preserve_mtime = preserve_mtime
        self.on_unsafe = on_unsafe
        self.report = Report()
        self.members = 0
        self.dir_modes: list[tuple[str, int, float | None]] = []
        self.links_made: list[str] = []

    def refuse(self, name: str, reason: str) -> None:
        if self.on_unsafe == "raise":
            raise ArchiveError(name, reason)
        self.report.skipped.append((name, reason))

    def count(self, name: str) -> None:
        self.members += 1
        if self.limits.max_members is not None and self.members > self.limits.max_members:
            raise LimitExceeded(name, f"more than {self.limits.max_members} members")

    def run(self, members: Iterator[tuple[_Member, IO[bytes] | None]]) -> Report:
        try:
            for m, data in members:
                self.count(m.name)
                try:
                    self.one(m, data)
                except PathEscapeError as e:
                    self.refuse(m.name, f"escapes the destination ({e.strerror})")
        except BaseException:
            # Never leave a link that points outside behind, even on failure.
            self.check_links(report=False)
            raise
        self.finish()
        return self.report

    def one(self, m: _Member, data: IO[bytes] | None) -> None:
        name = m.name.rstrip("/")
        if not name or name == ".":
            return
        if m.kind == "other":
            self.refuse(m.name, "device files, FIFOs and sockets are not extracted")
            return
        if m.kind == "dir":
            self.root.mkdir(name, 0o700, parents=True, exist_ok=True)
            self.dir_modes.append((name, m.mode, m.mtime))
            self.report.dirs += 1
            return
        self._parent(name)
        if m.kind == "symlink":
            self._symlink(m, name)
        elif m.kind == "hardlink":
            if not self.hardlinks:
                self.refuse(m.name, "hard links are disabled")
                return
            self._clear(name)
            self.root.link(m.linkname, name)
            self.report.hardlinks += 1
        else:
            assert data is not None
            self._file(m, name, data)

    def _parent(self, name: str) -> None:
        parent = posixpath.dirname(name)
        if parent:
            self.root.mkdir(parent, 0o700, parents=True, exist_ok=True)

    def _clear(self, name: str) -> None:
        """Remove an existing non-directory at ``name`` (tar's overwrite rule)."""
        try:
            st = self.root.lstat(name)
        except FileNotFoundError:
            return
        if stat.S_ISDIR(st.st_mode):
            raise IsADirectoryError(errno.EISDIR, "a directory is in the way", name)
        self.root.remove(name)

    def _symlink(self, m: _Member, name: str) -> None:
        if self.symlinks == "skip":
            self.refuse(m.name, "symbolic links are disabled")
            return
        target = m.linkname
        if self.symlinks == "inside" and (target.startswith("/") or not target):
            self.refuse(m.name, f"symbolic link to an absolute path: {target!r}")
            return
        self._clear(name)
        self.root.symlink(target, name)
        if self.symlinks == "inside" and not self._link_inside(name):
            self.root.remove(name)
            self.refuse(m.name, f"symbolic link resolves outside the destination: {target!r}")
            return
        self.links_made.append(name)
        self.report.symlinks += 1

    def _link_inside(self, name: str) -> bool:
        try:
            self.root.resolve(name)
        except PathEscapeError:
            return False
        except OSError:
            pass  # dangling or looping inside the root: harmless
        return True

    def check_links(self, *, report: bool = True) -> None:
        """Remove links that resolve outside, checked on the tree as it is now.

        A chain of links can look harmless one member at a time and still
        leave the root once a later member completes it.
        """
        if self.symlinks != "inside":
            return
        for name in self.links_made:
            try:
                if self._link_inside(name) or not self.root.is_symlink(name):
                    continue
                self.root.remove(name)
            except OSError:
                continue
            if report:
                self.report.symlinks -= 1
                self.refuse(name, "symbolic link resolves outside the destination")

    def _file(self, m: _Member, name: str, data: IO[bytes]) -> None:
        lim = self.limits
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_BINARY
        try:
            fd = self.root.open_fd(name, flags, 0o600)
        except FileExistsError:
            self._clear(name)
            fd = self.root.open_fd(name, flags, 0o600)
        written = 0
        with open(fd, "wb", closefd=True) as out:
            while True:
                chunk = data.read(CHUNK)
                if not chunk:
                    break
                written += len(chunk)
                total = self.report.bytes_written + written
                if lim.max_file_bytes is not None and written > lim.max_file_bytes:
                    raise LimitExceeded(m.name, f"file larger than {lim.max_file_bytes} bytes")
                if lim.max_total_bytes is not None and total > lim.max_total_bytes:
                    raise LimitExceeded(m.name, f"archive expands past {lim.max_total_bytes} bytes")
                if (
                    lim.max_ratio is not None
                    and m.compressed
                    and written > (1 << 20)
                    and written > m.compressed * lim.max_ratio
                ):
                    raise LimitExceeded(m.name, f"compression ratio above {lim.max_ratio:g}")
                out.write(chunk)
        self.report.bytes_written += written
        self.report.files += 1
        if self.preserve_mode:
            self.root.chmod(name, (m.mode & 0o755) | 0o600, follow_symlinks=False)
        if self.preserve_mtime and m.mtime is not None:
            ns = int(m.mtime * 1e9)
            self.root.utime(name, (ns, ns), follow_symlinks=False)

    def finish(self) -> None:
        self.check_links()
        # Directory modes last and deepest first, so read-only directories
        # don't block their own contents.
        for name, mode, mtime in sorted(self.dir_modes, key=lambda t: t[0].count("/"), reverse=True):
            try:
                if self.preserve_mode:
                    self.root.chmod(name, (mode & 0o755) | 0o700, follow_symlinks=False)
                if self.preserve_mtime and mtime is not None:
                    ns = int(mtime * 1e9)
                    self.root.utime(name, (ns, ns), follow_symlinks=False)
            except (FileNotFoundError, NotADirectoryError):
                pass


def _with_root(dest: Root | StrPath) -> tuple[Root, bool]:
    if isinstance(dest, Root):
        return dest, False
    os.makedirs(dest, exist_ok=True)
    return Root(dest), True


def _tar_members(tf: tarfile.TarFile) -> Iterator[tuple[_Member, IO[bytes] | None]]:
    for ti in tf:
        if ti.isdir():
            kind: Literal["file", "dir", "symlink", "hardlink", "other"] = "dir"
        elif ti.isreg():
            kind = "file"
        elif ti.issym():
            kind = "symlink"
        elif ti.islnk():
            kind = "hardlink"
        else:
            kind = "other"
        m = _Member(ti.name, kind, ti.mode, ti.mtime, ti.linkname, ti.size, ti.size)
        yield m, tf.extractfile(ti) if kind == "file" else None


def extract_tar(
    source: ArchiveSource | tarfile.TarFile,
    dest: Root | StrPath,
    *,
    limits: Limits = DEFAULT_LIMITS,
    symlinks: SymlinkPolicy = "inside",
    hardlinks: bool = True,
    preserve_mode: bool = True,
    preserve_mtime: bool = True,
    on_unsafe: Literal["raise", "skip"] = "raise",
) -> Report:
    """Extract a tar archive (any compression :mod:`tarfile` reads) into ``dest``.

    ``source`` is a path, a binary file object (read as a stream, so pipes
    work) or an open :class:`tarfile.TarFile`. ``dest`` is a :class:`Root` or
    a directory path (created if missing).

    ``symlinks``: ``"inside"`` (default) keeps links that resolve inside
    ``dest`` once extraction is done and refuses the others; ``"any"`` keeps
    every link (following them through fsroot stays confined, but other tools
    would follow them anywhere); ``"skip"`` refuses all links.

    ``on_unsafe``: ``"raise"`` stops with :class:`ArchiveError` at the first
    refused member; ``"skip"`` records it in :attr:`Report.skipped` and goes
    on. Limits always raise :class:`LimitExceeded`.
    """
    root, owned = _with_root(dest)
    try:
        ex = _Extractor(root, limits, symlinks, hardlinks, preserve_mode, preserve_mtime, on_unsafe)
        if isinstance(source, tarfile.TarFile):
            return ex.run(_tar_members(source))
        if isinstance(source, (str, os.PathLike)):
            with tarfile.open(source, "r:*") as tf:
                return ex.run(_tar_members(tf))
        with tarfile.open(fileobj=source, mode="r|*") as tf:
            return ex.run(_tar_members(tf))
    finally:
        if owned:
            root.close()


def _zip_members(zf: zipfile.ZipFile) -> Iterator[tuple[_Member, IO[bytes] | None]]:
    for zi in zf.infolist():
        mode = (zi.external_attr >> 16) & 0xFFFF
        mtime = time.mktime((*zi.date_time, 0, 0, -1))
        if zi.is_dir():
            yield _Member(zi.filename, "dir", mode & 0o7777 or 0o755, mtime), None
        elif stat.S_ISLNK(mode):
            target = zf.read(zi, pwd=None)[:4096].decode("utf-8", "surrogateescape")
            yield _Member(zi.filename, "symlink", 0o777, mtime, target), None
        elif stat.S_IFMT(mode) not in (0, stat.S_IFREG):
            yield _Member(zi.filename, "other", mode, mtime), None
        else:
            perm = mode & 0o7777 or 0o644
            m = _Member(zi.filename, "file", perm, mtime, "", zi.file_size, zi.compress_size)
            with zf.open(zi) as data:
                yield m, data


def extract_zip(
    source: ArchiveSource | zipfile.ZipFile,
    dest: Root | StrPath,
    *,
    limits: Limits = DEFAULT_LIMITS,
    symlinks: SymlinkPolicy = "inside",
    preserve_mode: bool = True,
    preserve_mtime: bool = True,
    on_unsafe: Literal["raise", "skip"] = "raise",
) -> Report:
    """Extract a zip archive into ``dest``. See :func:`extract_tar`.

    Unix symbolic links stored in the zip (as ``unzip`` and Info-ZIP write
    them) are created under the same ``symlinks`` policy.
    """
    root, owned = _with_root(dest)
    try:
        ex = _Extractor(root, limits, symlinks, False, preserve_mode, preserve_mtime, on_unsafe)
        if isinstance(source, zipfile.ZipFile):
            return ex.run(_zip_members(source))
        with zipfile.ZipFile(source) as zf:
            return ex.run(_zip_members(zf))
    finally:
        if owned:
            root.close()


def extract(
    source: StrPath,
    dest: Root | StrPath,
    **options: object,
) -> Report:
    """Extract a tar or zip file, chosen by content, into ``dest``."""
    if zipfile.is_zipfile(source):
        return extract_zip(source, dest, **options)  # type: ignore[arg-type]
    return extract_tar(source, dest, **options)  # type: ignore[arg-type]


__all__ = [
    "DEFAULT_LIMITS",
    "ArchiveError",
    "LimitExceeded",
    "Limits",
    "Report",
    "extract",
    "extract_tar",
    "extract_zip",
]
