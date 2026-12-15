"""Splitting and checking the relative paths that a Root accepts."""

from __future__ import annotations

import errno
import os
import re
import sys

from ._errors import PathEscapeError

WINDOWS = sys.platform == "win32"

#: How many symbolic links one resolution may follow, the same as Linux's.
MAX_SYMLINKS = 40

_WIN_SEP = re.compile(r"[\\/]")
_WIN_DEVICE = re.compile(r"^(con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³]|conin\$|conout\$)(\..*)?$", re.I)


def fspath(path: str | os.PathLike[str]) -> str:
    p = os.fspath(path)
    if not isinstance(p, str):
        raise TypeError(f"fsroot paths must be str or os.PathLike[str], not {type(p).__name__}")
    if "\x00" in p:
        raise ValueError("embedded null byte")
    return p


def split(path: str) -> list[str]:
    """Split a path given to a Root into components; refuse absolute paths."""
    if path == "":
        raise FileNotFoundError(errno.ENOENT, "empty path", path)
    if WINDOWS:
        if path[0] in "\\/" or ":" in path:
            raise PathEscapeError(path, "absolute, drive-relative or stream path")
        parts = _WIN_SEP.split(path)
        for part in parts:
            check_windows_component(path, part)
        return parts
    if path[0] == "/":
        raise PathEscapeError(path, "absolute path")
    return path.split("/")


def split_link(path: str, target: str) -> list[str]:
    """Split a symbolic link's target; absolute targets leave the root."""
    if target == "":
        raise FileNotFoundError(errno.ENOENT, "empty symbolic link target", path)
    if WINDOWS:  # pragma: no cover - the Windows backend resolves links itself
        return split(target)
    if target[0] == "/":
        raise PathEscapeError(path, "symbolic link to an absolute path")
    return target.split("/")


def check_windows_component(path: str, part: str) -> None:
    """Refuse names that Windows silently rewrites or that open devices."""
    if part in ("", ".", ".."):
        return
    if part[-1] in ". ":
        raise PathEscapeError(path, f"name ends with a dot or space: {part!r}")
    if _WIN_DEVICE.match(part.rstrip(". ")):
        raise PathEscapeError(path, f"reserved device name: {part!r}")
    if any(ord(c) < 32 or c in '<>"|?*' for c in part):
        raise OSError(errno.EINVAL, f"invalid character in name {part!r}", path)


def last(parts: list[str]) -> tuple[list[str], str]:
    """Split components into the directory part and the final name.

    A path that ends in ``/``, ``.`` or ``..`` (or names the root) must be a
    directory: the result is that directory with the final name ``.``, and
    the operation acts on the directory itself (``"f/."`` on a regular file
    fails with ``ENOTDIR``, as it does in the kernel).
    """
    end = len(parts)
    while end and parts[end - 1] in ("", "."):
        end -= 1
    if end == 0:
        return [], "."
    if end < len(parts) or parts[end - 1] == "..":
        return parts[:end], "."
    return parts[: end - 1], parts[end - 1]


def strip_trailing(path: str) -> str:
    """``"d/"`` -> ``"d"`` for namespace operations (mkdir, rmdir, rename ...)."""
    stripped = path.rstrip("\\/" if WINDOWS else "/")
    return stripped or path
