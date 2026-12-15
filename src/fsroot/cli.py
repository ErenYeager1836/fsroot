"""Command line: ``fsroot info``, ``fsroot resolve``, ``fsroot cat``, ``fsroot extract``."""

from __future__ import annotations

import argparse
import platform
import sys

from . import __version__
from ._errors import PathEscapeError
from ._root import Root
from .extract import ArchiveError, Limits, extract


def _size(text: str) -> int | None:
    if text.lower() in ("none", "0", "unlimited"):
        return None
    units = {"k": 1 << 10, "m": 1 << 20, "g": 1 << 30, "t": 1 << 40}
    t = text.lower().rstrip("ib")
    if t and t[-1] in units:
        return int(float(t[:-1]) * units[t[-1]])
    return int(t)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="fsroot", description=__doc__)
    ap.add_argument("--version", action="version", version=f"fsroot {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("info", help="show which confinement backend this system uses")
    p.add_argument("dir", nargs="?", default=".")

    p = sub.add_parser("resolve", help="print PATH resolved inside ROOT, or why it escapes")
    p.add_argument("root")
    p.add_argument("path")

    p = sub.add_parser("cat", help="print a file read through ROOT")
    p.add_argument("root")
    p.add_argument("path")

    p = sub.add_parser("extract", help="extract a tar or zip archive into DEST, confined")
    p.add_argument("archive")
    p.add_argument("dest")
    p.add_argument("--symlinks", choices=["inside", "any", "skip"], default="inside")
    p.add_argument("--skip-unsafe", action="store_true", help="skip refused members instead of stopping")
    p.add_argument("--max-bytes", type=_size, default=1 << 30, metavar="SIZE", help="default 1G")
    p.add_argument("--max-members", type=int, default=100_000)
    p.add_argument("--max-file-bytes", type=_size, default=None, metavar="SIZE")

    a = ap.parse_args(argv)
    try:
        if a.cmd == "info":
            with Root(a.dir) as root:
                print(f"fsroot {__version__}")
                print(f"platform: {platform.system()} {platform.release()}")
                print(f"python:   {platform.python_version()}")
                print(f"backend:  {root.backend}")
            return 0
        if a.cmd == "resolve":
            with Root(a.root) as root:
                print(root.resolve(a.path))
            return 0
        if a.cmd == "cat":
            with Root(a.root) as root:
                sys.stdout.buffer.write(root.read_bytes(a.path))
            return 0
        limits = Limits(
            max_members=a.max_members, max_total_bytes=a.max_bytes, max_file_bytes=a.max_file_bytes
        )
        report = extract(
            a.archive,
            a.dest,
            limits=limits,
            symlinks=a.symlinks,
            on_unsafe="skip" if a.skip_unsafe else "raise",
        )
        print(
            f"extracted {report.files} files, {report.dirs} dirs, {report.symlinks} symlinks, "
            f"{report.hardlinks} hard links ({report.bytes_written} bytes)"
        )
        for member, reason in report.skipped:
            print(f"refused: {member}: {reason}")
        return 0
    except PathEscapeError as e:
        print(f"fsroot: refused: {e.filename}: {e.strerror}", file=sys.stderr)
        return 3
    except ArchiveError as e:
        print(f"fsroot: refused: {e}", file=sys.stderr)
        return 3
    except OSError as e:
        print(f"fsroot: {e}", file=sys.stderr)
        return 1
