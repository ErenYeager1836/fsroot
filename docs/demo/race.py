"""Race a path check against a link swap, then do the same through fsroot.

Another process keeps flipping uploads/user between a real directory and a symbolic
link to a directory outside uploads/. The "check then open" code that most
projects write (realpath + startswith) is tested against fsroot.Root.
usage: python race.py [seconds]
"""

from __future__ import annotations

import multiprocessing
import os
import sys
import tempfile
import time

import fsroot


def naive_read(base: str, rel: str) -> str:
    path = os.path.join(base, rel)
    if not os.path.realpath(path).startswith(os.path.realpath(base) + os.sep):
        raise PermissionError("path escapes")
    with open(path) as f:  # the link can be swapped in between these two lines
        return f.read()


def swap(base: str) -> None:
    """Runs in another process, like a second user on the machine would."""
    tmp_link = os.path.join(base, ".tmp")
    while True:
        for target in ("real", "../outside"):
            os.symlink(target, tmp_link)
            os.replace(tmp_link, os.path.join(base, "user"))


def main() -> None:
    seconds = float(sys.argv[1]) if len(sys.argv) > 1 else 2.0
    tmp = tempfile.mkdtemp()
    base, outside = os.path.join(tmp, "uploads"), os.path.join(tmp, "outside")
    os.makedirs(os.path.join(base, "real"))
    os.makedirs(outside)
    with open(os.path.join(base, "real", "avatar.png"), "w") as f:
        f.write("ok")
    with open(os.path.join(outside, "avatar.png"), "w") as f:
        f.write("SECRET")
    swapper = multiprocessing.Process(target=swap, args=(base,), daemon=True)
    swapper.start()
    root = fsroot.Root(base)
    for name, read in (
        ("realpath check + open()", lambda: naive_read(base, "user/avatar.png")),
        (f"fsroot.Root ({root.backend})", lambda: root.read_text("user/avatar.png")),
    ):
        leaks = blocked = ok = 0
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            try:
                data = read()
            except (PermissionError, FileNotFoundError):
                blocked += 1
                continue
            if data == "SECRET":
                leaks += 1
            else:
                ok += 1
        print(f"{name:<28} reads ok {ok:>6}   refused {blocked:>6}   LEAKED OUTSIDE FILE {leaks:>4}")
    swapper.terminate()


if __name__ == "__main__":
    main()
