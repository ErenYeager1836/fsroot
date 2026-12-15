"""Another process swaps directories for symbolic links while fsroot works.

A string check followed by open() (realpath + startswith, or tarfile's data
filter) loses this race; fsroot must not, on any backend.
"""

from __future__ import annotations

import os
import threading
import time
from pathlib import Path

from conftest import posix_only

from fsroot import PathEscapeError, Root

DURATION = float(os.environ.get("FSROOT_RACE_SECONDS", "1.5"))


def _swapper(root: Path, stop: threading.Event) -> None:
    """Flip root/sw between a real directory and a link to ../outside."""
    real = root / "sw_real"
    real.mkdir()
    (real / "secret").write_text("inside")
    tmp = root / "sw_tmp"
    while not stop.is_set():
        os.symlink("sw_real", tmp)
        os.replace(tmp, root / "sw")
        os.symlink("../outside", tmp)
        os.replace(tmp, root / "sw")


@posix_only
def test_swapped_link_never_leaks(tree: tuple[Path, Path], backend: str) -> None:
    root_dir, _ = tree
    stop = threading.Event()
    t = threading.Thread(target=_swapper, args=(root_dir, stop), daemon=True)
    t.start()
    seen = {"inside": 0, "escape": 0, "missing": 0}
    try:
        with Root(root_dir, backend=backend) as root:  # type: ignore[arg-type]
            deadline = time.monotonic() + DURATION
            while time.monotonic() < deadline:
                try:
                    data = root.read_text("sw/secret")
                except PathEscapeError:
                    seen["escape"] += 1
                    continue
                except FileNotFoundError:
                    seen["missing"] += 1
                    continue
                assert data == "inside", "read a file outside the root"
                seen["inside"] += 1
    finally:
        stop.set()
        t.join()
    assert seen["inside"] and seen["escape"], seen


@posix_only
def test_swapped_link_never_receives_writes(tree: tuple[Path, Path], backend: str) -> None:
    root_dir, outside = tree
    stop = threading.Event()
    t = threading.Thread(target=_swapper, args=(root_dir, stop), daemon=True)
    t.start()
    try:
        with Root(root_dir, backend=backend) as root:  # type: ignore[arg-type]
            deadline = time.monotonic() + DURATION / 2
            n = 0
            while time.monotonic() < deadline:
                n += 1
                try:
                    root.write_text(f"sw/w{n}", "x")
                    root.mkdir(f"sw/d{n}")
                except (PathEscapeError, FileNotFoundError, FileExistsError):
                    pass
    finally:
        stop.set()
        t.join()
    assert sorted(os.listdir(outside)) == ["secret"]


@posix_only
def test_rmtree_with_swaps(tree: tuple[Path, Path], backend: str) -> None:
    root_dir, outside = tree
    with Root(root_dir, backend=backend) as root:  # type: ignore[arg-type]
        for i in range(40):
            root.makedirs(f"t/{i}/x")
            root.write_text(f"t/{i}/x/f", "1")
        stop = threading.Event()

        def swap() -> None:
            i = 0
            while not stop.is_set():
                try:
                    os.rename(root_dir / "t" / str(i % 40), root_dir / f"moved{i}")
                    os.symlink("../../outside", root_dir / "t" / str(i % 40))
                except OSError:
                    pass
                i += 1

        t = threading.Thread(target=swap, daemon=True)
        t.start()
        try:
            root.rmtree("t")
        except OSError:
            pass
        finally:
            stop.set()
            t.join()
    assert (outside / "secret").read_text() == "TOP SECRET"
