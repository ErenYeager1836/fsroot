"""Property tests: random paths over a tree full of links.

For every generated path the walk resolver (pure userspace) and the openat2
resolver (the kernel) must agree, and neither may ever return a file that is
not inside the root.
"""

from __future__ import annotations

import errno
import os
import sys
from pathlib import Path

import pytest
from conftest import BACKENDS

from fsroot import PathEscapeError, Root

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX resolvers")
hypothesis = pytest.importorskip("hypothesis")
st = hypothesis.strategies

COMPONENTS = ["a", "b", "f", "..", ".", "", "in", "up", "out", "abs", "loop", "dang", "self", "missing"]


def build(base: Path) -> tuple[Path, set[tuple[int, int]]]:
    root = base / "root"
    (root / "a" / "b").mkdir(parents=True)
    (base / "outside" / "a").mkdir(parents=True)
    (base / "outside" / "f").write_text("OUT")
    (root / "f").write_text("f")
    (root / "a" / "f").write_text("af")
    (root / "a" / "b" / "f").write_text("abf")
    os.symlink("a/b", root / "in")
    os.symlink("..", root / "a" / "up")
    os.symlink("../..", root / "a" / "b" / "up")
    os.symlink("../outside", root / "out")
    os.symlink(str(base / "outside"), root / "a" / "abs")
    os.symlink("loop", root / "loop")
    os.symlink("missing/f", root / "dang")
    os.symlink(".", root / "a" / "self")
    inside = set()
    for d, dirs, files in os.walk(root):
        for n in dirs + files + ["."]:
            s = os.lstat(os.path.join(d, n))
            inside.add((s.st_dev, s.st_ino))
    return root, inside


def outcome(root: Root, path: str, inside: set[tuple[int, int]]) -> str:
    try:
        fd = root.open_fd(path, os.O_RDONLY)
    except PathEscapeError:
        return "escape"
    except OSError as e:
        return errno.errorcode.get(e.errno or 0, "?")
    try:
        s = os.fstat(fd)
    finally:
        os.close(fd)
    assert (s.st_dev, s.st_ino) in inside, f"{path!r} opened a file outside the root"
    return f"ok:{s.st_ino}"


@pytest.fixture(scope="module")
def world(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, set[tuple[int, int]]]:
    return build(tmp_path_factory.mktemp("diff"))


paths = st.lists(st.sampled_from(COMPONENTS), min_size=1, max_size=8).map("/".join)


@hypothesis.settings(max_examples=600, deadline=None)
@hypothesis.given(path=paths)
def test_backends_agree_and_never_escape(world: tuple[Path, set[tuple[int, int]]], path: str) -> None:
    root_dir, inside = world
    results = {}
    for name in BACKENDS:
        with Root(root_dir, backend=name) as r:  # type: ignore[arg-type]
            results[name] = outcome(r, path, inside)
    if len(results) == 2:
        a, b = results["openat2"], results["walk"]
        # Linux reports some loops as ELOOP and some escapes it meets after a
        # missing component as ENOENT; the walk resolver matches it on all
        # successful opens and on every escape it can see.
        if a.startswith("ok") or b.startswith("ok"):
            assert a == b, (path, results)
        if a == "escape" or b == "escape":
            assert {a, b} <= {"escape", "ENOENT", "ELOOP", "ENOTDIR"}, (path, results)
