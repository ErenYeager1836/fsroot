from __future__ import annotations

import os
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest

import fsroot
from fsroot import _linux

WINDOWS = sys.platform == "win32"


def _backends() -> list[str]:
    if WINDOWS:
        return ["auto"]
    found = ["walk"]
    fd = os.open(".", os.O_RDONLY)
    try:
        if _linux.available(fd):
            found.insert(0, "openat2")
    finally:
        os.close(fd)
    return found


BACKENDS = _backends()


def can_symlink(tmp: Path) -> bool:
    try:
        os.symlink("x", tmp / ".probe")
    except (OSError, NotImplementedError):
        return False
    os.unlink(tmp / ".probe")
    return True


needs_symlinks = pytest.mark.skipif(
    WINDOWS and not can_symlink(Path(os.environ.get("TEMP", "."))),
    reason="creating symbolic links needs Developer Mode or admin on Windows",
)
posix_only = pytest.mark.skipif(WINDOWS, reason="POSIX behaviour")


@pytest.fixture(params=BACKENDS)
def backend(request: pytest.FixtureRequest) -> str:
    return str(request.param)


@pytest.fixture
def tree(tmp_path: Path) -> tuple[Path, Path]:
    """root/ with a few files, and outside/secret next to it."""
    root = tmp_path / "root"
    outside = tmp_path / "outside"
    (root / "a" / "b").mkdir(parents=True)
    outside.mkdir()
    (outside / "secret").write_text("TOP SECRET")
    (root / "a" / "b" / "file").write_text("inside")
    (root / "top").write_text("top")
    return root, outside


@pytest.fixture
def root(tree: tuple[Path, Path], backend: str) -> Iterator[fsroot.Root]:
    with fsroot.Root(tree[0], backend=backend) as r:  # type: ignore[arg-type]
        yield r


def link(path: Path, target: str) -> None:
    """Make a symbolic link (directory flavour on Windows when it exists)."""
    is_dir = (path.parent / target).is_dir()
    os.symlink(target, path, target_is_directory=is_dir)
