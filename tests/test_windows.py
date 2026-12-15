"""Windows-only names and reparse points."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

from fsroot import PathEscapeError, Root

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows behaviour")


@pytest.mark.parametrize(
    "path",
    [
        "CON",
        "nul.txt",
        "a/COM1",
        "LPT1.log",
        "file.",
        "file ",
        "a\\..\\..\\x",
        "C:foo",
        "x:stream",
        "\\\\?\\C:\\",
    ],
)
def test_names_windows_rewrites_are_refused(root: Root, path: str) -> None:
    with pytest.raises(PathEscapeError):
        root.read_bytes(path)


def test_backslashes_are_separators(root: Root) -> None:
    assert root.read_text("a\\b\\file") == "inside"
    assert root.backend == "windows"


def test_junction_out_is_refused(tree: tuple[Path, Path]) -> None:
    import _winapi

    r, out = tree
    _winapi.CreateJunction(str(out), str(r / "j"))
    with Root(r) as root:
        with pytest.raises(PathEscapeError):
            root.read_text("j/secret")
        with pytest.raises(PathEscapeError):
            root.write_text("j/new", "x")
        root.rmtree("a")  # unrelated tree still removable
    assert sorted(p.name for p in out.iterdir()) == ["secret"]


def test_junction_inside_is_followed(tree: tuple[Path, Path]) -> None:
    import _winapi

    r, _ = tree
    _winapi.CreateJunction(str(r / "a" / "b"), str(r / "jb"))
    with Root(r) as root:
        assert root.read_text("jb/file") == "inside"
        assert root.resolve("jb/file") == "a/b/file"


def test_root_is_pinned(tree: tuple[Path, Path]) -> None:
    r, _ = tree
    with Root(r), pytest.raises(PermissionError):
        r.rename(r.parent / "moved")
