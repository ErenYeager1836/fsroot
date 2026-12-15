"""Every way out of the root must fail, for reads and writes alike."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from conftest import WINDOWS, link, needs_symlinks, posix_only

from fsroot import PathEscapeError, Root

LEXICAL = ["..", "../outside/secret", "a/../../outside/secret", "a/b/../../..", "a/../.."]
ABSOLUTE = ["/etc/passwd", "/"] + (["C:\\Windows", "\\\\server\\share", "C:x", "a:stream"] if WINDOWS else [])


@pytest.mark.parametrize("path", LEXICAL + ABSOLUTE)
def test_lexical_and_absolute(root: Root, path: str) -> None:
    with pytest.raises(PathEscapeError):
        root.read_bytes(path)
    with pytest.raises(PathEscapeError):
        root.stat(path)


@pytest.fixture
def links(tree: tuple[Path, Path]) -> tuple[Path, Path]:
    r, out = tree
    link(r / "rel_out", "../outside")
    link(r / "a" / "b" / "deep_out", "../../../outside/secret")
    link(r / "chain1", "chain2")
    link(r / "chain2", "a/b/deep_out")
    link(r / "dangling_out", "../outside/new_file")
    link(r / "dir_then_up", "a/b/../../..")
    if not WINDOWS:
        link(r / "abs_out", str(out))
        link(r / "abs_root", "/")
    return tree


ESCAPES = [
    "rel_out/secret",
    "rel_out",
    "a/b/deep_out",
    "chain1",
    "dir_then_up/outside/secret",
] + ([] if WINDOWS else ["abs_out/secret", "abs_root/etc/passwd"])


@needs_symlinks
@pytest.mark.parametrize("path", ESCAPES)
def test_links_out_are_refused(root: Root, links: tuple[Path, Path], path: str) -> None:
    with pytest.raises(PathEscapeError):
        root.read_bytes(path)
    with pytest.raises(PathEscapeError):
        root.resolve(path)


@needs_symlinks
def test_writes_never_land_outside(root: Root, links: tuple[Path, Path]) -> None:
    out = links[1]
    before = sorted(os.listdir(out))
    attempts = [
        lambda: root.write_text("dangling_out", "x"),
        lambda: root.write_text("rel_out/new", "x"),
        lambda: root.write_text("rel_out/secret", "x"),
        lambda: root.write_text("rel_out/new", "x", atomic=True),
        lambda: root.mkdir("rel_out/newdir"),
        lambda: root.mkdir("rel_out/x/y", parents=True),
        lambda: root.remove("rel_out/secret"),
        lambda: root.rename("top", "rel_out/moved"),
        lambda: root.rename("rel_out/secret", "stolen"),
        lambda: root.link("rel_out/secret", "hard"),
        lambda: root.symlink("x", "rel_out/link"),
        lambda: root.rmtree("dir_then_up/outside"),
        lambda: root.open_root("rel_out"),
        lambda: root.listdir("rel_out"),
        lambda: list(root.walk("rel_out")),
    ]
    for attempt in attempts:
        with pytest.raises(PathEscapeError):
            attempt()
    assert sorted(os.listdir(out)) == before
    assert (out / "secret").read_text() == "TOP SECRET"


@needs_symlinks
def test_link_itself_can_be_managed(root: Root, links: tuple[Path, Path]) -> None:
    # Operations on the link itself stay inside, so they are allowed.
    assert root.is_symlink("rel_out")
    assert root.lstat("rel_out")
    root.rename("rel_out", "renamed_link")
    root.remove("renamed_link")
    assert (links[1] / "secret").exists()


@posix_only
def test_escape_through_open_root(root: Root, links: tuple[Path, Path]) -> None:
    with root.open_root("a") as sub, pytest.raises(PathEscapeError):
        sub.read_text("b/../../top")
