from __future__ import annotations

import errno
import os
import stat
from pathlib import Path

import pytest
from conftest import WINDOWS, link, needs_symlinks, posix_only

import fsroot
from fsroot import PathEscapeError, Root


def test_read_and_write(root: Root, tree: tuple[Path, Path]) -> None:
    assert root.read_text("a/b/file") == "inside"
    assert root.read_bytes("top") == b"top"
    root.write_text("a/new.txt", "hello\n")
    assert (tree[0] / "a" / "new.txt").read_text() == "hello\n"
    root.write_bytes("a/new.bin", b"\x00\x01")
    assert root.read_bytes("a/new.bin") == b"\x00\x01"


def test_open_modes(root: Root) -> None:
    with root.open("f", "w", encoding="utf-8") as f:
        f.write("one")
    with root.open("f", "a", encoding="utf-8") as f:
        f.write("two")
    assert root.read_text("f", encoding="utf-8") == "onetwo"
    with pytest.raises(FileExistsError):
        root.open("f", "x")
    with root.open("f", "r+b") as fb:
        fb.write(b"ONE")
    assert root.read_bytes("f") == b"ONEtwo"
    with root.open("g", "xb") as fb:
        fb.write(b"g")
    for bad in ("rw", "rr", "z", "rbt", ""):
        with pytest.raises(ValueError):
            root.open("f", bad)


def test_atomic_write(root: Root) -> None:
    root.write_text("a/at.txt", "v1", atomic=True)
    root.write_text("a/at.txt", "v2", atomic=True)
    root.write_bytes("a/at.bin", b"v3", atomic=True)
    assert root.read_text("a/at.txt") == "v2"
    assert root.read_bytes("a/at.bin") == b"v3"
    assert sorted(root.listdir("a")) == ["at.bin", "at.txt", "b"]  # no temp files left
    with pytest.raises(IsADirectoryError):
        root.write_bytes("a/b/..", b"x", atomic=True)


@needs_symlinks
def test_atomic_write_through_link_keeps_link(root: Root, tree: tuple[Path, Path]) -> None:
    link(tree[0] / "cfg", "a/b/file")
    root.write_text("cfg", "new", atomic=True)
    assert root.is_symlink("cfg")
    assert root.read_text("a/b/file") == "new"


def test_dotdot_inside_is_fine(root: Root) -> None:
    assert root.read_text("a/../a/b/../b/file") == "inside"
    assert root.read_text("./a//b/./file") == "inside"
    assert root.resolve("a/b/..") == "a"
    assert root.resolve(".") == "."
    assert root.resolve("a/b/missing") == "a/b/missing"


def test_mkdir(root: Root) -> None:
    root.mkdir("d")
    with pytest.raises(FileExistsError):
        root.mkdir("d")
    root.mkdir("d", exist_ok=True)
    with pytest.raises(FileNotFoundError):
        root.mkdir("x/y/z")
    root.mkdir("x/y/z", parents=True)
    root.makedirs("x/y/z")
    assert root.is_dir("x/y/z")
    with pytest.raises(FileExistsError):
        root.mkdir("top", exist_ok=True)  # a file is in the way


def test_stat_and_predicates(root: Root) -> None:
    assert root.stat("top").st_size == 3
    assert root.exists("a/b/file")
    assert not root.exists("nope")
    assert not root.exists("top/child")
    assert root.is_file("top") and not root.is_dir("top")
    assert root.is_dir("a") and not root.is_file("a")
    assert not root.is_symlink("top")


def test_remove_rename_link(root: Root) -> None:
    root.write_text("m", "x")
    root.rename("m", "a/n")
    assert not root.exists("m") and root.read_text("a/n") == "x"
    root.write_text("o", "y")
    root.replace("o", "a/n")
    assert root.read_text("a/n") == "y"
    root.link("a/n", "hard")
    assert root.stat("hard").st_ino == root.stat("a/n").st_ino or WINDOWS
    root.remove("hard")
    root.unlink("a/n")
    assert not root.exists("a/n")
    root.mkdir("e")
    root.rmdir("e")
    with pytest.raises(PermissionError):
        root.rmdir(".")
    with pytest.raises(PermissionError):
        root.rmtree("a/..")


def test_listdir_scandir_walk(root: Root) -> None:
    assert sorted(root.listdir()) == ["a", "top"]
    with root.scandir("a") as it:
        assert [e.name for e in it] == ["b"]
    root.write_text("a/c", "")
    walked = list(root.walk())
    assert walked[0] == (".", ["a"], ["top"])
    assert ("a", ["b"], ["c"]) in walked
    assert ("a/b", [], ["file"]) in walked
    assert [w[0] for w in root.walk("a", topdown=False)] == ["a/b", "a"]


def test_rmtree(root: Root, tree: tuple[Path, Path]) -> None:
    root.makedirs("t/u/v")
    root.write_text("t/u/v/w", "1")
    root.write_text("t/x", "2")
    root.rmtree("t")
    assert not root.exists("t")
    with pytest.raises(NotADirectoryError):
        root.rmtree("top")


@needs_symlinks
def test_rmtree_never_follows_links(root: Root, tree: tuple[Path, Path]) -> None:
    root.makedirs("t")
    link(tree[0] / "t" / "out", "../../outside")
    root.rmtree("t")
    assert (tree[1] / "secret").read_text() == "TOP SECRET"
    link(tree[0] / "lnk", "a")
    with pytest.raises(OSError):
        root.rmtree("lnk")
    assert root.exists("a/b/file")


@needs_symlinks
def test_symlinks_inside(root: Root, tree: tuple[Path, Path]) -> None:
    root.symlink("a/b", "ab")
    assert root.readlink("ab") == "a/b" or WINDOWS
    assert root.read_text("ab/file") == "inside"
    assert root.is_symlink("ab")
    assert root.resolve("ab/file") == "a/b/file"
    assert root.resolve("ab", follow_symlinks=False) == "ab"
    root.symlink("../../top", "a/b/up")
    assert root.read_text("a/b/up") == "top"
    assert root.lstat("ab").st_mode != root.stat("ab").st_mode
    # walk lists links to directories with the files and does not enter them
    top, dirs, files = next(iter(root.walk()))
    assert (top, sorted(dirs), sorted(files)) == (".", ["a"], ["ab", "top"])


@needs_symlinks
def test_symlink_loop(root: Root, tree: tuple[Path, Path]) -> None:
    link(tree[0] / "l1", "l2")
    link(tree[0] / "l2", "l1")
    with pytest.raises(OSError) as e:
        root.read_text("l1")
    assert e.value.errno in (errno.ELOOP, errno.EXDEV, errno.EINVAL, errno.ENOENT) or WINDOWS


@posix_only
def test_open_fd_nofollow(root: Root, tree: tuple[Path, Path]) -> None:
    link(tree[0] / "ln", "top")
    with pytest.raises(OSError) as e:
        root.open_fd("ln", os.O_RDONLY | os.O_NOFOLLOW)
    assert e.value.errno in (errno.ELOOP, errno.EMLINK)
    fd = root.open_fd("ln", os.O_RDONLY)
    os.close(fd)


@posix_only
def test_chmod_and_utime(root: Root, tree: tuple[Path, Path]) -> None:
    root.chmod("top", 0o600)
    assert stat.S_IMODE(root.stat("top").st_mode) == 0o600
    root.utime("top", (1_000_000_000, 2_000_000_000))
    assert root.stat("top").st_mtime_ns == 2_000_000_000
    root.utime("top")
    link(tree[0] / "ln", "../outside/secret")
    with pytest.raises(PathEscapeError):
        root.chmod("ln", 0o777)
    assert stat.S_IMODE((tree[1] / "secret").stat().st_mode) != 0o777


def test_open_root_confines_to_subdirectory(root: Root) -> None:
    with root.open_root("a") as sub:
        assert sub.backend == root.backend
        assert sub.read_text("b/file") == "inside"
        with pytest.raises(PathEscapeError):
            sub.read_text("../top")


def test_closed_root(tree: tuple[Path, Path]) -> None:
    r = Root(tree[0])
    r.close()
    r.close()
    assert r.closed
    with pytest.raises(ValueError):
        r.read_text("top")


def test_bad_arguments(root: Root, tree: tuple[Path, Path]) -> None:
    with pytest.raises(FileNotFoundError):
        root.read_text("")
    with pytest.raises(ValueError):
        root.read_text("a\x00b")
    with pytest.raises(TypeError):
        root.read_text(b"top")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        Root(tree[0], backend="nope")  # type: ignore[arg-type]
    with pytest.raises((NotADirectoryError, FileNotFoundError)):
        Root(tree[0] / "top")


def test_pathlike_and_repr(tree: tuple[Path, Path]) -> None:
    with fsroot.open_root(tree[0]) as r:
        assert r.read_text(Path("a") / "b" / "file") == "inside"
        assert "fsroot.Root" in repr(r) and r.backend in ("openat2", "walk", "windows")
        if not WINDOWS:
            assert r.fileno() >= 0


def test_escape_error_is_permission_error() -> None:
    e = PathEscapeError("../x")
    assert isinstance(e, PermissionError)
    assert e.errno == errno.EXDEV and e.filename == "../x"
