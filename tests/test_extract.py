from __future__ import annotations

import io
import os
import stat
import tarfile
import time
import zipfile
from pathlib import Path

import pytest
from conftest import WINDOWS, needs_symlinks, posix_only

from fsroot import Root
from fsroot.extract import ArchiveError, LimitExceeded, Limits, extract, extract_tar, extract_zip


def make_tar(members: list[tuple[str, str, bytes | str]], *, gz: bool = False) -> bytes:
    """members: (kind, name, data-or-linkname); kind in file/dir/sym/hard/fifo."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz" if gz else "w") as tf:
        for kind, name, data in members:
            ti = tarfile.TarInfo(name)
            ti.mtime = 1_700_000_000
            if kind == "file":
                assert isinstance(data, bytes)
                ti.size = len(data)
                ti.mode = 0o644
                tf.addfile(ti, io.BytesIO(data))
                continue
            ti.type = {
                "dir": tarfile.DIRTYPE,
                "sym": tarfile.SYMTYPE,
                "hard": tarfile.LNKTYPE,
                "fifo": tarfile.FIFOTYPE,
                "chr": tarfile.CHRTYPE,
            }[kind]
            ti.mode = 0o755
            if kind in ("sym", "hard"):
                ti.linkname = str(data)
            tf.addfile(ti)
    return buf.getvalue()


def make_zip(members: list[tuple[str, bytes]], symlinks: dict[str, str] | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in members:
            zf.writestr(name, data)
        for name, target in (symlinks or {}).items():
            zi = zipfile.ZipInfo(name)
            zi.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(zi, target)
    return buf.getvalue()


@pytest.fixture
def dest(tmp_path: Path) -> Path:
    d = tmp_path / "dest"
    d.mkdir()
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside" / "secret").write_text("TOP SECRET")
    return d


def outside_untouched(dest: Path) -> None:
    out = dest.parent / "outside"
    assert sorted(os.listdir(out)) == ["secret"]
    assert (out / "secret").read_text() == "TOP SECRET"


def test_normal_tar(dest: Path) -> None:
    data = make_tar(
        [
            ("dir", "pkg", b""),
            ("file", "pkg/a.txt", b"hello"),
            ("file", "pkg/sub/b.txt", b"world"),
            ("sym", "pkg/link", "a.txt"),
            ("hard", "pkg/hard", "pkg/a.txt"),
        ],
        gz=True,
    )
    report = extract_tar(io.BytesIO(data), dest)
    assert (dest / "pkg" / "sub" / "b.txt").read_text() == "world"
    assert (report.files, report.dirs, report.bytes_written) == (2, 1, 10)
    assert report.hardlinks == 1
    if not WINDOWS:
        assert os.readlink(dest / "pkg" / "link") == "a.txt"
        assert (dest / "pkg" / "a.txt").stat().st_mtime == 1_700_000_000


@pytest.mark.parametrize(
    "members",
    [
        [("file", "../evil", b"x")],
        [("file", "a/../../evil", b"x")],
        [("file", "/tmp/evil-abs", b"x")],
    ],
)
def test_tar_slip_names(dest: Path, members: list[tuple[str, str, bytes | str]]) -> None:
    with pytest.raises(ArchiveError):
        extract_tar(io.BytesIO(make_tar(members)), dest)
    outside_untouched(dest)
    assert not os.path.exists("/tmp/evil-abs")


@needs_symlinks
def test_tar_symlink_then_write_through_it(dest: Path) -> None:
    # The classic: a link to outside, then a file "inside" that link.
    data = make_tar([("sym", "x", "../outside"), ("file", "x/secret", b"pwned")])
    with pytest.raises(ArchiveError):
        extract_tar(io.BytesIO(data), dest, symlinks="any")
    outside_untouched(dest)


@posix_only  # Windows resolves ".." in link targets lexically, so this chain stays inside there
def test_tar_symlink_chain_escape_is_removed(dest: Path) -> None:
    # "esc" is created while d/up does not exist yet (dangling, harmless);
    # the later member d/up -> .. completes the chain out of the root.
    data = make_tar([("dir", "d", b""), ("sym", "esc", "d/up/.."), ("sym", "d/up", "..")])
    report = extract_tar(io.BytesIO(data), dest, on_unsafe="skip")
    assert report.skipped == [("esc", "symbolic link resolves outside the destination")]
    assert not os.path.lexists(dest / "esc")
    assert os.path.lexists(dest / "d" / "up")
    assert report.symlinks == 1


@needs_symlinks
def test_tar_link_out_is_removed_even_when_extraction_fails(dest: Path) -> None:
    data = make_tar([("sym", "x", "../outside"), ("file", "y", b"1")])
    with pytest.raises(ArchiveError, match="resolves outside"):
        extract_tar(io.BytesIO(data), dest)
    assert not os.path.lexists(dest / "x")


def test_tar_absolute_link_refused(dest: Path) -> None:
    data = make_tar([("sym", "etc", "/etc")])
    with pytest.raises(ArchiveError, match="absolute"):
        extract_tar(io.BytesIO(data), dest)
    report = extract_tar(io.BytesIO(data), dest, symlinks="skip", on_unsafe="skip")
    assert report.symlinks == 0 and report.skipped


def test_tar_hardlink_to_outside(dest: Path) -> None:
    data = make_tar([("hard", "h", "../outside/secret")])
    with pytest.raises(ArchiveError):
        extract_tar(io.BytesIO(data), dest)
    outside_untouched(dest)


@posix_only
def test_tar_devices_and_modes(dest: Path) -> None:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        ti = tarfile.TarInfo("suid")
        ti.size, ti.mode = 1, 0o4777
        tf.addfile(ti, io.BytesIO(b"x"))
        ti = tarfile.TarInfo("fifo")
        ti.type = tarfile.FIFOTYPE
        tf.addfile(ti)
    report = extract_tar(io.BytesIO(buf.getvalue()), dest, on_unsafe="skip")
    assert stat.S_IMODE((dest / "suid").stat().st_mode) == 0o755
    assert report.skipped == [("fifo", "device files, FIFOs and sockets are not extracted")]


def test_tar_limits(dest: Path) -> None:
    data = make_tar([("file", f"f{i}", b"x" * 100) for i in range(10)])
    with pytest.raises(LimitExceeded):
        extract_tar(io.BytesIO(data), dest, limits=Limits(max_members=5))
    with pytest.raises(LimitExceeded):
        extract_tar(io.BytesIO(data), dest, limits=Limits(max_total_bytes=550))
    with pytest.raises(LimitExceeded):
        extract_tar(io.BytesIO(data), dest, limits=Limits(max_file_bytes=99))


def test_tar_overwrites_link_instead_of_following(dest: Path, tmp_path: Path) -> None:
    if WINDOWS:
        pytest.skip("needs symlinks")
    os.symlink("../outside/secret", dest / "victim")
    data = make_tar([("file", "victim", b"new")])
    extract_tar(io.BytesIO(data), dest)
    assert (dest / "victim").read_text() == "new" and not (dest / "victim").is_symlink()
    outside_untouched(dest)


def test_tar_from_path_and_tarfile(dest: Path, tmp_path: Path) -> None:
    p = tmp_path / "a.tar"
    p.write_bytes(make_tar([("file", "a", b"1")]))
    assert extract_tar(p, dest / "one").files == 1
    with tarfile.open(p) as tf:
        assert extract_tar(tf, dest / "two").files == 1
    assert extract(p, dest / "three").files == 1
    with Root(dest) as r:
        assert extract_tar(p, r).files == 1


def test_zip_normal_and_slip(dest: Path, tmp_path: Path) -> None:
    ok = make_zip([("d/", b""), ("d/a.txt", b"hi")])
    report = extract_zip(io.BytesIO(ok), dest)
    assert (dest / "d" / "a.txt").read_text() == "hi" and report.files == 1
    bad = make_zip([("../evil", b"x")])
    with pytest.raises(ArchiveError):
        extract_zip(io.BytesIO(bad), dest)
    outside_untouched(dest)
    p = tmp_path / "x.zip"
    p.write_bytes(ok)
    assert extract(p, dest / "again").files == 1


@needs_symlinks
def test_zip_symlinks(dest: Path) -> None:
    data = make_zip([("x/secret", b"pwned")], symlinks={"x": "../outside"})
    # zip order: file first, so "x" is a directory when the link arrives.
    with pytest.raises((ArchiveError, IsADirectoryError)):
        extract_zip(io.BytesIO(data), dest, symlinks="any")
    outside_untouched(dest)
    data = make_zip([], symlinks={"ok": "inner"})
    assert extract_zip(io.BytesIO(data), dest / "z").symlinks == 1


def test_zip_bomb_ratio(dest: Path) -> None:
    data = make_zip([("bomb", b"\0" * (4 << 20))])
    with pytest.raises(LimitExceeded, match="ratio"):
        extract_zip(io.BytesIO(data), dest)
    assert extract_zip(io.BytesIO(data), dest, limits=Limits(max_ratio=None)).files == 1


def test_mtime_from_zip(dest: Path) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr(zipfile.ZipInfo("f", date_time=(2020, 1, 2, 3, 4, 6)), b"1")
    extract_zip(io.BytesIO(buf.getvalue()), dest)
    expected = time.mktime((2020, 1, 2, 3, 4, 6, 0, 0, -1))
    assert abs((dest / "f").stat().st_mtime - expected) < 2


@needs_symlinks
def test_write_through_a_chain_of_links(dest: Path) -> None:
    # l -> "." and l/l2 -> ".." : "l/l2/outside/x" is dest/../outside/x.
    data = make_tar([("sym", "l", "."), ("sym", "l/l2", ".."), ("file", "l/l2/outside/x", b"x")])
    with pytest.raises(ArchiveError):
        extract_tar(io.BytesIO(data), dest, symlinks="any")
    outside_untouched(dest)
