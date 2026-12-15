from __future__ import annotations

import io
import tarfile
from pathlib import Path

import pytest

from fsroot.cli import main


def test_info_resolve_cat(tree: tuple[Path, Path], capsys: pytest.CaptureFixture[str]) -> None:
    root = str(tree[0])
    assert main(["info", root]) == 0
    assert "backend:" in capsys.readouterr().out
    assert main(["resolve", root, "a/b/../b/file"]) == 0
    assert capsys.readouterr().out.strip() == "a/b/file"
    assert main(["cat", root, "top"]) == 0
    assert main(["cat", root, "../outside/secret"]) == 3
    assert "refused" in capsys.readouterr().err
    assert main(["cat", root, "missing"]) == 1


def test_extract(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    arc = tmp_path / "a.tar"
    with tarfile.open(arc, "w") as tf:
        for name in ("ok.txt", "../evil.txt"):
            ti = tarfile.TarInfo(name)
            ti.size = 2
            tf.addfile(ti, io.BytesIO(b"hi"))
    assert main(["extract", str(arc), str(tmp_path / "out")]) == 3
    assert main(["extract", str(arc), str(tmp_path / "out2"), "--skip-unsafe"]) == 0
    out = capsys.readouterr().out
    assert "extracted 1 files" in out and "refused: ../evil.txt" in out
    assert not (tmp_path / "evil.txt").exists()
    assert main(["extract", str(arc), str(tmp_path / "out3"), "--max-bytes", "1", "--skip-unsafe"]) == 3
