# fsroot

[![CI](https://github.com/ErenYeager1836/fsroot/actions/workflows/ci.yml/badge.svg)](https://github.com/ErenYeager1836/fsroot/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/fsroot)](https://pypi.org/project/fsroot/)
[![Downloads](https://img.shields.io/pypi/dm/fsroot)](https://pypistats.org/packages/fsroot)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](pyproject.toml)
[![Typed](https://img.shields.io/badge/typing-mypy%20strict-blue.svg)](pyproject.toml)
[![Dependencies: 0](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](pyproject.toml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Open, write, walk and extract files under a directory without ever leaving it.**

fsroot is a Python library for code that handles paths it does not trust:
upload names, URL paths, archive members, file names picked by an LLM tool
call. A `Root` is a directory, and every path you give it stays inside it.
`..`, absolute paths and symbolic links that lead out are refused, including
links another process swaps in while the call is running.

It is the Python counterpart of Go's [`os.Root`](https://go.dev/blog/osroot)
and Rust's [`cap-std`](https://github.com/bytecodealliance/cap-std). On Linux
the kernel enforces the boundary (`openat2` with `RESOLVE_BENEATH`). Other
POSIX systems use descriptor-relative lookups, and Windows has its own
backend. It is pure Python with no dependencies, so other libraries can
depend on it.

![Demo: a real run, recorded from docs/demo/demo.sh](docs/demo.gif)

## The problem

Most projects guard paths like this:

```python
path = os.path.join(UPLOADS, name)
if not os.path.realpath(path).startswith(os.path.realpath(UPLOADS) + os.sep):
    raise PermissionError(name)
return open(path)          # a different lookup of the same string
```

That code checks a string, then asks the kernel to look the string up again.
If another process swaps a directory for a symbolic link between those two
lookups, `open()` follows the link out of the directory. In the demo above,
[`docs/demo/race.py`](docs/demo/race.py) reads the outside file through that
check **16,793 times in 1.5 seconds**. The same check-then-use design is how
`tarfile`'s extraction filters were bypassed in 2025 (CVE-2025-4138,
CVE-2025-4330, CVE-2025-4517).

fsroot makes the check part of the open itself, so there is no gap to race.

## Install

```sh
pip install fsroot
```

## Use

```python
from fsroot import Root, PathEscapeError

with Root("/srv/uploads") as root:
    root.write_text(f"{user}/{filename}", data)       # creates nothing outside
    with root.open(f"{user}/avatar.png", "rb") as f:  # like built-in open()
        ...
    root.read_text("../../etc/passwd")                # raises PathEscapeError
```

`PathEscapeError` subclasses `PermissionError`, with `errno == EXDEV`, so
code that already handles permission errors treats an escape as a refusal.

### Flask / Django / FastAPI file serving

```python
root = Root(settings.MEDIA_ROOT)     # open once, share between threads

def download(request, name):
    try:
        f = root.open(name, "rb")
    except (FileNotFoundError, IsADirectoryError, PathEscapeError):
        raise Http404
    return FileResponse(f)
```

### Extracting archives safely

```python
from fsroot.extract import extract, Limits

report = extract("upload.tar.gz", "/srv/unpacked", limits=Limits(max_total_bytes=500 << 20))
```

Every member is written through a `Root`, so no name, symbolic link, hard
link or chain of them can put a file outside the destination. The extractor
also:

* counts the bytes it actually writes against `max_total_bytes`,
  `max_file_bytes` and, for zip, `max_ratio`, so headers cannot lie about
  size (decompression bombs),
* refuses device files and FIFOs,
* strips setuid, setgid and sticky bits and group/other write,
* with the default `symlinks="inside"`, removes any link that resolves
  outside the destination, also when a later member completes the chain, so
  the extracted tree is safe for tools that do not use fsroot.

`on_unsafe="skip"` records refused members in `report.skipped` instead of
stopping.

### API

| `Root` method | Like |
| --- | --- |
| `open(path, mode, ...)`, `open_fd(path, flags, mode)` | `open()`, `os.open()` |
| `read_bytes`, `read_text`, `write_bytes`, `write_text(..., atomic=True)` | `pathlib.Path` (atomic: temp file + rename) |
| `stat`, `lstat`, `exists`, `is_file`, `is_dir`, `is_symlink` | `os.stat`, `os.path.*` |
| `mkdir(path, parents=, exist_ok=)`, `makedirs` | `os.mkdir`, `os.makedirs` |
| `remove`/`unlink`, `rmdir`, `rmtree` | `os.remove`, `os.rmdir`, `shutil.rmtree` (never follows links) |
| `rename`/`replace`, `link`, `symlink`, `readlink` | `os.replace`, `os.link`, `os.symlink`, `os.readlink` |
| `chmod`, `utime` | `os.chmod`, `os.utime` |
| `listdir`, `scandir`, `walk` | `os.listdir`, `os.scandir`, `os.walk` (links listed, not entered) |
| `resolve(path)` | the canonical path relative to the root |
| `open_root(path)` | a `Root` for a subdirectory |

Paths are `str` or `os.PathLike[str]`, relative to the root. `..` and links
are fine as long as they stay inside.

### Command line

```console
$ fsroot info                       # which backend this system uses
$ fsroot resolve /srv/www 'a/../b'  # where a path really leads, or why it escapes
$ fsroot cat /srv/www 'user/x.txt'
$ fsroot extract upload.zip out/ --max-bytes 500M --skip-unsafe
```

Exit status 3 means a path or member was refused.

## How it works

| Backend | Platform | How the boundary is enforced |
| --- | --- | --- |
| `openat2` | Linux 5.6+ | One `openat2(RESOLVE_BENEATH \| RESOLVE_NO_MAGICLINKS)` call. The kernel refuses any step that leaves the root, including a `..` racing with a rename. |
| `walk` | macOS, FreeBSD, other POSIX; Linux when seccomp blocks openat2 | One `openat(O_NOFOLLOW)` per component, from directory descriptors held open. `..` pops a descriptor and fsroot expands links itself. |
| `windows` | Windows | Component-wise reparse-point resolution, then the opened handle's real path is checked with `GetFinalPathNameByHandleW`. Device names, streams and drive paths are refused, and the root is pinned against renames. |

Every other operation runs as *(parent descriptor, final name)* with the
no-follow form of the system call (`unlinkat`, `renameat`, `fstatat(...,
AT_SYMLINK_NOFOLLOW)`), so the kernel never follows a final link past
fsroot's checks. `Root(path).backend` reports which backend is in use. The
details are in [docs/DESIGN.md](docs/DESIGN.md).

**Tested, not just claimed:**

* `tests/test_race.py` swaps directories for links in a tight loop while
  reading, writing, creating and deleting, on every backend, in CI on
  Linux, macOS, Windows and FreeBSD.
* `tests/test_differential.py` uses Hypothesis to generate paths over a tree
  of relative, absolute, looping, dangling and chained links. For each path
  it checks that the userspace resolver agrees with the Linux kernel and
  that nothing opened is ever outside the root. It found one real divergence
  during development, now fixed.
* `mypy --strict` passes for the Linux, macOS and Windows code paths.

**Limits** are listed in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).
Moving a directory *out* of the root during a call needs write access
outside the root. On Windows, namespace operations have a narrow window that
opens do not have. Existing hard links are the same file wherever they are.

### Cost

Measured with `bench/bench_open.py` (open, read 100 bytes, close; Linux
6.18, Python 3.13):

| Path depth | built-in `open()` | fsroot `openat2` | fsroot `walk` |
| --- | --- | --- | --- |
| 4 directories | 3.1 µs | 6.5 µs | 13.0 µs |
| 12 directories | 3.0 µs | 7.0 µs | 38.9 µs |

## Compared with

| | Race-free | Links inside allowed | Platforms | Full file API | Archives |
| --- | --- | --- | --- | --- | --- |
| `realpath` + `startswith` check | no | yes | all | n/a | no |
| `tarfile` `filter="data"` | no (string checks, bypassed in 2025) | yes | all | no | tar only |
| [`pathrs`](https://pypi.org/project/pathrs/) (libpathrs bindings) | yes | yes | Linux only, needs the C library | yes | no |
| **fsroot** | yes (openat2 / walk); opens on Windows | yes | Linux, macOS, BSD, Windows | yes | tar + zip, with limits |

## Stability and versioning

The public API is what `fsroot.__all__` and `fsroot.extract.__all__`
export. Releases follow semantic versioning, and breaking changes before 1.0
are listed in [CHANGELOG.md](CHANGELOG.md). Releases are built in GitHub
Actions and published to PyPI with trusted publishing
([RELEASING.md](RELEASING.md)).

## Security

Please report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

## License

Apache-2.0.
