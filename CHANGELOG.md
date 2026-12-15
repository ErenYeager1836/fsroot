# Changelog

All notable changes are listed here. Versions follow [semantic versioning](https://semver.org/).

## 0.1.0 - 2026-12-15

First release.

- `fsroot.Root`: confined `open`, `open_fd`, `read_*`/`write_*` (with atomic
  writes), `stat`/`lstat`/`exists`/`is_*`, `chmod`, `utime`, `readlink`,
  `resolve`, `mkdir`/`makedirs`, `remove`, `rmdir`, `rmtree`, `rename`,
  `symlink`, `link`, `listdir`, `scandir`, `walk`, `open_root`.
- Backends: `openat2` (Linux 5.6+, kernel-enforced), `walk` (any POSIX,
  descriptor-relative resolution), `windows`.
- `fsroot.extract`: tar and zip extraction through a Root, with size, count
  and ratio limits, link policies and mode sanitising.
- `fsroot` command: `info`, `resolve`, `cat`, `extract`.
