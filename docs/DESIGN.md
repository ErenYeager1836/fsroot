# Design

## Why a library

Python's standard library has every primitive needed for confined file
access (`dir_fd=` on `os.open`, `os.stat`, `os.mkdir`, `os.rename`,
`os.readlink`, `os.scandir(fd)`), but no object that uses them to keep a path
inside a directory. Code that wants that today writes:

```python
path = os.path.join(base, user_path)
if not os.path.realpath(path).startswith(os.path.realpath(base) + os.sep):
    raise PermissionError
open(path)
```

That is a check of a *string*, followed by a second, independent lookup of
the same string by the kernel. Anything that changes the file system in
between (a link swapped in by another process) wins; `docs/demo/race.py`
leaks the outside file thousands of times a second with it. The same design
in `tarfile`'s extraction filters was bypassed in 2025 (CVE-2025-4138,
CVE-2025-4330, CVE-2025-4517).

Go added `os.Root` in Go 1.24 for this; Rust has `cap-std`; C has
`libpathrs` (Linux only, with Python bindings as `pathrs`). fsroot is the
pure-Python, cross-platform equivalent with no native code and no
dependencies, so it can sit under other libraries.

## Model

A `Root` is an open directory descriptor. Paths given to it are relative.
Resolution follows POSIX semantics (physical `..`, links expanded where they
are met) with one extra rule: **no step may leave the root**. An absolute
path, a `..` at the root, or a link whose expansion does either, raises
`PathEscapeError` (a `PermissionError` with `errno == EXDEV`). These are the
semantics of Linux `RESOLVE_BENEATH` and of Go's `os.Root`; they differ from
`chroot`/`RESOLVE_IN_ROOT`, which would silently clamp `..` at the root and
reinterpret absolute links. Failing loudly is the safer default for a
library: a path that tries to leave is an attack or a bug and should be seen.

## Resolution

Every operation reduces to *(parent directory descriptor, final name)* and
then calls the `*at` system call with no-follow semantics on that name:

```
locate(path, follow):
    dirs, name = split_last(path)          # "a/b/c" -> (["a","b"], "c")
    pfd = parent(dirs)                     # confined; see backends
    if follow and name is a symlink:       # lstat via dir_fd
        path = dirs + readlink(name)       # absolute target -> escape
        repeat (at most 40 links)
    return pfd, name
```

Because the final call is `openat(pfd, name, O_NOFOLLOW)`, `fstatat(...,
AT_SYMLINK_NOFOLLOW)`, `unlinkat`, `renameat`, `linkat(0)` and so on, a link
swapped in for `name` after `locate` looked is never followed by the kernel:
the call fails with `ELOOP` (open retries the resolution) or acts on the link
itself.

### `parent()` with openat2 (Linux 5.6+)

One syscall: `openat2(root_fd, "a/b", O_PATH|O_DIRECTORY,
RESOLVE_BENEATH|RESOLVE_NO_MAGICLINKS)`. Plain opens skip `locate` entirely
and pass the whole path to `openat2`. The kernel returns `EXDEV` for an
escape and `EAGAIN` if a rename raced with a `..` step; fsroot retries
`EAGAIN`. Availability is probed once per Root: kernels before 5.6 return
`ENOSYS`, and some container seccomp profiles return `EPERM`; both fall back
to `walk`.

### `parent()` by walking (all POSIX)

```
stack = [dup(root_fd)]
for part in components:
    "" or "."  -> skip
    ".."       -> if len(stack) == 1: escape; else close(stack.pop())
    name       -> fd = openat(stack[-1], name, O_PATH|O_DIRECTORY|O_NOFOLLOW)
                  if that fails with ELOOP/EMLINK/ENOTDIR and readlinkat
                  succeeds: splice the link's components in place of name
                  else push fd
```

`..` pops a descriptor instead of looking up `..` by name, so it always means
"the directory this walk came through", which is also what keeps it from
being redirected. `O_PATH` (Linux, FreeBSD 14) lets the walk pass through
directories without read permission. Different kernels report "final
component is a link under `O_NOFOLLOW`" as `ELOOP` (Linux, macOS), `EMLINK`
(FreeBSD) or `EFTYPE` (NetBSD); all are handled.

### Differential testing

`tests/test_differential.py` generates paths from a vocabulary of real
directories, `..`, `.`, empty components and links (relative, absolute,
looping, dangling, self, pointing up and out) and opens each one through both
resolvers. Successful opens must reach the same inode, every escape seen by
one must be an error in the other, and no opened inode may lie outside the
root. This found one divergence during development (`"file/."` succeeded in
the walker and is `ENOTDIR` in the kernel), now fixed.

## Operations that need care

* **chmod with no-follow on Linux.** Linux has no `lchmod`; fsroot opens the
  name with `O_PATH|O_NOFOLLOW`, checks it is not a link, and changes the mode
  through `/proc/self/fd/N` (what `fchmodat2` and libpathrs do).
* **rmtree.** Descriptor-based: each directory is opened with
  `O_NOFOLLOW|O_DIRECTORY` from its parent's descriptor and emptied with
  `unlinkat`. An entry swapped for a link is unlinked, never entered.
* **Atomic writes.** The final link (if any) is resolved first, the temporary
  file is created with `O_EXCL|O_NOFOLLOW` in the target's directory, synced,
  and renamed over the target with `renameat`.
* **Trailing slashes.** `"f/"` and `"f/."` must name directories, as in the
  kernel. Namespace operations (`mkdir("d/")`, `rename("d/", ...)`) strip
  trailing slashes first, as POSIX tools do.

## Windows

Windows has no `openat` and CPython does not expose `NtCreateFile`'s
`RootDirectory`. The backend refuses the names Windows rewrites (devices,
streams, drive-relative paths, trailing dots and spaces), resolves reparse
points one component at a time, and after every open reads back the handle's
real path with `GetFinalPathNameByHandleW`; an outside file is closed and
refused. The root directory is opened without `FILE_SHARE_DELETE` for the
Root's lifetime so it cannot be moved. The remaining window for namespace
operations is in THREAT_MODEL.md.

## API stability

The public API is what `fsroot.__all__` and `fsroot.extract.__all__` export.
It follows semantic versioning from 1.0; until then, minor versions may
change it and the CHANGELOG says how. Backend names, error types and errno
values are part of the API.
