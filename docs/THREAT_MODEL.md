# Threat model

## What fsroot protects

A program receives a **relative path it does not trust**: a URL path, an
upload's file name, an archive member, a key in a JSON document, a file name
chosen by an LLM tool call. It wants to read or write that path *inside one
directory* and nowhere else.

fsroot guarantees that every operation on a `Root` acts on a file inside the
root directory, against:

| Attack | Example | Result |
| --- | --- | --- |
| Lexical traversal (CWE-22) | `../../etc/passwd`, `a/../../x` | `PathEscapeError` |
| Absolute paths | `/etc/passwd`, `C:\Windows`, `\\server\share` | `PathEscapeError` |
| Symbolic link out of the root (CWE-59) | `uploads/x -> /etc` then `x/passwd` | `PathEscapeError` |
| Link chains | `a -> b/..`, `b -> ../..` | `PathEscapeError` |
| Dangling link used for creation | `new -> ../outside/f`, then `write("new")` | `PathEscapeError`, nothing created |
| Link swapped in while the call runs (CWE-367, TOCTOU) | another process replaces a directory with a link between check and open | `PathEscapeError` or the inside file; never the outside file |
| Deleting through links | `rmtree("dir")` where `dir/x -> /home` | the link is removed, `/home` is not touched |
| Archive slip (zip slip, tar slip) | `../x`, `/x`, link-then-file, hard link to `../x` | `ArchiveError`; nothing written outside |
| Decompression bombs | 4 GiB of zeros in a 4 MiB zip | `LimitExceeded` when the written bytes pass the limit |
| Windows name rewriting | `CON`, `nul.txt`, `file.`, `x:stream`, `C:x` | `PathEscapeError` |

`tests/test_race.py` runs the swap attack on every backend in CI;
`tests/test_differential.py` checks hundreds of generated paths over a tree
of links and asserts that the userspace resolver agrees with the Linux kernel
and that no opened file is ever outside the root.

## How strong the guarantee is, per backend

| Backend | Where | Mechanism | Race-free? |
| --- | --- | --- | --- |
| `openat2` | Linux 5.6+ | `openat2(RESOLVE_BENEATH \| RESOLVE_NO_MAGICLINKS)`; the kernel checks every step, including `..` after a concurrent rename (`EAGAIN`, retried) | Yes, enforced by the kernel |
| `walk` | macOS, FreeBSD, other POSIX; Linux when openat2 is blocked by seccomp | one `openat(O_NOFOLLOW)` per component from directory descriptors held open; links expanded by fsroot | Yes for links swapped in. See "Directories moved out" below |
| `windows` | Windows | component-wise resolution of reparse points + the opened handle's real path checked with `GetFinalPathNameByHandleW`; root pinned against rename | Opens: yes (checked after open). Namespace operations: see below |

### Known limits

* **Directories moved out of the root during a call (walk backend).** The
  walk resolver holds a descriptor for each directory it passed through. If
  another process *moves one of those directories out of the root* while
  the call runs, the call can finish inside the moved directory. That needs
  write access both inside and outside the root, which the attacker this
  library defends against does not have. Go's `os.Root` documents the same
  limit. The openat2 backend is not affected (the kernel detects it).
* **Windows namespace operations.** Windows offers no `openat`. Creating,
  renaming and deleting resolve the path, then act on it by name; a local
  attacker who swaps a directory for a junction in that window can make
  one such call land outside the root. Opening files (read and write) is
  checked after the open and fails closed. If local attackers with write
  access to the root are in your threat model on Windows, also restrict the
  root's ACLs.
* **Hard links that already exist.** A hard link inside the root to a file
  outside it is the same file; no path-based check can tell. fsroot never
  *creates* such links (`Root.link` resolves the source inside the root), and
  the archive extractor refuses hard links to members outside the root. Linux
  `fs.protected_hardlinks=1` (the default) stops unprivileged users from
  making them.
* **Bind mounts and mount points** inside the root are followed. Mounting
  needs privileges the attacker is assumed not to have.
* **Resource exhaustion** other than archive limits (a huge file inside the
  root, a directory with millions of entries) is the caller's concern.
* **What a link *says*.** `Root.symlink` stores any target string. Following
  it *through fsroot* is confined; other programs may follow it anywhere.
  The extractor's default `symlinks="inside"` removes links that resolve
  outside, for that reason.
* **Your own code.** Passing `root.path + "/" + name` to `open()` gives up
  every guarantee. Use the Root's methods, `Root.open_fd` or `Root.open_root`.

## Reporting a vulnerability

See [SECURITY.md](../SECURITY.md).
