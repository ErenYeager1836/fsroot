"""fsroot: open, write, walk and extract files under a directory without ever
leaving it.

>>> from fsroot import Root
>>> with Root("/srv/uploads") as root:              # doctest: +SKIP
...     root.write_text("alice/notes.txt", "hi")
...     root.read_text("../../etc/passwd")          # raises PathEscapeError

A Python counterpart of Go's ``os.Root`` and Rust's ``cap-std``: confinement
is enforced by the kernel where it can be (``openat2(RESOLVE_BENEATH)`` on
Linux) and by descriptor-relative lookups elsewhere, so a symbolic link or
``..`` can never take a path outside the root, even if another process swaps
links in while the call runs.
"""

from __future__ import annotations

from ._errors import PathEscapeError
from ._root import Root, open_root

__version__ = "0.1.0"

__all__ = ["PathEscapeError", "Root", "__version__", "open_root"]
