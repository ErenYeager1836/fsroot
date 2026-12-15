from __future__ import annotations

import errno


class PathEscapeError(PermissionError):
    """A path, or a symbolic link met while resolving it, leads outside the root.

    It subclasses :class:`PermissionError`, so code that already handles
    permission failures treats an escape attempt as a refusal. ``errno`` is
    ``EXDEV``, the code Linux's ``openat2(RESOLVE_BENEATH)`` returns.
    """

    def __init__(self, path: str, reason: str = "path escapes from root") -> None:
        super().__init__(errno.EXDEV, reason, path)
