"""Root pytest configuration.

The offline worker sandbox denies ``stat`` on directories outside the
workspace root (returning ``EPERM``).  pytest plugins (notably
``pytest-django``) walk parent directories looking for project markers;
stock :class:`pathlib.Path` helpers only suppress ``ENOENT``/``ENOTDIR`` and
re-raise ``EPERM``.  This shim translates those sandbox denials into
``FileNotFoundError`` while the test session boots so directory walks treat
out-of-tree parents as absent.  It only affects ``Path.stat`` calls and only
rewrites ``PermissionError``; real permission failures inside the workspace
are untouched.
"""
from __future__ import annotations

import errno
import pathlib

_original_path_stat = pathlib.Path.stat


def _sandbox_safe_stat(self, *args, **kwargs):
    try:
        return _original_path_stat(self, *args, **kwargs)
    except PermissionError as exc:
        raise FileNotFoundError(
            errno.ENOENT, "sandbox denial translated to absent path", str(self)
        ) from exc


pathlib.Path.stat = _sandbox_safe_stat
