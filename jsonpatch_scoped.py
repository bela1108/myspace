"""Scoped review patches for partially visible JSON documents.

This module re-exports the implementation that lives in ``jsonpatch`` so it
can also be imported as ``jsonpatch_scoped``.
"""

from jsonpatch import (ANY, ANY_ITEM, IndexRef, ItemRef, ReadPermission,
                       ReadPolicy,
                       ScopedPatch, ScopedPatchError,
                       ScopedPatchVerificationError, build_scoped_patch,
                       derive_scoped_patch, make_scoped_patch)

__all__ = [
    'ANY',
    'ANY_ITEM',
    'IndexRef',
    'ItemRef',
    'ReadPermission',
    'ReadPolicy',
    'ScopedPatch',
    'ScopedPatchError',
    'ScopedPatchVerificationError',
    'build_scoped_patch',
    'derive_scoped_patch',
    'make_scoped_patch',
]
