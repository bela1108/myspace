"""Processors to control generation in steerable models."""

from .base_logits_processor import OutlinesLogitsProcessor


def apply_token_bitmask(logits, mask, out=None):
    """Apply a NumPy token bitmask without modifying the input logits."""
    from .numpy_token_bitmask import apply_token_bitmask as _apply_token_bitmask

    return _apply_token_bitmask(logits, mask, out=out)


def apply_token_bitmask_out(logits, mask, out):
    """Apply a NumPy token bitmask into a caller-provided output array."""
    from .numpy_token_bitmask import apply_token_bitmask_out as _apply_token_bitmask_out

    return _apply_token_bitmask_out(logits, mask, out)


def apply_token_bitmask_inplace(logits, mask):
    """Apply a NumPy token bitmask in place when the input is writable."""
    from .numpy_token_bitmask import (
        apply_token_bitmask_inplace as _apply_token_bitmask_inplace,
    )

    return _apply_token_bitmask_inplace(logits, mask)

__all__ = [
    "OutlinesLogitsProcessor",
    "apply_token_bitmask",
    "apply_token_bitmask_inplace",
    "apply_token_bitmask_out",
]
