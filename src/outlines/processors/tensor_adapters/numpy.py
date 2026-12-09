"""Tensor adapter for the `numpy` library."""

from outlines.processors.tensor_adapters.base import TensorAdapter


class NumpyTensorAdapter(TensorAdapter):
    library_name = "numpy"

    def __init__(self):
        import numpy

        self.numpy = numpy

    def shape(self, tensor):
        return tensor.shape

    def unsqueeze(self, tensor):
        return self.numpy.expand_dims(tensor, axis=0)

    def squeeze(self, tensor):
        return self.numpy.squeeze(tensor, axis=0)

    def to_list(self, tensor):
        return tensor.tolist()

    def to_scalar(self, tensor):
        return tensor.item()

    def full_like(self, tensor, fill_value):
        return self.numpy.full_like(tensor, fill_value)

    def concatenate(self, tensors):
        return self.numpy.concatenate(tensors, axis=0)

    def get_device(self, tensor):
        return None

    def to_device(self, tensor, device):
        return tensor

    def boolean_ones_like(self, tensor):
        return self.numpy.ones_like(tensor, dtype=bool)

    def apply_mask(self, tensor, mask, value):
        return self.numpy.where(mask, value, tensor)

    def argsort_descending(self, tensor):
        return self.numpy.argsort(-tensor)

    def apply_token_bitmask(self, logits, mask, out=None):
        """Apply a token bitmask without modifying the input logits."""
        from outlines.processors.numpy_token_bitmask import (
            apply_token_bitmask as _apply_token_bitmask,
        )

        return _apply_token_bitmask(logits, mask, out=out)


def apply_token_bitmask(logits, mask, out=None):
    """Apply a token bitmask with the native NumPy kernel."""
    from outlines.processors.numpy_token_bitmask import (
        apply_token_bitmask as _apply_token_bitmask,
    )

    return _apply_token_bitmask(logits, mask, out=out)


def apply_token_bitmask_out(logits, mask, out):
    """Apply a token bitmask into a caller-provided output array."""
    return apply_token_bitmask(logits, mask, out=out)


def apply_token_bitmask_inplace(logits, mask):
    """Apply a token bitmask in place when the input is writable."""
    from outlines.processors.numpy_token_bitmask import (
        apply_token_bitmask_inplace as _apply_token_bitmask_inplace,
    )

    return _apply_token_bitmask_inplace(logits, mask)
