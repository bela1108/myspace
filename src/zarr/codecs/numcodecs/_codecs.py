"""
This module provides compatibility for [numcodecs][] in Zarr version 3.

These codecs were previously defined in [numcodecs][], and have now been moved to `zarr`.

```python
import numpy as np
import zarr
import zarr.codecs.numcodecs as numcodecs

store = zarr.storage.MemoryStore()
array = zarr.create_array(
    store=store,
    shape=(1024, 1024),
    chunks=(64, 64),
    dtype="uint32",
    filters=[numcodecs.Delta(dtype="uint32")],
    compressors=[numcodecs.BZ2(level=5)],
    overwrite=True
)
array[:] = np.arange(np.prod(array.shape), dtype=array.dtype).reshape(*array.shape)
```

!!! note
    Please note that the codecs in [zarr.codecs.numcodecs][] are not part of the Zarr version
    3 specification. Using these codecs might cause interoperability issues with other Zarr
    implementations.
"""

from __future__ import annotations

import asyncio
import math
from dataclasses import dataclass, replace
from functools import cached_property
from typing import TYPE_CHECKING, Any, Self

import numpy as np

from zarr.abc.codec import ArrayArrayCodec, ArrayBytesCodec, BytesBytesCodec
from zarr.abc.metadata import Metadata
from zarr.core.buffer.cpu import as_numpy_array_wrapper
from zarr.core.common import JSON, parse_named_configuration, product
from zarr.dtype import UInt8, ZDType, parse_dtype
from zarr.registry import get_numcodec

if TYPE_CHECKING:
    from zarr.abc.numcodec import Numcodec
    from zarr.core.array_spec import ArraySpec
    from zarr.core.buffer import Buffer, NDBuffer

CODEC_PREFIX = "numcodecs."


def _quantized_reserved_codes(
    astype: np.dtype[Any],
) -> tuple[int, int | None, int, int, int]:
    """Return ``(missing, end_lo, end_hi, valid_lo, valid_hi)`` codes.

    Three codes are reserved at the ends of the integer range: one for missing values and
    one at each end for the two infinities. The reserved end for missing is the minimum for
    signed integers and the maximum for unsigned integers, because those are the codes least
    likely to collide with ordinary quantized data. ``end_lo``/``end_hi`` reserve the two
    infinity markers. Unsigned types only reserve the top end: code zero is an ordinary,
    frequently occurring quantized value and must stay available to finite data. The
    remaining codes form the interval available to finite values, so a normal value can
    never be decoded as missing merely because it rounded to the edge of the range.
    """
    info = np.iinfo(astype)
    if info.min < 0:
        return (
            int(info.min),
            int(info.min) + 1,
            int(info.max),
            int(info.min) + 2,
            int(info.max) - 1,
        )
    return int(info.max), None, int(info.max) - 1, int(info.min), int(info.max) - 2


def _expect_name_prefix(codec_name: str) -> str:
    if not codec_name.startswith(CODEC_PREFIX):
        raise ValueError(
            f"Expected name to start with '{CODEC_PREFIX}'. Got {codec_name} instead."
        )  # pragma: no cover
    return codec_name.removeprefix(CODEC_PREFIX)


def _parse_codec_configuration(data: dict[str, JSON]) -> dict[str, JSON]:
    parsed_name, parsed_configuration = parse_named_configuration(data)
    if not parsed_name.startswith(CODEC_PREFIX):
        raise ValueError(
            f"Expected name to start with '{CODEC_PREFIX}'. Got {parsed_name} instead."
        )  # pragma: no cover
    id = _expect_name_prefix(parsed_name)
    return {"id": id, **parsed_configuration}


@dataclass(frozen=True)
class _NumcodecsCodec(Metadata):
    codec_name: str
    codec_config: dict[str, JSON]

    def __init_subclass__(cls, *, codec_name: str | None = None, **kwargs: Any) -> None:
        """To be used only when creating the actual public-facing codec class."""
        super().__init_subclass__(**kwargs)
        if codec_name is not None:
            namespace = codec_name

            cls_name = f"{CODEC_PREFIX}{namespace}.{cls.__name__}"
            cls.codec_name = f"{CODEC_PREFIX}{namespace}"
            cls.__doc__ = f"""
            See [{cls_name}][] for more details and parameters.
            """

    def __init__(self, **codec_config: JSON) -> None:
        if not self.codec_name:
            raise ValueError(
                "The codec name needs to be supplied through the `codec_name` attribute."
            )  # pragma: no cover
        unprefixed_codec_name = _expect_name_prefix(self.codec_name)

        if "id" not in codec_config:
            codec_config = {"id": unprefixed_codec_name, **codec_config}
        elif codec_config["id"] != unprefixed_codec_name:
            raise ValueError(
                f"Codec id does not match {unprefixed_codec_name}. Got: {codec_config['id']}."
            )  # pragma: no cover

        object.__setattr__(self, "codec_config", codec_config)

    @cached_property
    def _codec(self) -> Numcodec:
        return get_numcodec(self.codec_config)  # type: ignore[arg-type]

    @classmethod
    def from_dict(cls, data: dict[str, JSON]) -> Self:
        codec_config = _parse_codec_configuration(data)
        return cls(**codec_config)

    def to_dict(self) -> dict[str, JSON]:
        codec_config = self.codec_config.copy()
        codec_config.pop("id", None)
        return {
            "name": self.codec_name,
            "configuration": codec_config,
        }

    def compute_encoded_size(self, input_byte_length: int, chunk_spec: ArraySpec) -> int:
        raise NotImplementedError  # pragma: no cover

    # Override __repr__ because dynamically constructed classes don't seem to work otherwise
    def __repr__(self) -> str:
        codec_config = self.codec_config.copy()
        codec_config.pop("id", None)
        return f"{self.__class__.__name__}(codec_name={self.codec_name!r}, codec_config={codec_config!r})"


class _NumcodecsBytesBytesCodec(_NumcodecsCodec, BytesBytesCodec):
    def __init__(self, **codec_config: JSON) -> None:
        super().__init__(**codec_config)

    def _decode_sync(self, chunk_data: Buffer, chunk_spec: ArraySpec) -> Buffer:
        return as_numpy_array_wrapper(self._codec.decode, chunk_data, chunk_spec.prototype)

    def _encode_sync(self, chunk_data: Buffer, chunk_spec: ArraySpec) -> Buffer:
        encoded = self._codec.encode(chunk_data.as_array_like())
        if isinstance(encoded, np.ndarray):  # Required for checksum codecs
            return chunk_spec.prototype.buffer.from_bytes(encoded.tobytes())
        return chunk_spec.prototype.buffer.from_bytes(encoded)

    async def _decode_single(self, chunk_data: Buffer, chunk_spec: ArraySpec) -> Buffer:
        return await asyncio.to_thread(self._decode_sync, chunk_data, chunk_spec)

    async def _encode_single(self, chunk_data: Buffer, chunk_spec: ArraySpec) -> Buffer:
        return await asyncio.to_thread(self._encode_sync, chunk_data, chunk_spec)


class _NumcodecsArrayArrayCodec(_NumcodecsCodec, ArrayArrayCodec):
    def __init__(self, **codec_config: JSON) -> None:
        super().__init__(**codec_config)

    def _decode_sync(self, chunk_data: NDBuffer, chunk_spec: ArraySpec) -> NDBuffer:
        chunk_ndarray = np.ascontiguousarray(chunk_data.as_ndarray_like())
        out = self._codec.decode(chunk_ndarray)
        return chunk_spec.prototype.nd_buffer.from_ndarray_like(out.reshape(chunk_spec.shape))

    def _encode_sync(self, chunk_data: NDBuffer, chunk_spec: ArraySpec) -> NDBuffer:
        # numcodecs codecs flatten with order="A", so an F-contiguous chunk
        # would be encoded in transposed element order (gh-3558)
        chunk_ndarray = np.ascontiguousarray(chunk_data.as_ndarray_like())
        out = self._codec.encode(chunk_ndarray)
        # numcodecs filters return a flattened array; reshape it to the
        # output shape so downstream codecs receive the chunk shape that
        # resolve_metadata promised them (gh-4553)
        return chunk_spec.prototype.nd_buffer.from_ndarray_like(
            out.reshape(self.resolve_metadata(chunk_spec).shape)
        )

    async def _encode_single(self, chunk_data: NDBuffer, chunk_spec: ArraySpec) -> NDBuffer:
        return await asyncio.to_thread(self._encode_sync, chunk_data, chunk_spec)

    async def _decode_single(self, chunk_data: NDBuffer, chunk_spec: ArraySpec) -> NDBuffer:
        return await asyncio.to_thread(self._decode_sync, chunk_data, chunk_spec)


class _NumcodecsArrayBytesCodec(_NumcodecsCodec, ArrayBytesCodec):
    def __init__(self, **codec_config: JSON) -> None:
        super().__init__(**codec_config)

    def _decode_sync(self, chunk_data: Buffer, chunk_spec: ArraySpec) -> NDBuffer:
        chunk_bytes = chunk_data.to_bytes()
        out = self._codec.decode(chunk_bytes)
        return chunk_spec.prototype.nd_buffer.from_ndarray_like(out.reshape(chunk_spec.shape))

    def _encode_sync(self, chunk_data: NDBuffer, chunk_spec: ArraySpec) -> Buffer:
        # numcodecs codecs flatten with order="A", so an F-contiguous chunk
        # would be encoded in transposed element order (gh-3558)
        chunk_ndarray = np.ascontiguousarray(chunk_data.as_ndarray_like())
        out = self._codec.encode(chunk_ndarray)
        return chunk_spec.prototype.buffer.from_bytes(out)

    async def _encode_single(self, chunk_data: NDBuffer, chunk_spec: ArraySpec) -> Buffer:
        return await asyncio.to_thread(self._encode_sync, chunk_data, chunk_spec)

    async def _decode_single(self, chunk_data: Buffer, chunk_spec: ArraySpec) -> NDBuffer:
        return await asyncio.to_thread(self._decode_sync, chunk_data, chunk_spec)


# bytes-to-bytes codecs
class Blosc(_NumcodecsBytesBytesCodec, codec_name="blosc"):
    pass


class LZ4(_NumcodecsBytesBytesCodec, codec_name="lz4"):
    pass


class Zstd(_NumcodecsBytesBytesCodec, codec_name="zstd"):
    pass


class Zlib(_NumcodecsBytesBytesCodec, codec_name="zlib"):
    pass


class GZip(_NumcodecsBytesBytesCodec, codec_name="gzip"):
    pass


class BZ2(_NumcodecsBytesBytesCodec, codec_name="bz2"):
    pass


class LZMA(_NumcodecsBytesBytesCodec, codec_name="lzma"):
    pass


class Shuffle(_NumcodecsBytesBytesCodec, codec_name="shuffle"):
    def evolve_from_array_spec(self, array_spec: ArraySpec) -> Shuffle:
        if self.codec_config.get("elementsize") is None:
            dtype = array_spec.dtype.to_native_dtype()
            return Shuffle(**{**self.codec_config, "elementsize": dtype.itemsize})
        return self  # pragma: no cover


# array-to-array codecs ("filters")
class Delta(_NumcodecsArrayArrayCodec, codec_name="delta"):
    def resolve_metadata(self, chunk_spec: ArraySpec) -> ArraySpec:
        if astype := self.codec_config.get("astype"):
            dtype = parse_dtype(np.dtype(astype), zarr_format=3)  # type: ignore[call-overload]
            return replace(chunk_spec, dtype=dtype)
        return chunk_spec


class BitRound(_NumcodecsArrayArrayCodec, codec_name="bitround"):
    pass


class FixedScaleOffset(_NumcodecsArrayArrayCodec, codec_name="fixedscaleoffset"):
    def _native_dtypes(self, chunk_spec: ArraySpec) -> tuple[np.dtype[Any], np.dtype[Any]]:
        """Resolve the physical and stored dtypes for this chunk.

        ``dtype`` comes from the codec configuration when present and otherwise from
        the array being encoded. ``astype`` defaults to ``dtype``, matching numcodecs.
        """
        dtype = np.dtype(self.codec_config.get("dtype", chunk_spec.dtype.to_native_dtype()))
        astype = np.dtype(self.codec_config.get("astype", dtype))
        return dtype, astype

    def _is_lossy_integer_quantization(self, chunk_spec: ArraySpec) -> bool:
        dtype, astype = self._native_dtypes(chunk_spec)
        return np.issubdtype(dtype, np.floating) and np.issubdtype(astype, np.integer)

    def _encode_quantized(
        self, arr: np.ndarray[tuple[Any, ...], np.dtype[Any]], astype: np.dtype[Any]
    ) -> np.ndarray[tuple[Any, ...], np.dtype[Any]]:
        """Quantize floats to integers without wrapping or losing non-finite values.

        ``numcodecs.FixedScaleOffset`` rounds with ``astype`` after computing
        ``(x - offset) * scale``. Two things go wrong at the edges: casting ``NaN`` to an
        integer produces ``0`` (which decodes to ``offset``), and values outside the
        integer range wrap to the opposite end. We instead reserve one code for missing
        values and clamp finite values to the remaining code interval, so an overflow is
        a representable extreme rather than a sign flip.
        """
        offset = float(self.codec_config["offset"])
        scale = float(self.codec_config["scale"])
        missing_code, end_lo, end_hi, code_lo, code_hi = _quantized_reserved_codes(astype)

        # Compute in float64 so the distance to the nearest code is not itself rounded
        # by a narrow physical dtype. This is only used for the encoding decision.
        scaled = np.asarray(arr.astype(np.float64, copy=False) - offset, dtype=np.float64)
        scaled = (scaled * scale).reshape(-1)
        quantized = np.rint(scaled)
        quantized = np.clip(quantized, code_lo, code_hi)

        # Clipping cannot move NaN, so map it explicitly to the reserved code. Infinities
        # are valid extremes with their own reserved codes; finite values beyond the code
        # interval saturate at the near end instead of wrapping across zero.
        nan_mask = np.isnan(scaled)
        posinf_mask = np.isposinf(scaled)
        neginf_mask = np.isneginf(scaled)
        quantized[nan_mask] = missing_code
        if scale >= 0:
            quantized[posinf_mask] = end_hi
            quantized[neginf_mask] = code_lo if end_lo is None else end_lo
        else:
            quantized[posinf_mask] = code_lo if end_lo is None else end_lo
            quantized[neginf_mask] = end_hi
        return quantized.reshape(arr.shape).astype(astype, copy=False)

    def _decode_quantized(
        self, arr: np.ndarray[tuple[Any, ...], np.dtype[Any]], dtype: np.dtype[Any]
    ) -> np.ndarray[tuple[Any, ...], np.dtype[Any]]:
        """Invert :meth:`_encode_quantized`, restoring missing and infinite values."""
        offset = float(self.codec_config["offset"])
        scale = float(self.codec_config["scale"])
        missing_code, end_lo, end_hi, _, _ = _quantized_reserved_codes(np.dtype(arr.dtype))

        codes = np.asarray(arr).reshape(-1)
        decoded = codes.astype(np.float64, copy=False) / scale + offset
        decoded[codes == missing_code] = np.nan
        if scale >= 0:
            decoded[codes == end_hi] = np.inf
            if end_lo is not None:
                decoded[codes == end_lo] = -np.inf
        else:
            decoded[codes == end_hi] = -np.inf
            if end_lo is not None:
                decoded[codes == end_lo] = np.inf
        return decoded.reshape(arr.shape).astype(dtype, copy=False)

    def resolve_metadata(self, chunk_spec: ArraySpec) -> ArraySpec:
        original_dtype = chunk_spec.dtype.to_native_dtype()
        physical_dtype, stored_dtype = self._native_dtypes(chunk_spec)
        is_quantized = np.issubdtype(physical_dtype, np.floating) and np.issubdtype(
            stored_dtype, np.integer
        )
        if astype_config := self.codec_config.get("astype"):
            dtype = parse_dtype(np.dtype(astype_config), zarr_format=3)  # type: ignore[call-overload]
            chunk_spec = replace(chunk_spec, dtype=dtype)
        if is_quantized and np.issubdtype(original_dtype, np.floating):
            # Downstream codecs see the stored (integer) fill value. Without this step a
            # missing shard/subchunk would be filled with the physical value ``0`` in the
            # encoded domain and decode to ``offset`` instead of ``NaN``.
            fill = np.asarray(chunk_spec.fill_value, dtype=physical_dtype)
            encoded_fill = self._encode_quantized(fill, stored_dtype)
            chunk_spec = replace(chunk_spec, fill_value=encoded_fill.reshape(()).item())
        return chunk_spec

    def _encode_sync(self, chunk_data: NDBuffer, chunk_spec: ArraySpec) -> NDBuffer:
        if not self._is_lossy_integer_quantization(chunk_spec):
            return super()._encode_sync(chunk_data, chunk_spec)

        chunk_ndarray = np.ascontiguousarray(chunk_data.as_ndarray_like())
        _, astype = self._native_dtypes(chunk_spec)
        out = self._encode_quantized(chunk_ndarray, astype)
        return chunk_spec.prototype.nd_buffer.from_ndarray_like(
            out.reshape(self.resolve_metadata(chunk_spec).shape)
        )

    def _decode_sync(self, chunk_data: NDBuffer, chunk_spec: ArraySpec) -> NDBuffer:
        if not self._is_lossy_integer_quantization(chunk_spec):
            return super()._decode_sync(chunk_data, chunk_spec)

        chunk_ndarray = np.ascontiguousarray(chunk_data.as_ndarray_like())
        dtype, _ = self._native_dtypes(chunk_spec)
        out = self._decode_quantized(chunk_ndarray, dtype)
        return chunk_spec.prototype.nd_buffer.from_ndarray_like(out.reshape(chunk_spec.shape))

    def evolve_from_array_spec(self, array_spec: ArraySpec) -> FixedScaleOffset:
        if self.codec_config.get("dtype") is None:
            dtype = array_spec.dtype.to_native_dtype()
            return FixedScaleOffset(**{**self.codec_config, "dtype": str(dtype)})
        return self


class Quantize(_NumcodecsArrayArrayCodec, codec_name="quantize"):
    def __init__(self, **codec_config: JSON) -> None:
        super().__init__(**codec_config)

    def evolve_from_array_spec(self, array_spec: ArraySpec) -> Quantize:
        if self.codec_config.get("dtype") is None:
            dtype = array_spec.dtype.to_native_dtype()
            return Quantize(**{**self.codec_config, "dtype": str(dtype)})
        return self


class PackBits(_NumcodecsArrayArrayCodec, codec_name="packbits"):
    def resolve_metadata(self, chunk_spec: ArraySpec) -> ArraySpec:
        return replace(
            chunk_spec,
            shape=(1 + math.ceil(product(chunk_spec.shape) / 8),),
            dtype=UInt8(),
        )

    # todo: remove this type: ignore when this class can be defined w.r.t.
    # a single zarr dtype API
    def validate(self, *, dtype: ZDType[Any, Any], **_kwargs: Any) -> None:
        # this is bugged and will fail
        _dtype = dtype.to_native_dtype()
        if _dtype != np.dtype("bool"):
            raise ValueError(f"Packbits filter requires bool dtype. Got {dtype}.")


class AsType(_NumcodecsArrayArrayCodec, codec_name="astype"):
    def resolve_metadata(self, chunk_spec: ArraySpec) -> ArraySpec:
        dtype = parse_dtype(np.dtype(self.codec_config["encode_dtype"]), zarr_format=3)  # type: ignore[arg-type]
        return replace(chunk_spec, dtype=dtype)

    def evolve_from_array_spec(self, array_spec: ArraySpec) -> AsType:
        if self.codec_config.get("decode_dtype") is None:
            # TODO: remove these coverage exemptions the correct way, i.e. with tests
            dtype = array_spec.dtype.to_native_dtype()  # pragma: no cover
            return AsType(**{**self.codec_config, "decode_dtype": str(dtype)})  # pragma: no cover
        return self


# bytes-to-bytes checksum codecs
class _NumcodecsChecksumCodec(_NumcodecsBytesBytesCodec):
    is_fixed_size = True

    def compute_encoded_size(self, input_byte_length: int, chunk_spec: ArraySpec) -> int:
        return input_byte_length + 4  # pragma: no cover


class CRC32(_NumcodecsChecksumCodec, codec_name="crc32"):
    pass


class CRC32C(_NumcodecsChecksumCodec, codec_name="crc32c"):
    pass


class Adler32(_NumcodecsChecksumCodec, codec_name="adler32"):
    pass


class Fletcher32(_NumcodecsChecksumCodec, codec_name="fletcher32"):
    pass


class JenkinsLookup3(_NumcodecsChecksumCodec, codec_name="jenkins_lookup3"):
    pass


# array-to-bytes codecs
class PCodec(_NumcodecsArrayBytesCodec, codec_name="pcodec"):
    pass


class ZFPY(_NumcodecsArrayBytesCodec, codec_name="zfpy"):
    pass
