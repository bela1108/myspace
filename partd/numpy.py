""" Store arrays

We put arrays on disk as raw bytes, extending along the first dimension.
Alongside each array x we ensure the value x.dtype which stores the string
description of the array's dtype.
"""
from contextlib import suppress
from io import BytesIO
import pickle
import struct

import numpy as np
from toolz import identity, partial
from .core import Interface
from .file import File
from .utils import frame, framesplit, suffix, flatten, nested_get


def serialize_dtype(dt):
    """ Serialize dtype to bytes

    >>> serialize_dtype(np.dtype('i4'))
    b'<i4'
    >>> serialize_dtype(np.dtype('M8[us]'))
    b'<M8[us]'
    """
    return dt.str.encode()


def parse_dtype(s):
    """ Parse text as numpy dtype

    >>> parse_dtype(b'i4')
    dtype('int32')

    >>> parse_dtype(b"[('a', 'i4')]")
    dtype([('a', '<i4')])
    """
    if s.startswith(b'['):
        return np.dtype(eval(s))  # Dangerous!
    else:
        return np.dtype(s)


DTYPE_FRAMES_SUFFIX = '.dtype-frames'
DATA_FRAMES_SUFFIX = '.frames'
DEFAULT_BATCH_SIZE = 2048


def dtype_frame_key(key):
    return suffix(key, DTYPE_FRAMES_SUFFIX)


def data_frame_key(key):
    return suffix(key, DATA_FRAMES_SUFFIX)


def serialize_dtype_frame(dtype, length):
    if hasattr(dtype, 'str'):
        dtype = dtype.str
    return frame(pickle.dumps((dtype, int(length)),
                              protocol=pickle.HIGHEST_PROTOCOL))


def parse_dtype_frames(data):
    descriptors = []
    for chunk in framesplit(data):
        dtype, length = pickle.loads(chunk)
        descriptors.append((np.dtype(dtype), length))
    return descriptors


def iter_frames(data):
    for chunk in framesplit(data):
        yield chunk


def read_frame(stream):
    header = stream.read(8)
    if not header:
        return None
    if len(header) != 8:
        raise ValueError('Truncated numpy frame')
    length = struct.unpack('Q', header)[0]
    data = stream.read(length)
    if len(data) != length:
        raise ValueError('Truncated numpy frame')
    return data


class _PrefixStream:
    def __init__(self, prefix, stream):
        self.prefix = prefix
        self.stream = stream

    def read(self, size=-1):
        if size is None or size < 0:
            return self.prefix + self.stream.read()
        result = bytearray()
        while size and self.prefix:
            result.append(self.prefix[0])
            self.prefix = self.prefix[1:]
            size -= 1
        if size:
            result.extend(self.stream.read(size))
        return bytes(result)

    def close(self):
        self.stream.close()


def safe_common_dtype(dtypes):
    dtypes = list(dtypes)
    if not dtypes:
        return None
    if all(dtype == dtypes[0] for dtype in dtypes):
        return dtypes[0]
    if all(dtype.kind == dtypes[0].kind for dtype in dtypes):
        common = np.result_type(*dtypes)
        if all(np.can_cast(dtype, common, casting='safe')
               for dtype in dtypes):
            return common
    return np.dtype('O')


def append_array_chunks(data, chunk_size=DEFAULT_BATCH_SIZE):
    serialized = {}
    dtype_frames = {}
    for key, array in data.items():
        if len(array) == 0:
            continue
        chunks = []
        descriptors = []
        for start in range(0, len(array), chunk_size):
            chunk = array[start:start + chunk_size]
            chunks.append(frame(serialize(chunk)))
            descriptors.append(serialize_dtype_frame(chunk.dtype,
                                                      len(chunk)))
        serialized[data_frame_key(key)] = b''.join(chunks)
        dtype_frames[dtype_frame_key(key)] = b''.join(descriptors)
    return serialized, dtype_frames


class Numpy(Interface):
    def __init__(self, partd=None):
        if not partd or isinstance(partd, str):
            partd = File(partd)
        self.partd = partd
        Interface.__init__(self)

    def __getstate__(self):
        return {'partd': self.partd}

    def append(self, data, **kwargs):
        lock = kwargs.get('lock', True)
        options = {
            key: value for key, value in kwargs.items() if key != 'lock'
        }
        if lock:
            self.lock.acquire()
        try:
            arrays, dtype_frames = append_array_chunks(data)
            for key in data:
                if len(data[key]) == 0:
                    continue
                descriptor_key = dtype_frame_key(key)
                legacy_dtype = self.partd.get(suffix(key, '.dtype'),
                                              lock=False)
                if legacy_dtype and not self.partd.get(descriptor_key,
                                                       lock=False):
                    dtype = parse_dtype(legacy_dtype)
                    raw = self.partd.get(key, lock=False)
                    if dtype == 'O':
                        length = len(deserialize(raw, dtype))
                    else:
                        length = len(raw) // dtype.itemsize
                        if (dtype.itemsize == 0 or
                                len(raw) % dtype.itemsize):
                            raise ValueError('Invalid numpy partition')
                    if length:
                        arrays[data_frame_key(key)] = (
                            frame(raw) +
                            arrays.get(data_frame_key(key), b''))
                        dtype_frames[descriptor_key] = (
                            serialize_dtype_frame(dtype, length) +
                            dtype_frames.get(descriptor_key, b''))
            self.partd.append(arrays, lock=False, **options)
            self.partd.append(dtype_frames, lock=False, **options)
            for key, value in data.items():
                self.partd._iset(suffix(key, '.dtype'),
                                 serialize_dtype(value.dtype), lock=False)
        finally:
            if lock:
                self.lock.release()

    def _get(self, keys, dtype=None, **kwargs):
        return [self._concat_key(key, dtype=dtype, **kwargs)
                for key in keys]

    def get(self, keys, dtype=None, **kwargs):
        if isinstance(keys, list) and any(isinstance(key, list)
                                          for key in keys):
            flatkeys = list(flatten(keys))
            result = self.get(flatkeys, dtype=dtype, **kwargs)
            return nested_get(keys, dict(zip(flatkeys, result)))
        if not isinstance(keys, list):
            return self._concat_key(keys, dtype=dtype, **kwargs)
        return self._get(keys, dtype=dtype, **kwargs)

    def _read_blocks(self, key, dtype=None, lock=True):
        framed_key = data_frame_key(key)
        if lock:
            self.lock.acquire()
            try:
                yield from self._read_blocks(key, dtype=dtype, lock=False)
            finally:
                self.lock.release()
            return
        descriptor_stream = self._open_descriptor_stream(key, lock=lock)
        if descriptor_stream is None:
            legacy = self.partd._get([suffix(key, '.dtype')],
                                     lock=False)[0]
            if not legacy:
                return iter(())
            descriptors = self._legacy_descriptors(key, lock=lock)
            if descriptors:
                yield from self._read_legacy_blocks(
                    key, dtype=dtype, lock=lock)
            return
        if not hasattr(self.partd, 'open_key'):
            descriptors = self._read_descriptors(key, lock=lock)
            yield from self._read_blocks_fallback(framed_key, key,
                                                   descriptors,
                                                   dtype=dtype, lock=lock)
            return
        if not self.partd.get(framed_key, lock=False):
            if self._legacy_descriptors(key, lock=lock):
                yield from self._read_legacy_blocks(
                    key, dtype=dtype, lock=lock)
            return
        stream = self.partd.open_key(framed_key, lock=False)
        try:
            while True:
                descriptor = read_frame(descriptor_stream)
                if descriptor is None:
                    break
                block_dtype, length = pickle.loads(descriptor)
                block_dtype = np.dtype(block_dtype)
                frame_data = read_frame(stream)
                if frame_data is None:
                    raise ValueError('Missing numpy block')
                if dtype is None or block_dtype == np.dtype(dtype):
                    array = deserialize(frame_data, block_dtype, copy=True)
                    if len(array) != length:
                        raise ValueError('Invalid numpy block length')
                    yield array
            if (read_frame(descriptor_stream) is not None or
                    read_frame(stream) is not None):
                raise ValueError('Unexpected numpy block')
        finally:
            self._close_descriptor_stream(descriptor_stream, lock=lock)
            self.partd.close_key(stream, lock=False)

    def _read_blocks_fallback(self, framed_key, legacy_key, descriptors,
                              dtype=None, lock=True):
        raw = self.partd._get([framed_key], lock=False)[0]
        blocks = list(iter_frames(raw))
        if len(blocks) != len(descriptors):
            yield from self._read_legacy_blocks(legacy_key,
                                                dtype=dtype, lock=lock)
            return
        for block, (block_dtype, length) in zip(blocks, descriptors):
            if dtype is None or block_dtype == np.dtype(dtype):
                array = deserialize(block, block_dtype, copy=True)
                if len(array) != length:
                    raise ValueError('Invalid numpy block length')
                yield array

    def _read_legacy_blocks(self, key, dtype=None, lock=True):
        legacy_dtype, _ = self._legacy_descriptors(key, lock=lock)[0]
        raw = self.partd._get([key], lock=False)[0]
        if dtype is None or legacy_dtype == np.dtype(dtype):
            if legacy_dtype == 'O':
                yield deserialize(raw, legacy_dtype, copy=True)
            else:
                yield np.frombuffer(raw, legacy_dtype).copy()

    def _legacy_descriptors(self, key, lock=True):
        if self.partd._get([dtype_frame_key(key)], lock=False)[0]:
            return []
        legacy = self.partd._get([suffix(key, '.dtype')], lock=False)[0]
        if not legacy:
            return []
        dtype = parse_dtype(legacy)
        raw = self.partd._get([key], lock=False)[0]
        if dtype == 'O':
            length = len(deserialize(raw, dtype))
        else:
            length = len(raw) // dtype.itemsize
        return [(dtype, length)] if length else []

    def _open_descriptor_stream(self, key, lock=True):
        if hasattr(self.partd, 'open_key'):
            stream = self.partd.open_key(dtype_frame_key(key), lock=False)
            prefix = stream.read(1)
            if prefix:
                return _PrefixStream(prefix, stream)
            stream.close()
            return None
        raw = self.partd._get([dtype_frame_key(key)], lock=False)[0]
        if raw:
            return BytesIO(raw)
        return None

    def _close_descriptor_stream(self, stream, lock=True):
        if stream is None:
            return
        if hasattr(self.partd, 'close_key') and hasattr(stream, 'stream'):
            self.partd.close_key(stream.stream, lock=False)
        else:
            stream.close()

    def _read_descriptors(self, key, lock=True):
        descriptor_key = dtype_frame_key(key)
        raw = self.partd._get([descriptor_key], lock=False)[0]
        if raw:
            return parse_dtype_frames(raw)
        legacy = self.partd._get([suffix(key, '.dtype')], lock=False)[0]
        if not legacy:
            return []
        dtype = parse_dtype(legacy)
        if dtype == 'O':
            length = len(deserialize(
                self.partd._get([key], lock=False)[0], dtype))
        elif hasattr(self.partd, 'open_key'):
            length = 0
            stream = self.partd.open_key(key, lock=False)
            try:
                while True:
                    chunk = stream.read(1024 * 1024)
                    if not chunk:
                        break
                    length += len(chunk)
            finally:
                self.partd.close_key(stream, lock=False)
        else:
            length = len(self.partd._get([key], lock=False)[0])
        if dtype != 'O' and (dtype.itemsize == 0 or
                             length % dtype.itemsize):
            raise ValueError('Invalid numpy partition')
        logical_length = (length if dtype == 'O'
                          else length // dtype.itemsize)
        return [(dtype, logical_length)]

    def dtypes(self, key, lock=True):
        return list(dict.fromkeys(dtype for dtype, _ in
                                  self._read_descriptors(key, lock=lock)))

    def _iterget(self, key, batch_size=DEFAULT_BATCH_SIZE, dtype=None,
                 lock=True):
        pending = None
        for block in self._read_blocks(key, dtype=dtype, lock=lock):
            if batch_size is None:
                yield block
                continue
            if pending is not None:
                block = np.concatenate([pending, block])
                pending = None
            for start in range(0, len(block), batch_size):
                batch = block[start:start + batch_size]
                if len(batch) == batch_size:
                    yield batch
                else:
                    pending = batch
        if pending is not None and len(pending):
            yield pending

    def iterget(self, key, batch_size=DEFAULT_BATCH_SIZE, dtype=None,
                lock=True):
        return self._iterget(key, batch_size=batch_size, dtype=dtype,
                             lock=lock)

    def stream_get(self, key, batch_size=DEFAULT_BATCH_SIZE, dtype=None,
                   lock=True):
        return self.iterget(key, batch_size=batch_size, dtype=dtype,
                            lock=lock)

    def _concat_key(self, key, dtype=None, lock=True):
        blocks = list(self._read_blocks(key, dtype=dtype, lock=lock))
        if not blocks:
            return np.empty(0, dtype=dtype)
        if dtype is not None:
            return np.concatenate(blocks)
        common = safe_common_dtype([block.dtype for block in blocks])
        if common == np.dtype('O'):
            result = np.empty(sum(map(len, blocks)), dtype='O')
            start = 0
            for block in blocks:
                result[start:start + len(block)] = block
                start += len(block)
            return result
        return np.concatenate(blocks).astype(common, copy=False)

    def delete(self, keys, **kwargs):
        metadata_keys = []
        for key in keys:
            metadata_keys.append(suffix(key, '.dtype'))
            metadata_keys.append(dtype_frame_key(key))
            metadata_keys.append(data_frame_key(key))
        self.partd.delete(metadata_keys, **kwargs)

    def _iset(self, key, value):
        return self.partd._iset(key, value)

    def drop(self):
        return self.partd.drop()

    def __del__(self):
        if hasattr(self.partd, '__del__'):
            self.partd.__del__()

    @property
    def lock(self):
        return self.partd.lock

    def __exit__(self, *args):
        self.drop()
        self.partd.__exit__(self, *args)

try:
    from pandas import msgpack
except ImportError:
    try:
        import msgpack
    except ImportError:
        msgpack = False


def serialize(x):
    if x.dtype == 'O':
        l = x.flatten().tolist()
        payload = pickle.dumps(l, protocol=pickle.HIGHEST_PROTOCOL)
        if msgpack:
            with suppress(Exception):  # Try msgpack (faster on strings)
                payload = msgpack.packb(l, use_bin_type=True)
        return payload
    else:
        return x.tobytes()


def deserialize(bytes, dtype, copy=False):
    if dtype == 'O':
        payload = bytes
        if (len(bytes) >= 8 and
                struct.unpack('Q', bytes[:8])[0] == len(bytes) - 8):
            payload = bytes[8:]
        try:
            if msgpack:
                if msgpack.version >= (0, 5, 2):
                    unpack_kwargs = {'raw': False}
                else:
                    unpack_kwargs = {'encoding': 'utf-8'}
                blocks = [msgpack.unpackb(payload, **unpack_kwargs)]
            else:
                blocks = [pickle.loads(payload)]
        except Exception:
            blocks = [pickle.loads(chunk) for chunk in framesplit(bytes)]

        result = np.empty(sum(map(len, blocks)), dtype='O')
        i = 0
        for block in blocks:
            result[i:i + len(block)] = block
            i += len(block)
        return result
    result = np.frombuffer(bytes, dtype)
    if copy:
        result = result.copy()
    return result


compress_text = identity
decompress_text = identity
compress_bytes = lambda bytes, itemsize: bytes
decompress_bytes = identity

with suppress(ImportError):
    import blosc
    blosc.set_nthreads(1)

    compress_bytes = blosc.compress
    decompress_bytes = blosc.decompress

    compress_text = partial(blosc.compress, typesize=1)
    decompress_text = blosc.decompress

with suppress(ImportError):
    from snappy import compress as compress_text
    from snappy import decompress as decompress_text


def compress(bytes, dtype):
    if dtype == 'O':
        return compress_text(bytes)
    else:
        return compress_bytes(bytes, dtype.itemsize)


def decompress(bytes, dtype):
    if dtype == 'O':
        return decompress_text(bytes)
    else:
        return decompress_bytes(bytes)
