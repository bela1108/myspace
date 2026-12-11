import os, tempfile, threading
from numpy.lib import format
from .format import _read_array_header, _write_array_header, write_array
from ._field_mapping import validate_field_mapping, convert_window
from io import BytesIO, SEEK_END, SEEK_SET
# would prefer numpy.multiply.reduce or numpy.ceil, but has issues on win32,
# since the default dtype is int32 there, even on 64 bit systems, see
# https://stackoverflow.com/q/36278590
from math import prod, ceil


# Conversion and validation work on bounded windows so that neither a full
# copy of the input nor a full copy of the converted output is required.
_WINDOW_BYTES = 4 * 1024 ** 2
_MAX_WINDOW_ROWS = 65536

class _HeaderInfo():
    def __init__(self, fp):
        version = format.read_magic(fp)
        shape, fortran_order, dtype = _read_array_header(fp, version)
        self.shape, self.fortran_order, self.dtype = (
            shape, fortran_order, dtype
        )

        header_size = fp.tell()
        self.header_size = header_size

        new_header = BytesIO()
        _write_array_header(new_header, {
            "shape": shape,
            "fortran_order": fortran_order,
            "descr": format.dtype_to_descr(dtype)
        })
        self.new_header = new_header.getvalue()

        fp.seek(0, SEEK_END)
        self.data_length = fp.tell() - header_size

        self.is_appendable = len(self.new_header) <= header_size

        self.needs_recovery = not (
            dtype.hasobject or
            self.data_length == prod(shape) * dtype.itemsize
        )

def is_appendable(filename):
    with open(filename, mode="rb") as fp:
        return _HeaderInfo(fp).is_appendable

def needs_recovery(filename):
    with open(filename, mode="rb") as fp:
        return _HeaderInfo(fp).needs_recovery

def ensure_appendable(filename, inplace=False):
    with open(filename, mode="rb+") as fp:
        hi = _HeaderInfo(fp)

        new_header_size = len(hi.new_header)

        if hi.is_appendable:
            return True

        new_header, header_size = hi.new_header, hi.header_size
        data_length = hi.data_length

        # Set buffer size to 16 MiB to hide the Python loop overhead, see
        # https://github.com/numpy/numpy/blob/main/numpy/lib/format.py
        buffersize = min(16 * 1024 ** 2, data_length)
        buffer_count = int(ceil(data_length / buffersize))

        if inplace:
            for i in reversed(range(buffer_count)):
                offset = i * buffersize
                fp.seek(header_size + offset, SEEK_SET)
                content = fp.read(buffersize)
                fp.seek(new_header_size + offset, SEEK_SET)
                fp.write(content)

            fp.seek(0, SEEK_SET)
            fp.write(new_header)

            return True

        dirname, basename = os.path.split(fp.name)

        fp2 = open(tempfile.NamedTemporaryFile(
            prefix=basename, dir=dirname, delete=False
        ).name, 'wb+')
        fp2.write(new_header)

        fp.seek(header_size, SEEK_SET)
        for _ in range(buffer_count):
            fp2.write(fp.read(buffersize))

    fp2.close()
    os.replace(fp2.name, fp.name)

    return True

def recover(filename, zerofill_incomplete=False):
    with open(filename, mode="rb+") as fp:
        hi = _HeaderInfo(fp)
        shape, fortran_order, dtype = hi.shape, hi.fortran_order, hi.dtype
        header_size, data_length = hi.header_size, hi.data_length

        if not hi.needs_recovery:
            return True

        if not hi.is_appendable:
            msg = "header not appendable, please call ensure_appendable first"
            raise ValueError(msg)

        append_axis_itemsize = prod(
            shape[slice(None, None, -1 if fortran_order else 1)][1:]
        ) * dtype.itemsize

        trailing_bytes = data_length % append_axis_itemsize

        if trailing_bytes != 0:
            if zerofill_incomplete is True:
                zero_bytes_to_append = append_axis_itemsize - trailing_bytes
                fp.write(b'\0'*(zero_bytes_to_append))
                data_length += zero_bytes_to_append
            else:
                fp.truncate(header_size + data_length - trailing_bytes)
                data_length -= trailing_bytes

        new_shape = list(shape)
        new_shape[-1 if fortran_order else 0] = \
            data_length // append_axis_itemsize

        fp.seek(0, SEEK_SET)
        _write_array_header(fp, {
            "shape": tuple(new_shape),
            "fortran_order": fortran_order,
            "descr": format.dtype_to_descr(dtype)
        }, header_len=header_size)

    return True

class NpyAppendArray:
    fp = None
    __lock, __is_init, __header_length = threading.Lock(), False, None

    def __init__(
        self, filename, delete_if_exists=False,
        rewrite_header_on_append=True
    ):
        self.filename = filename
        self.__rewrite_header_on_append = rewrite_header_on_append

        if os.path.exists(filename):
            if delete_if_exists:
                os.unlink(filename)
            else:
                self.__init_from_file()

    def __init_from_file(self):
        fp = open(self.filename, "rb+")
        self.fp = fp

        hi = _HeaderInfo(fp)
        self.shape, self.fortran_order, self.dtype, self.__header_length = (
            hi.shape, hi.fortran_order, hi.dtype, hi.header_size
        )
        self.__header_dirty = False

        if self.dtype.hasobject:
            raise ValueError("Object arrays cannot be appended to")

        if not hi.is_appendable:
            msg = (
                "header of {} not appendable, please call "
                "npy_append_array.ensure_appendable"
            ).format(self.filename)
            raise ValueError(msg)

        if hi.needs_recovery:
            msg = (
                "cannot append to {}: file needs recovery, please call " 
                "npy_append_array.recover"
            ).format(self.filename)
            raise ValueError(msg)

        self.__is_init = True

    def __write_array_header(self):
        fp = self.fp
        fp.seek(0, SEEK_SET)

        _write_array_header(fp, {
            "shape": self.shape,
            "fortran_order": self.fortran_order,
            "descr": format.dtype_to_descr(self.dtype)
        }, header_len = self.__header_length)

    def update_header(self):
        with self.__lock:
            self.__write_array_header()

    def __append_locked(self, arr):
        if not self.__is_init:
            with open(self.filename, 'wb') as fp:
                write_array(fp, arr)
            self.__init_from_file()
            return

        shape = self.shape
        fortran_order = self.fortran_order
        fortran_coeff = -1 if fortran_order else 1

        if shape[::fortran_coeff][1:][::fortran_coeff] != \
        arr.shape[::fortran_coeff][1:][::fortran_coeff]:
            msg = "array shapes can only differ on append axis: " \
            "0 if C order or -1 if fortran order"

            raise ValueError(msg)

        self.fp.seek(0, SEEK_END)

        arr.astype(self.dtype, copy=False).flatten(
            order='F' if self.fortran_order else 'C'
        ).tofile(self.fp)

        self.shape = (*shape[:-1], shape[-1] + arr.shape[-1]) \
            if fortran_order else (shape[0] + arr.shape[0], *shape[1:])
        self.__header_dirty = True

        if self.__rewrite_header_on_append:
            self.__write_array_header()

    def append(self, arr, by_name=None, chunk_size=None):
        """Append an array, optionally mapping structured fields by name.

        For structured arrays ``by_name=None`` (the default) maps fields by
        name using the fields already stored in the file as the target
        schema.  Set ``by_name=False`` to retain positional casting.  The
        input is fully validated in bounded windows before anything is
        written, so a rejected input does not leave a partially appended
        record behind.
        """
        with self.__lock:
            if by_name is None:
                by_name = (
                    self.__is_init
                    and getattr(getattr(arr, 'dtype', None), 'names', None)
                    is not None
                    and self.dtype.names is not None
                )
            if by_name:
                self.__append_by_name_locked(arr, chunk_size)
            else:
                self.__append_locked(arr)

    def append_by_name(self, arr, chunk_size=None):
        """Append structured data using the file's field names as schema.

        Field order in the input is irrelevant.  Nested structured fields and
        fixed-length vector fields are matched recursively by name and shape.
        Integer narrowing is accepted only when every value fits the dtype of
        the existing file field.
        """
        with self.__lock:
            self.__append_by_name_locked(arr, chunk_size)

    append_by_field_name = append_by_name
    append_mapped = append_by_name
    append_structured = append_by_name

    def __window_size(self, arr, chunk_size):
        if chunk_size is None:
            itemsize = max(int(arr.dtype.itemsize), 1)
            chunk_size = max(1, _WINDOW_BYTES // itemsize)
            return min(chunk_size, _MAX_WINDOW_ROWS)

        chunk_size = int(chunk_size)
        if chunk_size < 1:
            raise ValueError("chunk_size must be at least 1")
        return chunk_size

    def __iter_windows(self, arr, chunk_size):
        axis = -1 if self.fortran_order else 0
        length = arr.shape[axis]
        for start in range(0, length, chunk_size):
            stop = min(start + chunk_size, length)
            if axis == -1:
                yield arr[..., start:stop]
            else:
                yield arr[start:stop]

    def __check_append_shape(self, arr):
        shape = self.shape
        fortran_coeff = -1 if self.fortran_order else 1
        if arr.ndim != len(shape) or \
        shape[::fortran_coeff][1:][::fortran_coeff] != \
        arr.shape[::fortran_coeff][1:][::fortran_coeff]:
            msg = "array shapes can only differ on append axis: " \
            "0 if C order or -1 if fortran order"
            raise ValueError(msg)

    def __append_by_name_locked(self, arr, chunk_size):
        import numpy as np

        arr = np.asarray(arr)

        if not self.__is_init:
            with open(self.filename, 'wb') as fp:
                write_array(fp, arr)
            self.__init_from_file()
            return

        if self.dtype.names is None:
            if arr.dtype.names is not None:
                raise ValueError(
                    "structured input cannot be appended by field name to a "
                    "non-structured file"
                )
            self.__append_locked(arr)
            return

        validate_field_mapping(self.dtype, arr.dtype)
        self.__check_append_shape(arr)

        chunk_size = self.__window_size(arr, chunk_size)

        # Validation pass: touch no bytes in the file.  This catches missing
        # fields, out-of-range narrowing, etc. for the whole input first.
        for window in self.__iter_windows(arr, chunk_size):
            convert_window(window, self.dtype, arr.dtype)

        shape = self.shape
        new_shape = (*shape[:-1], shape[-1] + arr.shape[-1]) \
            if self.fortran_order else \
            (shape[0] + arr.shape[0], *shape[1:])

        self.fp.seek(0, SEEK_END)
        original_end = self.fp.tell()
        self.fp.seek(0, SEEK_SET)
        original_header = self.fp.read(self.__header_length)

        old_shape = self.shape
        old_header_dirty = self.__header_dirty
        order = 'F' if self.fortran_order else 'C'

        try:
            position = original_end
            for window in self.__iter_windows(arr, chunk_size):
                converted = convert_window(window, self.dtype, arr.dtype)
                flat = converted.ravel(order=order)
                self.fp.seek(position, SEEK_SET)
                flat.tofile(self.fp)
                position += flat.nbytes

            self.shape = new_shape
            self.__header_dirty = True
            if self.__rewrite_header_on_append:
                self.__write_array_header()
        except BaseException:
            # Restore both the data length and the original header.  An
            # existing archive therefore stays byte-for-byte reconcilable.
            self.shape = old_shape
            self.__header_dirty = old_header_dirty
            self.fp.seek(0, SEEK_END)
            self.fp.truncate(original_end)
            self.fp.seek(0, SEEK_SET)
            self.fp.write(original_header)
            self.fp.seek(0, SEEK_END)
            raise

    def close(self):
        with self.__lock:
            if self.__is_init:
                if not self.__rewrite_header_on_append \
                and self.__header_dirty:
                    self.__write_array_header()
                    self.__header_dirty = False

                self.fp.close()

                self.__is_init = False

    def __del__(self):
        self.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.__del__()


def append_by_name(
    filename, arr, chunk_size=None, delete_if_exists=False,
    rewrite_header_on_append=True
):
    """Append ``arr`` to ``filename``, mapping structured fields by name.

    This is a convenience wrapper around ``NpyAppendArray.append_by_name``.
    """
    with NpyAppendArray(
        filename, delete_if_exists=delete_if_exists,
        rewrite_header_on_append=rewrite_header_on_append
    ) as npaa:
        npaa.append_by_name(arr, chunk_size=chunk_size)


append_by_field_name = append_by_name
append_mapped = append_by_name
