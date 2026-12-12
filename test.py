import os, io, npy_append_array, threading
import numpy as np
from itertools import product
from pathlib import Path
from npy_append_array import NpyAppendArray

tmpfile = Path('./tmp/tmp.npy')
tmpfile.unlink(missing_ok=True)

tmpfile.parent.mkdir(exist_ok=True)

total_array_size = 16 * 1024**2 + 17
half_array_size = total_array_size // 2

for fortran_order in [False, True]:
    shape = (27, 11, -1) if fortran_order else (-1, 11, 27)
    order = 'F' if fortran_order else 'C'
    dtype_base = np.uint64
    arr = np.arange(total_array_size, dtype=dtype_base)
    arr = arr.reshape(shape, order=order)

    append_axis_item_count = np.multiply.reduce(arr.shape[
        slice(None, None, -1 if arr.flags.fnc else 1)
    ][1:])

    # very simple method, may break in the future and might need fixing then
    def get_array_header_bytes_from_file():
        npy_bytes = tmpfile.read_bytes()
        possible_sizes = [64, 128, 192]
        header_size = [x for x in possible_sizes if npy_bytes[x-1:x] == b'\n']

        assert(len(header_size) == 1)
        
        return npy_bytes[:header_size[0]]

    # ensure_appendable
    for inplace in [False, True]:
        # "fortran_order": True uses one byte less than "fortran_order": False
        dtype_template = np.dtype([(
            '_'*(24+(1 if fortran_order else 0)), dtype_base
        )])

        np.save(tmpfile, arr.astype(dtype=dtype_template))
        orig_header = get_array_header_bytes_from_file()
         
        with open(tmpfile, 'rb+') as fp:
            # overwrite with a non-appendable header
            space_to_remove = len(orig_header) - 127
            fp.write(orig_header.replace(
                b' ' * space_to_remove + b'\n', b'\n'
            ).replace(b'\'_', b'\'_' + b'_' * space_to_remove))

        assert not npy_append_array.is_appendable(tmpfile)

        npy_append_array.ensure_appendable(tmpfile, inplace=inplace)

        assert npy_append_array.is_appendable(tmpfile)
        assert np.all(arr == np.load(tmpfile).astype(dtype_base))

    # recover
    for zerofill_incomplete in [False, True]:
        np.save(tmpfile, arr)

        os.truncate(tmpfile, (
            tmpfile.stat().st_size + len(get_array_header_bytes_from_file())
        ) // 2)

        npy_append_array.recover(tmpfile, zerofill_incomplete)

        data_length = int((np.ceil if zerofill_incomplete else np.floor)(
            half_array_size / append_axis_item_count
        )) * append_axis_item_count

        arr2 = np.load(tmpfile).flatten(order=order)

        assert data_length == arr2.shape[0]
        assert np.all(arr2[half_array_size + 1:] == 0)
        assert np.all((
            arr.flatten(order=order)[:data_length] == arr2
        )[:half_array_size if zerofill_incomplete else data_length])

tmpfile.unlink()

# test regular append for C order and Fortran arrays
for (
    use_np_save, rewrite_header_on_append, delete_if_exists,
    is_fortran_array1, is_fortran_array2
) in product(*[[False, True]]*5):    
    dtype1 = None
    dtype2 = None
    
    order1 = 'F' if is_fortran_array1 else 'C'
    order2 = 'F' if is_fortran_array2 else 'C'
    # We need at least three shape entries, none being 1, especially to
    # test what happens if one appends a fortran to a non-fortran array
    # and vice versa.
    shape1 = (2,3,4)
    shape2 = (2,3,5) if is_fortran_array1 else (5,3,4)
    product1 = np.multiply.reduce(shape1)
    product2 = np.multiply.reduce(shape2)

    arr1 = np.arange(product1, dtype=dtype1).reshape(shape1, order=order1)
    arr2 = np.arange(
        product1, product1 + product2, dtype=dtype2
    ).reshape(shape2, order=order2)

    arr2_append_count = 10
    threads = []

    if use_np_save:
        np.save(tmpfile, arr1)

    with NpyAppendArray(
        tmpfile, delete_if_exists=delete_if_exists,
        rewrite_header_on_append=rewrite_header_on_append
    ) as npaa:
        if delete_if_exists or not use_np_save:
            npaa.append(arr1)

        def task():
            npaa.append(arr2)

        for i in range(arr2_append_count):
            thread = threading.Thread(target=task)
            threads += [thread]
            thread.start()
    
        # make sure to join threads within the "with NpyAppendArray ..."
        for thread in threads:
            thread.join()

    arr = np.load(tmpfile)
    arr_ref = np.concatenate(
        [arr1, *[arr2]*arr2_append_count],
        axis = -1 if is_fortran_array1 else 0,
        dtype = arr1.dtype
    )

    assert np.all(arr == arr_ref)

    tmpfile.unlink(missing_ok=True)

for i in range(40):
    with NpyAppendArray(tmpfile) as npaa:
        npaa.append(np.zeros((50000, 76, 3)))

tmpfile.unlink(missing_ok=True)

# A zero-width batch still carries a record count on the append axis even
# though it has no payload bytes. This must stay distinct from an empty
# (zero-record) array, and recovery must never turn stray bytes into rows.
zero_width_file = Path('./tmp/zero_width.npy')
empty_file = Path('./tmp/empty.npy')

for rewrite_header_on_append in [False, True]:
    zero_width_file.unlink(missing_ok=True)

    with NpyAppendArray(
        zero_width_file, delete_if_exists=True,
        rewrite_header_on_append=rewrite_header_on_append
    ) as npaa:
        npaa.append(np.zeros((8, 0), dtype=np.float64))
        npaa.append(np.zeros((5, 0), dtype=np.float64))

    assert np.load(zero_width_file).shape == (13, 0)
    assert not npy_append_array.needs_recovery(zero_width_file)

    with NpyAppendArray(zero_width_file) as npaa:
        assert npaa.shape == (13, 0)
        assert npaa.dtype == np.dtype(np.float64)
        npaa.append(np.zeros((3, 0), dtype=np.float64))

    reopened = np.load(zero_width_file)
    assert reopened.shape == (16, 0)
    assert reopened.size == 0

    # Zero-width arrays have no payload, so every trailing byte is unmappable.
    with open(zero_width_file, 'ab') as fp:
        fp.write(b'extra bytes without a record')

    assert npy_append_array.needs_recovery(zero_width_file)
    assert npy_append_array.recover(zero_width_file)
    assert not npy_append_array.needs_recovery(zero_width_file)

    recovered = np.load(zero_width_file)
    assert recovered.shape == (16, 0)
    with open(zero_width_file, 'rb') as fp:
        fp.seek(0, io.SEEK_END)
        assert fp.tell() == 128

    # The header, not the payload size, is the only source of the record
    # count for a zero-width array.
    with NpyAppendArray(zero_width_file) as npaa:
        assert npaa.shape == (16, 0)

    # Even the zerofill option cannot invent rows where no record width
    # exists; unmappable bytes are still discarded explicitly.
    with open(zero_width_file, 'ab') as fp:
        fp.write(b'\x00\x01\x02\x03')
    npy_append_array.recover(
        zero_width_file, zerofill_incomplete=True
    )
    assert np.load(zero_width_file).shape == (16, 0)
    assert not npy_append_array.needs_recovery(zero_width_file)

zero_width_file.unlink(missing_ok=True)

# An actual zero-record array keeps the feature width and must not be
# confused with a zero-width batch that contains records.
with NpyAppendArray(empty_file, delete_if_exists=True) as npaa:
    npaa.append(np.zeros((0, 32), dtype=np.float32))

empty = np.load(empty_file)
assert empty.shape == (0, 32)
assert not npy_append_array.needs_recovery(empty_file)

with NpyAppendArray(empty_file) as npaa:
    assert npaa.shape == (0, 32)
    npaa.append(np.zeros((11, 32), dtype=np.float32))

assert np.load(empty_file).shape == (11, 32)
empty_file.unlink(missing_ok=True)

# Rank-3 zero-width data keeps the non-append dimensions through update,
# close and reopen.
rank3_file = Path('./tmp/zero_width_rank3.npy')
with NpyAppendArray(rank3_file, delete_if_exists=True) as npaa:
    npaa.append(np.zeros((8, 0, 7), dtype=np.int16))
    npaa.append(np.zeros((2, 0, 7), dtype=np.int16))

assert np.load(rank3_file).shape == (10, 0, 7)
with NpyAppendArray(rank3_file) as npaa:
    assert npaa.shape == (10, 0, 7)
rank3_file.unlink(missing_ok=True)

# A zero-width batch cannot change the feature width of an existing file.
mismatch_file = Path('./tmp/zero_width_mismatch.npy')
with NpyAppendArray(mismatch_file, delete_if_exists=True) as npaa:
    npaa.append(np.zeros((4, 6), dtype=np.float32))

try:
    with NpyAppendArray(mismatch_file) as npaa:
        npaa.append(np.zeros((3, 0), dtype=np.float32))
except ValueError:
    pass
else:
    raise AssertionError('zero-width batch changed the feature width')

with NpyAppendArray(mismatch_file, delete_if_exists=True) as npaa:
    npaa.append(np.zeros((4, 0, 6), dtype=np.float32))

try:
    with NpyAppendArray(mismatch_file) as npaa:
        npaa.append(np.zeros((2, 5, 6), dtype=np.float32))
except ValueError:
    pass
else:
    raise AssertionError('zero-width file accepted an incompatible width')

mismatch_file.unlink(missing_ok=True)

# Fortran order grows on the last axis; C order grows on the first. Zero-
# size arrays are stored by NumPy as C-order headers, while normal-width
# Fortran data must keep its Fortran append axis.
fortran_file = Path('./tmp/fortran.npy')
fortran_arr = np.asfortranarray(
    np.arange(24, dtype=np.int64).reshape((3, 8))
)
with NpyAppendArray(fortran_file, delete_if_exists=True) as npaa:
    npaa.append(fortran_arr)
    npaa.append(fortran_arr)

fortran_loaded = np.load(fortran_file)
assert fortran_loaded.shape == (3, 16)
assert fortran_loaded.flags.f_contiguous
assert np.array_equal(
    fortran_loaded,
    np.concatenate([fortran_arr, fortran_arr], axis=-1)
)

try:
    with NpyAppendArray(fortran_file) as npaa:
        npaa.append(np.zeros((4, 0), dtype=np.int64))
except ValueError:
    pass
else:
    raise AssertionError('Fortran non-append axis was not checked')

# A zero-width batch on the Fortran growth axis is legal and changes
# nothing because the appended column count is zero.
with NpyAppendArray(fortran_file) as npaa:
    npaa.append(np.zeros((3, 0), dtype=np.int64))

assert np.load(fortran_file).shape == (3, 16)

fortran_file.unlink(missing_ok=True)

# NumPy stores zero-size arrays with a C-order header, so zero-width
# Fortran-style batches recover through the zero-width branch and keep the
# record count from the header.
fortran_zero_width = Path('./tmp/fortran_zero_width.npy')
fortran_zero_batch = np.zeros((6, 0), order='F', dtype=np.int32)
with NpyAppendArray(fortran_zero_width, delete_if_exists=True) as npaa:
    npaa.append(fortran_zero_batch)
    npaa.append(fortran_zero_batch)

assert np.load(fortran_zero_width).shape == (12, 0)
with open(fortran_zero_width, 'ab') as fp:
    fp.write(b'orphan')
npy_append_array.recover(fortran_zero_width, zerofill_incomplete=True)
assert np.load(fortran_zero_width).shape == (12, 0)
assert not npy_append_array.needs_recovery(fortran_zero_width)
fortran_zero_width.unlink(missing_ok=True)

# Regular-width recovery on a 12000x32 file must preserve the previous
# floor/ceil behavior and reconcile the header with the payload size.
regular_file = Path('./tmp/regular_recovery.npy')
rng = np.random.default_rng(0)
regular = rng.normal(size=(12000, 32)).astype(np.float64)
row_bytes = regular.shape[1] * regular.dtype.itemsize

np.save(regular_file, regular)
with open(regular_file, 'rb') as fp:
    regular_header_size = npy_append_array.npy_append_array._HeaderInfo(
        fp
    ).header_size

kept_rows = 9000
stray_bytes = 7
regular_truncated_size = (
    regular_header_size + kept_rows * row_bytes + stray_bytes
)

os.truncate(regular_file, regular_truncated_size)
assert npy_append_array.needs_recovery(regular_file)
npy_append_array.recover(regular_file, zerofill_incomplete=False)
floor_loaded = np.load(regular_file)
assert floor_loaded.shape == (kept_rows, 32)
assert np.array_equal(floor_loaded, regular[:kept_rows])
assert not npy_append_array.needs_recovery(regular_file)
assert regular_file.stat().st_size == (
    regular_header_size + kept_rows * row_bytes
)

np.save(regular_file, regular)
os.truncate(regular_file, regular_truncated_size)
npy_append_array.recover(regular_file, zerofill_incomplete=True)
ceil_loaded = np.load(regular_file)
assert ceil_loaded.shape == (kept_rows + 1, 32)
assert np.array_equal(ceil_loaded[:kept_rows], regular[:kept_rows])
assert np.all(ceil_loaded[kept_rows].flatten()[stray_bytes:] == 0)
assert not npy_append_array.needs_recovery(regular_file)
regular_file.unlink(missing_ok=True)

# Replay batches with missing features: the observation count is the number
# of rows across batch boundaries, while the training mask stays empty for
# every zero-width observation.
mask_file = Path('./tmp/mask_batches.npy')
observation_counts = []
mask_rows = []
batches = [
    np.zeros((8, 0), dtype=np.float64),
    np.zeros((0, 0), dtype=np.float64),
    np.zeros((5, 0), dtype=np.float64),
]

with NpyAppendArray(mask_file, delete_if_exists=True) as npaa:
    for batch in batches:
        npaa.append(batch)
        observation_counts.append(batch.shape[0])
        mask_rows.append(np.ones(batch.shape[0], dtype=bool))

mask_data = np.load(mask_file)
training_mask = np.zeros(mask_data.shape[0], dtype=bool)
assert mask_data.shape == (sum(observation_counts), 0)
assert mask_data.shape[0] == 13
assert training_mask.shape == (13,)
assert not training_mask.any()
assert np.concatenate(mask_rows).sum() == mask_data.shape[0]

with NpyAppendArray(mask_file) as npaa:
    npaa.append(np.zeros((4, 0), dtype=np.float64))

assert np.load(mask_file).shape == (17, 0)
mask_file.unlink(missing_ok=True)
