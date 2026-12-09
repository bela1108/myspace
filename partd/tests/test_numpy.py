import pytest
np = pytest.importorskip('numpy')  # noqa

import pickle

import partd
from partd import Buffer, Dict, File
from partd.compressed import ZLib
from partd.numpy import Numpy, serialize_dtype


def test_numpy():
    dt = np.dtype([('a', 'i4'), ('b', 'i2'), ('c', 'f8')])
    with Numpy() as p:
        p.append({'a': np.array([10, 20, 30], dtype=dt['a']),
                  'b': np.array([ 1,  2,  3], dtype=dt['b']),
                  'c': np.array([.1, .2, .3], dtype=dt['c'])})
        p.append({'a': np.array([70, 80, 90], dtype=dt['a']),
                  'b': np.array([ 7,  8,  9], dtype=dt['b']),
                  'c': np.array([.7, .8, .9], dtype=dt['c'])})

        result = p.get(['a', 'c'])
        assert (result[0] == np.array([10, 20, 30, 70, 80, 90],dtype=dt['a'])).all()
        assert (result[1] == np.array([.1, .2, .3, .7, .8, .9],dtype=dt['c'])).all()

        with p.lock:  # uh oh, possible deadlock
            result = p.get(['a'], lock=False)


def test_nested():
    with Numpy() as p:
        p.append({'x': np.array([1, 2, 3]),
                 ('y', 1): np.array([4, 5, 6]),
                 ('z', 'a', 3): np.array([.1, .2, .3])})
        assert (p.get(('z', 'a', 3)) == np.array([.1, .2, .3])).all()


def test_mixed_dtypes_preserve_blocks():
    large_integer = 10**18
    integers = np.arange(11, dtype='i8') + large_integer
    floats = np.arange(11, dtype='f8') + 0.25

    with Numpy(Buffer(Dict(), File(), available_memory=1)) as p:
        p.append({'x': integers})
        p.append({'x': floats})

        result = p.get('x')
        assert result.dtype == object
        assert len(result) == 22
        assert result[:11].tolist() == integers.tolist()
        assert np.array_equal(result[11:], floats)
        assert p.dtypes('x') == [np.dtype('i8'), np.dtype('f8')]
        assert np.array_equal(p.get('x', dtype='i8'), integers)
        assert np.array_equal(p.get('x', dtype='f8'), floats)

        batches = list(p.iterget('x', batch_size=4))
        assert [len(batch) for batch in batches] == [4, 4, 4, 4, 4, 2]
        assert batches[0].dtype == np.int64
        assert batches[-1].dtype == np.float64


def test_mixed_int32_float64_logical_row_count():
    integers = np.arange(11, dtype='i4')
    floats = np.arange(11, dtype='f8') + 0.25
    with Numpy() as p:
        p.append({'x': integers})
        p.append({'x': floats})

        result = p.get('x')
        assert result.dtype == object
        assert len(result) == 22
        assert np.array_equal(p.get('x', dtype='i4'), integers)
        assert np.array_equal(p.get('x', dtype='f8'), floats)


def test_mixed_dtypes_with_compressed_backend():
    with Numpy(ZLib()) as p:
        p.append({'x': np.arange(3, dtype='i4')})
        p.append({'x': np.arange(3, 6, dtype='f8')})
        result = p.get('x')
        assert result.dtype == object
        assert result.tolist() == [0, 1, 2, 3.0, 4.0, 5.0]
        assert np.array_equal(p.get('x', dtype='f8'),
                              np.arange(3, 6, dtype='f8'))


def test_safe_common_dtype():
    with Numpy() as p:
        p.append({'x': np.arange(6, dtype='i4')})
        p.append({'x': np.arange(6, 12, dtype='i8')})

        result = p.get('x')
        assert result.dtype == np.int64
        assert np.array_equal(result, np.arange(12))


def test_float_dtypes_share_native_result():
    with Numpy() as p:
        p.append({'x': np.arange(3, dtype='f4')})
        p.append({'x': np.arange(3, 6, dtype='f8')})
        result = p.get('x')
        assert result.dtype == np.float64
        assert np.array_equal(result, np.arange(6, dtype='f8'))


def test_legacy_single_dtype_partition():
    expected = np.arange(11, dtype='i4')
    with File() as f:
        f.append({'x': expected.tobytes(),
                  'x.dtype': serialize_dtype(expected.dtype)})
        p = Numpy(f)
        result = p.get('x')
        assert result.dtype == expected.dtype
        assert np.array_equal(result, expected)
        assert [len(batch) for batch in p.iterget('x', batch_size=4)] == [
            4, 4, 3
        ]


def test_legacy_object_partition():
    expected = np.array(['a', 'bb', 'ccc'], dtype='O')
    with File() as f:
        f.append({'x': partd.numpy.serialize(expected),
                  'x.dtype': serialize_dtype(expected.dtype)})
        assert np.array_equal(Numpy(f).get('x'), expected)


def test_append_to_legacy_single_dtype_partition():
    with File() as f:
        old = np.arange(3, dtype='i4')
        f.append({'x': old.tobytes(),
                  'x.dtype': serialize_dtype(old.dtype)})
        p = Numpy(f)
        p.append({'x': np.arange(3, 6, dtype='i8')})

        result = p.get('x')
        assert result.dtype == np.int64
        assert np.array_equal(result, np.arange(6))
        assert p.dtypes('x') == [np.dtype('i4'), np.dtype('i8')]


def test_append_to_legacy_object_partition():
    old = np.array(['a', 'bb'], dtype='O')
    with File() as f:
        f.append({'x': partd.numpy.serialize(old),
                  'x.dtype': serialize_dtype(old.dtype)})
        p = Numpy(f)
        p.append({'x': np.array(['ccc'], dtype='O')})
        assert np.array_equal(p.get('x'),
                              np.array(['a', 'bb', 'ccc'], dtype='O'))


def test_iterget_does_not_load_all_rows():
    n = 2048 * 4
    with Numpy(Buffer(Dict(), File(), available_memory=1)) as p:
        p.append({'x': np.arange(n, dtype='i8')})
        batches = p.iterget('x', batch_size=2048)
        first = next(batches)
        assert first.shape == (2048,)
        assert first.nbytes < 512 * 1024


def test_delete_removes_numpy_metadata():
    with Numpy(Dict()) as p:
        p.append({'x': np.arange(3, dtype='i4')})
        p.delete(['x'])
        assert p.get('x').shape == (0,)
        assert p.partd.data == {}


def test_serialization():
    with Numpy() as p:
        p.append({'x': np.array([1, 2, 3])})
        q = pickle.loads(pickle.dumps(p))
        assert (q.get('x') == [1, 2, 3]).all()


array_of_lists = np.empty(3, dtype='O')
array_of_lists[:] = [[1, 2], [3, 4], [5, 6]]


@pytest.mark.parametrize('x', [np.array(['Alice', 'Bob', 'Charlie'], dtype='O'),
                               array_of_lists])
def test_object_dtype(x):
    with Numpy() as p:
        p.append({'x': x})
        p.append({'x': x})
        assert isinstance(p.get('x'), np.ndarray)
        assert (p.get('x') == np.concatenate([x, x])).all()


def test_datetime_types():
    x = np.array(['2014-01-01T12:00:00'], dtype='M8[us]')
    y = np.array(['2014-01-01T12:00:00'], dtype='M8[s]')
    with Numpy() as p:
        p.append({'x': x, 'y': y})
        assert p.get('x').dtype == x.dtype
        assert p.get('y').dtype == y.dtype


def test_non_utf8_bytes():
    a = np.array([b'\xc3\x28', b'\xa0\xa1', b'\xe2\x28\xa1', b'\xe2\x82\x28',
                  b'\xf0\x28\x8c\xbc'], dtype='O')
    s = partd.numpy.serialize(a)
    assert (partd.numpy.deserialize(s, 'O') == a).all()
