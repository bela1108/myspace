import os
import tempfile
import unittest

import numpy as np

from npy_append_array import NpyAppendArray


N = 125_000
BASE = 97

ORDER_A = np.dtype([
    ("batch", "<i4"),
    ("label", "<i4"),
    ("mask", "?"),
    ("meta", [("x", "<i4"), ("y", ">i2")]),
    ("vec", "<i4", (3,)),
])

ORDER_B = np.dtype([
    ("vec", ">i4", (3,)),
    ("mask", "?"),
    ("label", ">i4"),
    ("batch", "<i8"),
    ("meta", [("y", "<i2"), ("x", "<i4")]),
])


def _reference(start, stop):
    index = np.arange(start, stop, dtype=np.int64)
    batch = index
    label = index * 7 + 3
    mask = (index % 3) == 0
    x = index + 1000
    y = (index % 30000) - 15000
    vec = np.arange(
        (stop - start) * 3, dtype=np.int64
    ).reshape(stop - start, 3) + start * 3
    return batch, label, mask, x, y, vec


def _records(dtype, start, stop):
    index = np.arange(start, stop, dtype=np.int64)
    array = np.zeros(stop - start, dtype=dtype)
    array["batch"] = index
    array["label"] = index * 7 + 3
    array["mask"] = (index % 3) == 0
    array["meta"]["x"] = index + 1000
    array["meta"]["y"] = (index % 30000) - 15000
    array["vec"] = np.arange(
        (stop - start) * 3, dtype=np.int64
    ).reshape(stop - start, 3) + start * 3
    return array


class AppendByNameTest(unittest.TestCase):
    def _check(self, file_dtype, input_dtype):
        with tempfile.TemporaryDirectory() as directory:
            filename = os.path.join(directory, "records.npy")
            np.save(filename, _records(file_dtype, 0, BASE))

            with NpyAppendArray(filename) as npaa:
                npaa.append_by_name(
                    _records(input_dtype, BASE, BASE + N), chunk_size=4096
                )

            result = np.load(filename)
            expected = _reference(0, BASE + N)

            self.assertEqual(result.dtype.names, file_dtype.names)
            self.assertEqual(result.shape, (BASE + N,))
            self.assertTrue(np.array_equal(result["batch"], expected[0]))
            self.assertTrue(np.array_equal(result["label"], expected[1]))
            self.assertTrue(np.array_equal(result["mask"], expected[2]))
            self.assertTrue(
                np.array_equal(result["meta"]["x"], expected[3])
            )
            self.assertTrue(
                np.array_equal(result["meta"]["y"], expected[4])
            )
            self.assertTrue(np.array_equal(result["vec"], expected[5]))

    def test_two_valid_field_orders(self):
        self._check(ORDER_A, ORDER_B)
        self._check(ORDER_B, ORDER_A)

    def test_invalid_narrowing_leaves_file_unchanged(self):
        with tempfile.TemporaryDirectory() as directory:
            filename = os.path.join(directory, "records.npy")
            np.save(filename, _records(ORDER_A, 0, BASE))
            with open(filename, "rb") as fp:
                before = fp.read()

            invalid = _records(ORDER_B, BASE, BASE + 5)
            invalid["batch"][-1] = 2 ** 40

            with self.assertRaises(ValueError):
                with NpyAppendArray(filename) as npaa:
                    npaa.append_by_name(invalid, chunk_size=2)

            with open(filename, "rb") as fp:
                self.assertEqual(fp.read(), before)

    def test_missing_field_leaves_file_unchanged(self):
        with tempfile.TemporaryDirectory() as directory:
            filename = os.path.join(directory, "records.npy")
            np.save(filename, _records(ORDER_A, 0, BASE))
            with open(filename, "rb") as fp:
                before = fp.read()

            incomplete = np.zeros(3, dtype=[("batch", "<i4")])
            with self.assertRaises(ValueError):
                with NpyAppendArray(filename) as npaa:
                    npaa.append_by_name(incomplete)

            with open(filename, "rb") as fp:
                self.assertEqual(fp.read(), before)

    def test_append_auto_maps_structured_arrays(self):
        with tempfile.TemporaryDirectory() as directory:
            filename = os.path.join(directory, "records.npy")
            np.save(filename, _records(ORDER_A, 0, BASE))

            with NpyAppendArray(filename) as npaa:
                npaa.append(_records(ORDER_B, BASE, BASE + 5))

            result = np.load(filename)
            self.assertEqual(result["batch"].tolist(), list(range(BASE + 5)))
            self.assertEqual(
                result["label"].tolist(),
                [(index * 7 + 3) for index in range(BASE + 5)],
            )


if __name__ == "__main__":
    unittest.main()
