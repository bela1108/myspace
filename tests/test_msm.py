import itertools
import tracemalloc
from pathlib import Path

import pytest

from dtaidistance import msm


def _reference(x, y, sm_cost=0.1):
    """Independent full-grid MSM implementation used as a test oracle."""
    def cost(value, left, right):
        if (left <= value <= right) or (left >= value >= right):
            return sm_cost
        return sm_cost + min(abs(value - left), abs(value - right))

    m = len(x)
    n = len(y)
    grid = [[0.0] * n for _ in range(m)]
    grid[0][0] = abs(x[0] - y[0])
    for i in range(1, m):
        grid[i][0] = grid[i - 1][0] + cost(x[i], x[i - 1], y[0])
    for j in range(1, n):
        grid[0][j] = grid[0][j - 1] + cost(y[j], x[0], y[j - 1])
    for i in range(1, m):
        for j in range(1, n):
            grid[i][j] = min(
                grid[i - 1][j - 1] + abs(x[i] - y[j]),
                grid[i - 1][j] + cost(x[i], x[i - 1], y[j]),
                grid[i][j - 1] + cost(y[j], x[i], y[j - 1]),
            )
    return grid[m - 1][n - 1]


def test_empty_is_undefined_and_identical_is_numeric_zero():
    assert msm.distance([], []) is None
    assert msm.distance([], [1.0, 2.0]) is None
    assert msm.distance([1.0, 2.0], []) is None
    assert msm.distance([1, 2, 3], [1, 2, 3]) == 0.0
    assert msm.distance([0.0] * 180, [0.0] * 180) == 0.0


def test_single_point_and_transposed_input():
    assert msm.distance([3.0], [7.0]) == pytest.approx(4.0)
    assert msm.distance([7.0], [3.0]) == pytest.approx(4.0)
    assert msm.distance([3.0], [7.0]) == msm.distance([7.0], [3.0])
    assert msm.distance([2.0], [2.0]) == 0.0


def test_reference_on_exhaustive_small_grids_and_costs():
    sequences = [
        list(seq)
        for length in range(1, 5)
        for seq in itertools.product((-1, 0, 1), repeat=length)
    ]
    for sm_cost in (0.0, 0.1, 0.75, 2.0):
        for x in sequences:
            for y in sequences:
                expected = _reference(x, y, sm_cost=sm_cost)
                assert msm.distance(x, y, sm_cost=sm_cost) == pytest.approx(expected)
                assert msm.distance(x, y, sm_cost=sm_cost) == \
                    msm.distance(y, x, sm_cost=sm_cost)


def test_repeated_steps_keep_their_full_length():
    long_steps = [0.0] * 180
    short_steps = [0.0] * 179
    assert msm.distance(long_steps, short_steps) == pytest.approx(0.1)
    assert msm.distance(short_steps, long_steps) == pytest.approx(0.1)
    assert msm.distance(long_steps, short_steps) != 0.0
    assert msm.distance(short_steps, short_steps) == 0.0


def test_large_length_difference_matches_reference():
    x = [float(i % 7) for i in range(401)]
    y = [3.0, 3.0, 4.0, 2.0]
    assert msm.distance(x, y) == pytest.approx(_reference(x, y))
    assert msm.distance(y, x) == pytest.approx(_reference(y, x))
    assert msm.distance(x, y) == msm.distance(y, x)


def test_regular_180_data_and_179_short_window():
    path = Path(__file__).parent / "rsrc" / "synthetic_control.data"
    rows = []
    with path.open() as fh:
        for line in fh:
            rows.append([float(value) for value in line.split()])
            if len(rows) == 2:
                break
    full_x = rows[0][:180]
    full_y = rows[1][:180]
    short_y = rows[1][:179]

    assert msm.distance(full_x, full_y) == pytest.approx(_reference(full_x, full_y))
    assert msm.distance(full_x, full_y) == msm.distance(full_y, full_x)
    assert msm.distance(full_x, short_y) == pytest.approx(_reference(full_x, short_y))
    assert msm.distance(short_y, full_x) == msm.distance(full_x, short_y)


def test_workspace_scales_with_short_side():
    x = [float(i % 5) for i in range(2000)]
    y = [1.0, 2.0, 3.0]
    tracemalloc.start()
    try:
        msm.distance(x, y)
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert peak < 64_000


if __name__ == "__main__":
    test_empty_is_undefined_and_identical_is_numeric_zero()
    test_single_point_and_transposed_input()
    test_reference_on_exhaustive_small_grids_and_costs()
    test_repeated_steps_keep_their_full_length()
    test_large_length_difference_matches_reference()
    test_regular_180_data_and_179_short_window()
    test_workspace_scales_with_short_side()
