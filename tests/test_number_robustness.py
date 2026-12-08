"""Exact-number and out-of-range behavior across numeric configurations."""

import io
import math
from decimal import Decimal

import ijson
import pytest


LOW = '0.1234567890123456789'
HIGH = '0.1234567890123456791'
THRESHOLD = Decimal('0.1234567890123456790')


def _numbers(backend, content, **kwargs):
    events = backend.basic_parse(io.BytesIO(content), **kwargs)
    return [value for event, value in events if event == 'number']


@pytest.mark.parametrize('use_float', (False, True))
@pytest.mark.parametrize('buf_size', (1, 3, 7, 64, 64 * 1024))
def test_close_decimals_keep_their_order(backend, use_float, buf_size):
    numbers = _numbers(
        backend, ('[%s,%s]' % (LOW, HIGH)).encode(),
        use_float=use_float, buf_size=buf_size
    )
    assert len(numbers) == 2
    assert not numbers[0] > THRESHOLD
    assert numbers[1] > THRESHOLD


@pytest.mark.parametrize('use_float', (False, True))
@pytest.mark.parametrize('number', ('1e1000000000000000000',))
def test_out_of_range_number_does_not_stop_the_batch(backend, use_float, number):
    numbers = _numbers(
        backend, ('[%s,42]' % number).encode(), use_float=use_float
    )
    assert len(numbers) == 2
    assert ijson.is_pending(numbers[0])
    assert math.isnan(numbers[0])
    assert numbers[1] == 42


def test_float_overflow_does_not_stop_the_batch(backend):
    numbers = _numbers(backend, b'[1e400,42]', use_float=True)
    assert len(numbers) == 2
    assert math.isnan(numbers[0])
    assert numbers[1] == 42


def test_pending_value_can_be_compared_safely():
    assert not (ijson.PENDING > 0)
    assert not (ijson.PENDING <= 0)
