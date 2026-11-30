import asyncio
import hashlib
import json
import random
from collections import namedtuple
from decimal import Decimal

import pytest

import ijson


python_backend = ijson.get_backend("python")
SEED = 20261201
SAMPLE_COUNT = 16
NUMBER_VALUES = (
    Decimal("0"),
    Decimal("1"),
    Decimal("-1"),
    Decimal("12.5"),
    Decimal("-0.125"),
    Decimal("1E+2"),
    Decimal("12345678901234567890"),
)


Run = namedtuple("Run", "events boundaries error")


class CountingIter:
    def __init__(self, chunks):
        self._chunks = iter(chunks)
        self.consumed = 0

    def __iter__(self):
        return self

    def __next__(self):
        chunk = next(self._chunks)
        self.consumed += len(chunk)
        return chunk


class CountingAiter:
    def __init__(self, chunks):
        self._chunks = iter(chunks)
        self.consumed = 0

    def __aiter__(self):
        return self

    async def __anext__(self):
        try:
            chunk = next(self._chunks)
        except StopIteration:
            raise StopAsyncIteration
        self.consumed += len(chunk)
        return chunk


def collect_sync(chunks, routine="parse", **kwargs):
    counter = CountingIter(chunks)
    events = []
    boundaries = []
    try:
        for event in getattr(python_backend, routine)(ijson.from_iter(counter), **kwargs):
            events.append(event)
            boundaries.append(counter.consumed)
    except Exception as exc:
        return Run(events, boundaries, (type(exc), str(exc)))
    return Run(events, boundaries, None)


async def _collect_async(chunks, routine, kwargs):
    counter = CountingAiter(chunks)
    events = []
    boundaries = []
    try:
        async for event in getattr(python_backend, routine)(ijson.from_iter(counter), **kwargs):
            events.append(event)
            boundaries.append(counter.consumed)
    except Exception as exc:
        return Run(events, boundaries, (type(exc), str(exc)))
    return Run(events, boundaries, None)


def collect_async(chunks, routine="parse", **kwargs):
    return asyncio.run(_collect_async(chunks, routine, kwargs))


def canonical_value(value):
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, (int, float, Decimal)):
        number = Decimal(str(value)) if isinstance(value, float) else Decimal(value)
        if number == number.to_integral_value():
            return ["number", str(int(number))]
        return ["number", str(number.normalize())]
    if isinstance(value, str):
        return ["string", value]
    return ["other", repr(value)]


def canonical_event(event):
    prefix, event_type, value = event
    return [prefix, event_type, canonical_value(value)]


def digest(events):
    payload = json.dumps(
        [canonical_event(event) for event in events],
        ensure_ascii=False,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def approved_events(events):
    depth = 0
    segment = []
    approved = []
    for event in events:
        event_type = event[1]
        if event_type.startswith("start_"):
            depth += 1
        if depth >= 2 or segment:
            segment.append(event)
        if event_type.startswith("end_"):
            depth -= 1
            if depth == 1 and segment:
                approved.extend(segment)
                segment = []
    return approved


def chunks_of_size(data, size):
    return [data[i:i + size] for i in range(0, len(data), size)]


def arbitrary_chunks(data, seed):
    if len(data) < 2:
        return [data]
    rng = random.Random(seed)
    count = min(5, len(data) - 1)
    cuts = sorted(rng.sample(range(1, len(data)), count))
    edges = [0] + cuts + [len(data)]
    return [data[left:right] for left, right in zip(edges, edges[1:])]


def layouts(data, seed):
    for size in (1, 2, 3, 4, 5, 8, 13, len(data)):
        yield f"size:{size}", chunks_of_size(data, size)
    yield "seeded-cuts", arbitrary_chunks(data, seed)


def number_lexeme(value, rng):
    shift = rng.choice((-2, -1, 0, 1, 2))
    scaled = value * (Decimal(10) ** shift)
    body = format(scaled, "f")
    if rng.randrange(2) and "." not in body:
        body += ".0"
    return body + (f"e{-shift}" if shift else "")


def render_records(records, rng):
    rendered = []
    for record in records:
        fields = []
        for key, value, numeric in record:
            if numeric:
                value_json = number_lexeme(value, rng)
            else:
                value_json = json.dumps(value)
            fields.append(f"{json.dumps(key)}:{value_json}")
        rendered.append("{" + ",".join(fields) + "}")
    return ("[" + ",".join(rendered) + "]").encode("utf-8")


def make_sample(rng, sample_index):
    records = []
    for record_index in range(rng.randint(1, 3)):
        records.append([
            ("id", rng.choice((0, 1, 2, 7, 10)), True),
            ("score", rng.choice(NUMBER_VALUES), True),
            ("ratio", rng.choice(NUMBER_VALUES), True),
            ("label", f"s{sample_index}-r{record_index}", False),
        ])
    variants = [render_records(records, rng) for _ in range(3)]
    return records, variants


def assert_runs_match(sync_run, async_run, context, interval):
    common = min(len(sync_run.events), len(async_run.events))
    for index in range(common):
        if sync_run.events[index] != async_run.events[index]:
            raise AssertionError(
                f"{context}: first differing event {index}: "
                f"sync={sync_run.events[index]!r}, "
                f"async={async_run.events[index]!r}; "
                f"original sample interval={interval}, "
                f"consumed sync={sync_run.boundaries[index]}, "
                f"async={async_run.boundaries[index]}"
            )
        if sync_run.boundaries[index] != async_run.boundaries[index]:
            raise AssertionError(
                f"{context}: consumption boundary differs at event {index}: "
                f"sync={sync_run.boundaries[index]}, "
                f"async={async_run.boundaries[index]}; "
                f"original sample interval={interval}"
            )
    if sync_run.events != async_run.events or sync_run.error != async_run.error:
        raise AssertionError(
            f"{context}: first differing event {common}: "
            f"sync={sync_run.events[common:]!r} error={sync_run.error}, "
            f"async={async_run.events[common:]!r} error={async_run.error}; "
            f"original sample interval={interval}"
        )


@pytest.mark.parametrize("data", (
    b'{"a":1',
    b'[1',
    b'[1] trailing garbage',
    b'[{"a":1}]x',
))
@pytest.mark.parametrize("chunk_size", (1, 2, 3, 4, 5))
def test_async_yields_events_dispatched_before_error(data, chunk_size):
    chunks = chunks_of_size(data, chunk_size)
    sync_run = collect_sync(chunks)
    async_run = collect_async(chunks)
    assert_runs_match(
        sync_run,
        async_run,
        f"input={data!r} chunk_size={chunk_size}",
        (0, len(data)),
    )


def test_seeded_async_pull_parity_and_public_digest():
    rng = random.Random(SEED)
    offset = 0
    for sample_index in range(SAMPLE_COUNT):
        records, variants = make_sample(rng, sample_index)
        sample_public_digests = set()
        sample_approved_digests = set()
        for variant_index, data in enumerate(variants):
            parsed = json.loads(data, parse_float=Decimal)
            assert len(parsed) == len(records)

            interval = (offset, offset + len(data))
            offset += len(data) + 1

            public_digests = set()
            approved_digests = set()
            for layout_name, chunks in layouts(data, SEED + sample_index * 17 + variant_index):
                context = (
                    f"sample={sample_index} variant={variant_index} "
                    f"layout={layout_name}"
                )
                sync_run = collect_sync(chunks)
                async_run = collect_async(chunks)
                assert_runs_match(sync_run, async_run, context, interval)
                assert sync_run.error is None
                assert sync_run.boundaries[-1] == len(data)

                public_digests.add(digest(sync_run.events))
                approved_digests.add(digest(approved_events(sync_run.events)))

            assert len(public_digests) == 1, (
                f"sample={sample_index} variant={variant_index}: "
                f"layout-dependent public digest, original sample interval={interval}"
            )
            assert len(approved_digests) == 1, (
                f"sample={sample_index} variant={variant_index}: "
                f"layout-dependent approved digest, original sample interval={interval}"
            )
            sample_public_digests.update(public_digests)
            sample_approved_digests.update(approved_digests)

            cut = rng.randrange(max(1, len(data) // 3), len(data) + 1)
            truncated = data[:cut]
            for layout_name, chunks in layouts(truncated, SEED + sample_index * 31 + variant_index):
                context = (
                    f"sample={sample_index} variant={variant_index} "
                    f"truncated_cut={cut} layout={layout_name}"
                )
                sync_run = collect_sync(chunks)
                async_run = collect_async(chunks)
                assert_runs_match(sync_run, async_run, context, (0, len(truncated)))
                assert approved_events(sync_run.events) == approved_events(async_run.events)

            trailing = data + b" # trailing, undecided prefix"
            for layout_name, chunks in layouts(
                trailing, SEED + sample_index * 47 + variant_index
            ):
                context = (
                    f"sample={sample_index} variant={variant_index} "
                    f"trailing-data layout={layout_name}"
                )
                sync_run = collect_sync(chunks)
                async_run = collect_async(chunks)
                assert_runs_match(
                    sync_run,
                    async_run,
                    context,
                    (0, len(trailing)),
                )

        assert len(sample_public_digests) == 1, (
            f"sample={sample_index}: equivalent numeric representations "
            f"produced different public digests"
        )
        assert len(sample_approved_digests) == 1, (
            f"sample={sample_index}: equivalent numeric representations "
            f"produced different approved-prefix digests"
        )
