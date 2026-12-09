import gc
import random
import sys
import tracemalloc
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "lib"))

import yaml  # noqa: E402
from yaml.route_import import (  # noqa: E402
    RoutingStreamImporter,
    inspect_route_stream,
    iter_chunk_events,
)

ROUTE_DOC = """yes: yes-route
1: int-one
01: octal-one
1.0: float-one
"on": quoted-on
"""

EXPLICIT_DOC = """!!str yes: string-yes
!!int 01: explicit-octal
!!float 1.0: explicit-float
!!bool yes: explicit-bool
"on": quoted
"""


def _event_signature(event):
    def mark_signature(mark):
        return None if mark is None else (mark.line, mark.column, mark.index)

    return (
        type(event).__name__,
        getattr(event, "value", None),
        getattr(event, "tag", None),
        getattr(event, "implicit", None),
        getattr(event, "style", None),
        mark_signature(getattr(event, "start_mark", None)),
        mark_signature(getattr(event, "end_mark", None)),
    )


def test_special_keys_keep_each_source_identity_and_position():
    report = inspect_route_stream(ROUTE_DOC)[0]
    assert report.status == "ok"
    keys = report.keys
    assert [key.raw for key in keys] == [
        "yes",
        "1",
        "01",
        "1.0",
        "on",
    ]

    expected = [
        ("yes", True, "bool", "tag:yaml.org,2002:bool", 1, 1, 0, 1, 4, 3),
        ("1", 1, "int", "tag:yaml.org,2002:int", 2, 1, 15, 2, 2, 16),
        ("01", 1, "int", "tag:yaml.org,2002:int", 3, 1, 26, 3, 3, 28),
        ("1.0", 1.0, "float", "tag:yaml.org,2002:float", 4, 1, 40, 4, 4, 43),
        ("on", "on", "str", "tag:yaml.org,2002:str", 5, 1, 55, 5, 5, 59),
    ]
    for key, expectation in zip(keys, expected):
        raw, value, python_type, tag, sl, sc, so, el, ec, eo = expectation
        assert key.raw == raw
        assert key.value == value
        assert type(key.value) is type(value)
        assert key.python_type == python_type
        assert key.tag == tag
        assert key.start.line == sl
        assert key.start.column == sc
        assert key.start.offset == so
        assert key.end.line == el
        assert key.end.column == ec
        assert key.end.offset == eo
        assert key.construction_error is None

    assert keys[4].quoted is True
    assert keys[4].style == '"'
    assert all(key.explicit_tag is False for key in keys)
    assert [entry.value for entry in report.entries] == [
        "yes-route",
        "int-one",
        "octal-one",
        "float-one",
        "quoted-on",
    ]

    assert yaml.safe_load(ROUTE_DOC) == {
        True: "float-one",
        "on": "quoted-on",
    }


def test_quoted_and_explicit_tags_preserve_semantics():
    report = inspect_route_stream(EXPLICIT_DOC)[0]
    assert report.status == "ok"
    keys = report.keys

    assert keys[0].raw == "yes"
    assert keys[0].value == "yes"
    assert type(keys[0].value) is str
    assert keys[0].explicit_tag is True
    assert keys[0].tag == "tag:yaml.org,2002:str"

    assert keys[1].raw == "01"
    assert keys[1].value == 1
    assert type(keys[1].value) is int
    assert keys[1].explicit_tag is True

    assert keys[2].raw == "1.0"
    assert keys[2].value == 1.0
    assert type(keys[2].value) is float
    assert keys[2].explicit_tag is True

    assert keys[3].raw == "yes"
    assert keys[3].value is True
    assert keys[3].tag == "tag:yaml.org,2002:bool"

    assert keys[4].raw == "on"
    assert keys[4].value == "on"
    assert type(keys[4].value) is str
    assert keys[4].quoted is True
    assert keys[4].explicit_tag is False


CHUNK_STREAM = ROUTE_DOC + "---\nroute-name: chunk-check\n"


@pytest.mark.parametrize("chunk_size", list(range(1, 104)))
def test_every_chunk_size_has_same_events_and_marks(chunk_size):
    data = CHUNK_STREAM.encode("utf-8")
    chunks = [
        data[index : index + chunk_size] for index in range(0, len(data), chunk_size)
    ]
    chunked = [_event_signature(event) for event in iter_chunk_events(chunks)]
    whole = [_event_signature(event) for event in yaml.parse(data)]
    assert chunked == whole


def test_random_byte_chunks_have_same_events_and_marks():
    rng = random.Random(20261210)
    data = CHUNK_STREAM.encode("utf-8")
    chunks = []
    position = 0
    while position < len(data):
        size = min(rng.randint(1, 103), len(data) - position)
        chunks.append(data[position : position + size])
        position += size

    chunked = [_event_signature(event) for event in iter_chunk_events(chunks)]
    whole = [_event_signature(event) for event in yaml.parse(data)]
    assert chunked == whole


def _report_summary(reports):
    return [
        (
            report.status,
            [
                (
                    key.raw,
                    key.identity,
                    key.start.line,
                    key.start.column,
                    key.start.offset,
                    key.end.line,
                    key.end.column,
                    key.end.offset,
                )
                for key in report.keys
            ],
        )
        for report in reports
    ]


@pytest.mark.parametrize("chunk_size", [1, 2, 3, 7, 13, 31, 64, 103])
def test_push_feed_matches_whole_document_reports(chunk_size):
    data = CHUNK_STREAM.encode("utf-8")
    importer = RoutingStreamImporter()
    pushed = []
    for index in range(0, len(data), chunk_size):
        pushed.extend(importer.feed(data[index : index + chunk_size]))
    pushed.extend(importer.finish())

    baseline = inspect_route_stream(data)
    assert _report_summary(pushed) == _report_summary(baseline)


BAD_STREAM = b"""---
yes: good-yes
1: good-one
---
broken: [unclosed
---
01: good-octal
"on": good-on
---
bad: "unterminated
---
1.0: good-float
"""


def test_invalid_documents_do_not_block_neighboring_good_documents():
    reports = inspect_route_stream(BAD_STREAM)
    assert [(report.index, report.status) for report in reports] == [
        (0, "ok"),
        (1, "error"),
        (2, "ok"),
        (3, "error"),
        (4, "ok"),
    ]
    assert reports[1].error["type"] == "ParserError"
    assert reports[3].error["type"] == "ScannerError"

    good_two = reports[2]
    assert [(key.raw, key.value) for key in good_two.keys] == [
        ("01", 1),
        ("on", "on"),
    ]
    assert good_two.keys[0].start.line == 7
    assert good_two.keys[1].start.line == 8

    final = reports[4]
    assert [(key.raw, key.value, type(key.value).__name__) for key in final.keys] == [
        ("1.0", 1.0, "float"),
    ]

    importer = RoutingStreamImporter()
    pushed = []
    for byte in BAD_STREAM:
        pushed.extend(importer.feed(bytes([byte])))
    pushed.extend(importer.finish())
    assert _report_summary(pushed) == _report_summary(reports)


def _scale_document(index):
    return (
        b"---\n"
        + f"id: route-{index:04d}\n".encode("utf-8")
        + f"yes: model-yes-{index:04d}\n".encode("utf-8")
        + f"1: model-one-{index:04d}\n".encode("utf-8")
        + f"01: model-oct-{index:04d}\n".encode("utf-8")
        + f"1.0: model-float-{index:04d}\n".encode("utf-8")
        + f'"on": model-on-{index:04d}\n'.encode("utf-8")
    )


def _consume_scale_documents(count, seed):
    rng = random.Random(seed)
    importer = RoutingStreamImporter()
    report_count = 0
    key_count = 0
    error_count = 0
    checkpoints = []

    for index in range(count):
        data = _scale_document(index)
        position = 0
        while position < len(data):
            size = min(rng.randint(1, 103), len(data) - position)
            chunk = data[position : position + size]
            position += size
            for report in importer.feed(chunk):
                report_count += 1
                key_count += len(report.keys)
                if report.status != "ok":
                    error_count += 1
                if report_count % 500 == 0:
                    checkpoints.append(tracemalloc.get_traced_memory()[0])

    for report in importer.finish():
        report_count += 1
        key_count += len(report.keys)
        if report.status != "ok":
            error_count += 1

    return report_count, key_count, error_count, checkpoints


def test_3500_short_documents_have_bounded_stable_memory():
    warm_reports, warm_keys, warm_errors, _ = _consume_scale_documents(100, 130)
    assert warm_reports == 100
    assert warm_keys == 600
    assert warm_errors == 0

    gc.collect()
    tracemalloc.start(1)
    try:
        report_count, key_count, error_count, checkpoints = _consume_scale_documents(
            3500, 20261210
        )
        current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert report_count == 3500
    assert key_count == 3500 * 6
    assert error_count == 0
    assert peak < 2 * 1024 * 1024
    assert current < 256 * 1024
    assert checkpoints
    assert max(checkpoints) < 256 * 1024
    assert checkpoints[-1] <= checkpoints[0] * 4 + 64 * 1024
