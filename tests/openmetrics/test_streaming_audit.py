import io
import tracemalloc

import pytest

from prometheus_client.openmetrics.streaming import (
    FamilyAttribution,
    OpenMetricsStreamAuditor,
    collect_openmetrics_audit,
)
from prometheus_client.samples import Exemplar, Timestamp

TRUNCATED_TEXT = """# TYPE svc counter
# HELP svc service metric
svc_total{region="中文-路由"} 1
# TYPE hist histogram
# HELP hist latency distribution
hist_bucket{le="1",trace="a\\"b\\n"} 2 # {trace_id="abc"} 0.5 123
hist_bucket{le="+Inf"} 3 # {trace_id="café"} 4
# TYPE broken counter
# HELP broken third group
broken_total{id="x"} 7 # {trace="partial"""
TRUNCATED_BYTES = TRUNCATED_TEXT.encode("utf-8")

TAIL_SPLIT_TEXT = """# TYPE a counter
# HELP a first family
a_total 1
# TYPE b histogram
# HELP b second family
b_bucket{le="1"} 2 # {trace_id="ok"} 1
# TYPE c counter
# HELP c third family
c_total{name="中文",esc="a\\nb\\""} 9 # {trace="é\\"x"} 0.5 7"""
TAIL_SPLIT_BYTES = TAIL_SPLIT_TEXT.encode("utf-8")


def run_prefix(data, chunk_size=None):
    auditor = OpenMetricsStreamAuditor()
    sealed = []
    if chunk_size is None:
        sealed.extend(auditor.feed(data))
    else:
        for start in range(0, len(data), chunk_size):
            sealed.extend(auditor.feed(data[start : start + chunk_size]))
    summary = auditor.finish()
    return sealed, summary


def test_truncated_exemplar_preserves_previous_sealed_series():
    auditor = OpenMetricsStreamAuditor()
    sealed = auditor.feed(TRUNCATED_BYTES)
    summary = auditor.finish()

    assert [series.sample.name for series in sealed] == [
        "svc_total",
        "hist_bucket",
        "hist_bucket",
    ]
    assert summary.sealed_count == 3

    first = sealed[0]
    assert first.attribution == FamilyAttribution(
        name="svc",
        metric_type="counter",
        documentation="service metric",
    )
    assert first.sample.labels == {"region": "中文-路由"}
    assert first.start_offset == TRUNCATED_BYTES.index(b"svc_total")
    assert first.end_offset == TRUNCATED_BYTES.index(b"svc_total") + len(
        'svc_total{region="中文-路由"} 1\n'.encode("utf-8")
    )
    assert first.digest

    escaped_bucket = sealed[1]
    assert escaped_bucket.attribution.metric_type == "histogram"
    assert escaped_bucket.sample.labels["le"] == "1"
    assert escaped_bucket.sample.labels["trace"] == 'a"b\n'
    assert escaped_bucket.sample.exemplar == Exemplar(
        {"trace_id": "abc"}, 0.5, Timestamp(123, 0)
    )

    utf8_exemplar_bucket = sealed[2]
    assert utf8_exemplar_bucket.sample.labels["le"] == "+Inf"
    assert utf8_exemplar_bucket.sample.exemplar == Exemplar(
        {"trace_id": "café"}, 4.0
    )

    pending = summary.pending
    assert pending is not None
    assert pending.start_offset == TRUNCATED_BYTES.index(b"broken_total")
    assert pending.end_offset == len(TRUNCATED_BYTES)
    assert pending.error_offset == len(TRUNCATED_BYTES)
    assert pending.attribution == FamilyAttribution(
        name="broken",
        metric_type="counter",
        documentation="third group",
    )
    assert pending.reason == "incomplete_exemplar_label"
    assert b'broken_total{id="x"} 7 # {trace="partial' in pending.fragment
    assert all("broken" not in series.sample.name for series in sealed)


@pytest.mark.parametrize("chunk_size", [1, 2, 3, 7, 13, 64, 4096])
def test_every_prefix_has_chunk_independent_audit(chunk_size):
    for cut in range(len(TRUNCATED_BYTES) + 1):
        prefix = TRUNCATED_BYTES[:cut]
        one_shot_sealed, one_shot_summary = run_prefix(prefix)
        chunked_sealed, chunked_summary = run_prefix(prefix, chunk_size)

        assert chunked_sealed == one_shot_sealed
        assert chunked_summary == one_shot_summary

        if cut == 0:
            assert one_shot_summary.pending is None
        elif prefix.endswith(b"\n"):
            assert one_shot_summary.pending is None
        else:
            assert one_shot_summary.pending is not None
            assert one_shot_summary.pending.end_offset == cut


def test_utf8_escape_and_exemplar_split_positions_are_stable():
    utf8_start = TAIL_SPLIT_BYTES.index("中".encode("utf-8"))
    escape_start = TAIL_SPLIT_BYTES.index(b"\\n")
    exemplar_start = TAIL_SPLIT_BYTES.index(b"# {trace=")
    cuts = [
        utf8_start + 1,
        utf8_start + 2,
        escape_start + 1,
        exemplar_start + len(b"# {trace=") + 2,
    ]

    for cut in cuts:
        prefix = TAIL_SPLIT_BYTES[:cut]
        one_shot_sealed, one_shot_summary = run_prefix(prefix)
        byte_sealed, byte_summary = run_prefix(prefix, 1)
        small_sealed, small_summary = run_prefix(prefix, 3)

        assert byte_sealed == one_shot_sealed == small_sealed
        assert byte_summary == one_shot_summary == small_summary
        assert [series.sample.name for series in one_shot_sealed] == [
            "a_total",
            "b_bucket",
        ]
        assert [series.attribution.name for series in one_shot_sealed] == [
            "a",
            "b",
        ]
        pending = one_shot_summary.pending
        assert pending is not None
        assert pending.end_offset == cut
        assert pending.start_offset < cut
        assert pending.error_offset >= pending.start_offset
        assert pending.error_offset <= cut


def test_file_like_stream_emits_series_before_finish():
    auditor = OpenMetricsStreamAuditor()
    stream = auditor.iter_source(io.BytesIO(TRUNCATED_BYTES), chunk_size=32)

    first = next(stream)
    assert first.sample.name == "svc_total"
    remaining = list(stream)
    assert [series.sample.name for series in remaining] == [
        "hist_bucket",
        "hist_bucket",
    ]
    assert auditor.summary is not None
    assert auditor.summary.pending is not None
    assert auditor.summary.pending.reason == "incomplete_exemplar_label"


def test_collect_helper_returns_audit_without_raising_on_truncation():
    audit = collect_openmetrics_audit(TRUNCATED_BYTES, chunk_size=17)
    assert len(audit.accepted) == 3
    assert audit.summary.sealed_count == 3
    assert audit.summary.pending is not None


def test_complete_eof_stream_has_no_pending_or_diagnostics():
    source = b"# TYPE a gauge\n# HELP a help\na 1\n# EOF\n"
    audit = collect_openmetrics_audit(source)
    assert audit.summary.eof_seen is True
    assert audit.summary.pending is None
    assert audit.summary.diagnostics == ()
    assert audit.accepted[0].sample.name == "a"
    assert audit.accepted[0].sample.value == 1


def test_invalid_complete_line_does_not_discard_later_series():
    source = b'a{b=1} 1\nok_total 2\n# EOF\n'
    audit = collect_openmetrics_audit(source)
    assert [series.sample.name for series in audit.accepted] == ["ok_total"]
    assert any(
        diagnostic.code == "invalid_sample"
        for diagnostic in audit.summary.diagnostics
    )


def test_native_histogram_line_is_attributed_and_parsed():
    source = (
        "# TYPE nh histogram\n"
        "# HELP nh native histogram\n"
        "nh {count:1,sum:2.0,schema:0,zero_threshold:0.001,zero_count:0}\n"
        "# EOF\n"
    ).encode()
    audit = collect_openmetrics_audit(source)
    assert len(audit.accepted) == 1
    series = audit.accepted[0]
    assert series.attribution.name == "nh"
    assert series.sample.native_histogram is not None
    assert series.sample.native_histogram.count_value == 1


def test_fifty_thousand_short_series_keep_extra_memory_under_6_mib():
    parts = ["# TYPE load counter\n", "# HELP load fifty thousand series\n"]
    for index in range(50000):
        parts.append(f'load_total{{seq="{index:06d}"}} {index % 1000}\n')
    data = "".join(parts).encode("utf-8")
    data += b'load_pending{id="x"} 1 # {trace="abc'
    del parts

    tracemalloc.start(25)
    try:
        auditor = OpenMetricsStreamAuditor()
        count = 0
        for _ in auditor.iter_source(io.BytesIO(data), chunk_size=4096):
            count += 1
        _, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()

    assert count == 50000
    assert auditor.sealed_count == 50000
    assert auditor.summary is not None
    assert auditor.summary.pending is not None
    assert auditor.summary.pending.reason == "incomplete_exemplar_label"
    assert peak_bytes <= 6 * 1024 * 1024
