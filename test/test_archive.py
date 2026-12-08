'''
Tests for the time-anchored shard archive index (hdrh.archive).
'''
import os

import pytest

from hdrh.archive import ArchiveIndex, RECORD_SIZE, WINDOW_SECONDS
from hdrh.histogram import HdrHistogram


LOWEST = 1
HIGHEST = 3600000
SIGNIFICANT = 3


def _histogram(values):
    histogram = HdrHistogram(LOWEST, HIGHEST, SIGNIFICANT)
    for value in values:
        histogram.record_value(value)
    return histogram


def _write_shard(path, start_time_sec, intervals, anchored=True, tagged=False,
                 base_time_sec=None, omit_base_time=False):
    '''Write a shard whose interval timestamps are relative seconds.

    ``intervals`` is a list of (relative_start, relative_length, values).
    '''
    with open(path, 'w', encoding='utf-8') as handle:
        if anchored:
            handle.write('#[StartTime: %.3f (seconds since epoch)]\n'
                         % start_time_sec)
            # Default fixtures model standard relative logs: an explicit
            # BaseTime equal to StartTime. Pass omit_base_time to exercise
            # the reader's anchor deduction instead.
            if not omit_base_time:
                effective_base = (start_time_sec if base_time_sec is None
                                  else base_time_sec)
                handle.write('#[BaseTime: %.3f (seconds since epoch)]\n'
                             % effective_base)
        handle.write('"StartTimestamp","Interval_Length",'
                     '"Interval_Max","Interval_Compressed_Histogram"\n')
        for rel_start, length, values in intervals:
            histogram = _histogram(values)
            payload = histogram.encode().decode('utf-8')
            if tagged:
                handle.write('Tag=svc,%.3f,%.3f,%d,%s\n'
                                  % (rel_start, length,
                                     max(values) // 1000000, payload))
            else:
                handle.write('%.3f,%.3f,%d,%s\n'
                                  % (rel_start, length,
                                     max(values) // 1000000, payload))


@pytest.mark.log
def test_relative_seconds_with_different_anchors_are_separated(tmp_path):
    # Same relative seconds, but two different StartTime reference points.
    shard_a = str(tmp_path / 'a.hlog')
    shard_b = str(tmp_path / 'b.hlog')
    _write_shard(shard_a, 1000.0, [(0.0, 2.0, [10, 20])])
    _write_shard(shard_b, 2000.0, [(0.0, 2.0, [30, 40])])

    index = ArchiveIndex()
    index.add_shard(shard_a)
    index.add_shard(shard_b)

    assert index.record_count == 2
    first_window = index.query_window(1000.0)
    second_window = index.query_window(2000.0)
    assert first_window.sample_count == 1
    assert second_window.sample_count == 1
    # Nothing merges the two relative-0 samples into the same window.
    assert index.query_window(1000.0).total_count == 2
    assert index.query_window(2000.0).total_count == 2
    empty = index.query_window(3000.0)
    assert empty.empty is True
    assert empty.sample_count == 0
    assert empty.total_count == 0
    assert empty.percentiles == {50.0: 0, 90.0: 0, 99.0: 0}


@pytest.mark.log
def test_unanchored_shard_samples_stay_pending(tmp_path):
    anchored = str(tmp_path / 'anchored.hlog')
    unanchored = str(tmp_path / 'unanchored.hlog')
    _write_shard(anchored, 1000.0, [(0.0, 2.0, [10, 20])])
    _write_shard(unanchored, 0.0, [(0.0, 2.0, [30, 40])], anchored=False)

    index = ArchiveIndex()
    index.add_shard(anchored)
    index.add_shard(unanchored)

    assert index.record_count == 1
    assert index.pending_count == 1
    assert len(index.pending) == 1
    pending_shard = index.shards[1]
    assert pending_shard.anchored is False
    assert pending_shard.pending_count == 1
    assert pending_shard.anchored_count == 0
    # Pending samples never enter an absolute-time risk window.
    window = index.query_window(0.0)
    assert window.empty is True


@pytest.mark.log
def test_rotated_shards_are_archived_by_absolute_time(tmp_path):
    # Two rotations of one source, anchored an hour apart, sharing relative ts.
    first = str(tmp_path / 'rot-0.hlog')
    second = str(tmp_path / 'rot-1.hlog')
    _write_shard(first, 3600.0,
                 [(0.0, 2.0, [10]), (20.0, 2.0, [20])])
    _write_shard(second, 7200.0,
                 [(0.0, 2.0, [30]), (20.0, 2.0, [40])])

    index = ArchiveIndex()
    index.add_shard(first)
    index.add_shard(second)
    windows = list(index.iter_windows(3600.0, last_window_start_sec=7220.0))

    starts = [window.window_start for window in windows]
    # Every 20s slot across the whole span is emitted, including the long gap.
    assert starts[0] == 3600.0
    assert starts[-1] == 7220.0
    assert len(starts) == (7220 - 3600) // 20 + 1
    gap_windows = [window for window in windows
                   if 3660.0 <= window.window_start < 7200.0]
    # The 3660..7200 span is emitted as genuine empty windows (no borrowing).
    assert gap_windows
    assert all(window.empty for window in gap_windows)
    # Each 20s window holds exactly one interval of one rotation.
    assert windows[0].sample_count == 1
    late = {window.window_start: window.sample_count for window in windows}
    assert late[7200.0] == 1
    assert late[7220.0] == 1
    # Every populated window belongs to exactly one rotation: no window mixes
    # the 3600-anchor samples with the 7200-anchor samples.
    populated = [window for window in windows if not window.empty]
    assert len(populated) == 4
    assert all(window.window_start <= 3620.0 or window.window_start >= 7200.0
               for window in populated)


@pytest.mark.log
def test_window_endpoint_boundaries_are_half_open(tmp_path):
    shard = str(tmp_path / 'boundary.hlog')
    _write_shard(shard, 1000.0,
                 [(0.0, 1.0, [10]),   # abs 1000 -> window [1000, 1020)
                  (20.0, 1.0, [20]),  # abs 1020 -> next window
                  (39.999, 0.001, [30])])
    index = ArchiveIndex()
    index.add_shard(shard)

    first = index.query_window(1000.0)
    second = index.query_window(1020.0)
    assert first.sample_count == 1
    assert second.sample_count == 2

    # Range query: start boundary included, end boundary excluded.
    records = index.overlapping_records(1000.0, 1020.0)
    assert len(records) == 1
    records = index.overlapping_records(1020.0, 1040.0)
    assert len(records) == 2
    records = index.overlapping_records(1000.0, 1000.0)
    assert records == []


@pytest.mark.log
def test_exact_endpoint_matches_per_record_reference(tmp_path):
    shard = str(tmp_path / 'endpoint.hlog')
    _write_shard(shard, 1000.0,
                 [(20.0, 1.0, [20]), (40.0, 1.0, [40])])
    index = ArchiveIndex()
    index.add_shard(shard)

    # Interval starting exactly at the range end is excluded from this range
    # but included at its own window, identical to per-record adjudication.
    assert len(index.overlapping_records(1000.0, 1020.0)) == 0
    endpoint = index.overlapping_records(1020.0, 1020.0 + WINDOW_SECONDS)
    assert len(endpoint) == 1
    histograms = index.query_histograms(1020.0, 1040.0)
    assert len(histograms) == 1
    assert histograms[0].get_start_time_stamp() == pytest.approx(1020000.0)


@pytest.mark.log
def test_percentiles_and_counts_match_absolute_grouping(tmp_path):
    shard = str(tmp_path / 'stats.hlog')
    _write_shard(shard, 1000.0,
                 [(0.0, 2.0, [10, 20, 30, 40]),
                  (5.0, 2.0, [50, 60])])
    index = ArchiveIndex()
    index.add_shard(shard)
    window = index.query_window(1000.0, percentiles=(50.0, 90.0))

    reference = _histogram([10, 20, 30, 40, 50, 60])
    assert window.sample_count == 2
    assert window.total_count == reference.get_total_count()
    assert window.percentiles[50.0] == reference.get_value_at_percentile(50.0)
    assert window.percentiles[90.0] == reference.get_value_at_percentile(90.0)


@pytest.mark.log
def test_tagged_payloads_are_indexed_and_decoded(tmp_path):
    shard = str(tmp_path / 'tagged.hlog')
    _write_shard(shard, 1000.0, [(0.0, 2.0, [10, 20])], tagged=True)
    index = ArchiveIndex()
    index.add_shard(shard)
    histograms = index.query_histograms(1000.0, 1020.0)
    assert len(histograms) == 1
    assert histograms[0].get_tag() == 'svc'
    assert histograms[0].get_total_count() == 2


@pytest.mark.log
def test_resident_index_size_and_single_shard_scan(tmp_path, monkeypatch):
    shard_paths = []
    for shard_index in range(200):
        path = str(tmp_path / ('shard-%03d.hlog' % shard_index))
        # 20-second archives: one interval per shard, anchors spread out.
        anchor = 1000.0 + shard_index * 20.0
        _write_shard(path, anchor, [(0.0, 20.0, [shard_index + 1])])
        shard_paths.append(path)

    index = ArchiveIndex()
    for path in shard_paths:
        index.add_shard(path)
    index.build()

    assert index.record_count == 200
    assert index.resident_bytes < 2 * 1024 * 1024
    # One 64-byte record + 8-byte start entry per interval.
    assert index.resident_bytes == 200 * (RECORD_SIZE + 8)

    open_calls = []
    builtin_open = open

    def tracking_open(file, *args, **kwargs):  # pylint: disable=redefined-builtin
        open_calls.append(os.path.abspath(file))
        return builtin_open(file, *args, **kwargs)

    monkeypatch.setattr('builtins.open', tracking_open)
    # Boundary-crossing query in the middle of the 200-shard archive.
    histograms = index.query_histograms(1980.0, 2060.0)
    assert len(histograms) == 4
    touched_shards = [path for path in open_calls if path in index._shard_paths]
    assert len(touched_shards) == len(set(touched_shards))
    assert len(touched_shards) == 4


@pytest.mark.log
def test_readding_shard_is_idempotent(tmp_path):
    shard = str(tmp_path / 'once.hlog')
    _write_shard(shard, 1000.0, [(0.0, 2.0, [10])])
    index = ArchiveIndex()
    first_id = index.add_shard(shard)
    second_id = index.add_shard(os.path.abspath(shard))
    assert first_id == second_id
    assert index.record_count == 1


@pytest.mark.log
def test_relative_log_without_base_time_uses_start_time(tmp_path):
    # Mirrors the jHiccup layout: StartTime header, small relative interval
    # timestamps and no BaseTime header. The StartTime acts as the offset.
    shard = str(tmp_path / 'jhiccup-like.hlog')
    _write_shard(shard, 1441812279.474,
                 [(0.127, 1.0, [10]), (1.134, 1.0, [20])],
                 omit_base_time=True)
    index = ArchiveIndex()
    index.add_shard(shard)
    shard_info = index.shards[0]
    assert shard_info.anchored is True
    histograms = index.query_histograms(
        1441812279.474, 1441812279.474 + 20.0)
    assert len(histograms) == 2
    assert histograms[0].get_start_time_stamp() == pytest.approx(
        (1441812279.474 + 0.127) * 1000.0)


@pytest.mark.log
def test_explicit_base_time_shifts_relative_timestamps(tmp_path):
    shard = str(tmp_path / 'based.hlog')
    # StartTime and BaseTime differ: BaseTime is the authoritative offset.
    _write_shard(shard, 500.0, [(0.0, 2.0, [10]), (20.0, 2.0, [20])],
                 base_time_sec=900.0)
    index = ArchiveIndex()
    index.add_shard(shard)
    assert index.shards[0].anchor_sec == 900.0
    first = index.query_window(900.0)
    second = index.query_window(920.0)
    assert first.sample_count == 1
    assert second.sample_count == 1
    # Nothing is archived at the StartTime itself.
    assert index.query_window(500.0).empty is True
