"""Tests for the reviewed publication protocol."""

import multiprocessing as mp
import shutil
import tempfile

import pytest

import diskcache as dc


@pytest.fixture
def published():
    with dc.PublishedCache(dc.FanoutCache(shards=4)) as published:
        yield published
    shutil.rmtree(published.directory, ignore_errors=True)


def test_pending_value_is_not_readable(published):
    record = published.write_pending('report', {'total': 1})

    assert record['status'] == dc.PENDING
    assert published.get_status('report') == dc.PENDING
    assert published.get_published('report', default=None) is None


def test_approval_publishes_exact_digest(published):
    record = published.write_pending('report', {'total': 1})

    assert published.approve(record)

    assert published.get_status('report') == dc.PUBLISHED
    assert published.get_published('report') == {'total': 1}


def test_tampered_digest_cannot_be_approved(published):
    record = published.write_pending('report', {'total': 1})
    record['digest'] = published.digest({'total': 2})

    assert not published.approve(record)

    assert published.get_status('report') == dc.PENDING
    assert published.get_published('report', default=None) is None


def test_protocol_records_use_one_fanout_shard(published):
    key = 'report'
    record = published.write_pending(key, {'total': 1})
    shard = published._shard(key)
    generation = record['generation']
    protocol_keys = [
        published._entry_key(generation, key),
        published._audit_key(generation, key, record['revision']),
        published._revision_key(generation, key),
    ]

    assert all(stored_key in shard for stored_key in protocol_keys)
    assert shard.get(protocol_keys[0])['revision'] == record['revision']


def test_stale_approval_does_not_publish_new_revision(published):
    old_record = published.write_pending('report', {'total': 1})
    published.write_pending('report', {'total': 2})

    assert published.approve(old_record)

    assert published.get_status('report') == dc.PENDING
    assert published.get_published('report', default=None) is None
    history = published.audit_history('report')
    assert [item['status'] for item in history] == [
        dc.PUBLISHED,
        dc.PENDING,
    ]
    assert [item['value'] for item in history] == [
        {'total': 1},
        {'total': 2},
    ]
    assert history[0]['digest'] == old_record['digest']


def test_rejected_record_remains_unpublished(published):
    record = published.write_pending('report', {'total': 1})

    assert published.reject(record)

    assert published.get_status('report') == dc.REJECTED
    assert published.get_published('report', default=None) is None


def test_authorization_generation_must_match_storage(published):
    record = published.write_pending('report', {'total': 1})
    published.rotate_generation()

    with pytest.raises(dc.GenerationError):
        published.approve(record)
    assert published.get_published('report', default=None) is None


def test_generation_rotation_uses_fresh_unpublished_state(published):
    record = published.write_pending('report', {'total': 1})
    assert published.approve(record)

    generation = published.rotate_generation()

    assert generation == 1
    assert published.get_status('report') is None
    assert published.get_published('report', default=None) is None


def writer(directory, review_queue, writer_queue):
    with dc.PublishedCache(dc.FanoutCache(directory, shards=3)) as published:
        old_record = published.write_pending('report', {'total': 1})
        review_queue.put(old_record)
        writer_queue.get()
        published.write_pending('report', {'total': 2})
        review_queue.put('retry-complete')


def reviewer(directory, review_queue, writer_queue):
    with dc.PublishedCache(dc.FanoutCache(directory, shards=3)) as published:
        old_record = review_queue.get()
        assert published.approve(old_record)
        writer_queue.put('reviewed')
        assert review_queue.get() == 'retry-complete'
        assert published.get_status('report') == dc.PENDING
        assert published.get_published('report', default=None) is None
        history = published.audit_history('report')
        writer_queue.put(
            (
                [item['status'] for item in history],
                [item['value'] for item in history],
            )
        )


def test_two_processes_interleave_retry_and_review():
    directory = tempfile.mkdtemp(prefix='diskcache-publication-')
    review_queue = mp.Queue()
    writer_queue = mp.Queue()
    writer_process = mp.Process(
        target=writer,
        args=(directory, review_queue, writer_queue),
    )
    reviewer_process = mp.Process(
        target=reviewer,
        args=(directory, review_queue, writer_queue),
    )
    writer_process.start()
    reviewer_process.start()
    writer_process.join(10)
    reviewer_process.join(10)

    try:
        assert writer_process.exitcode == 0
        assert reviewer_process.exitcode == 0
        assert writer_queue.get(timeout=5) == (
            [dc.PUBLISHED, dc.PENDING],
            [{'total': 1}, {'total': 2}],
        )
    finally:
        for process in (writer_process, reviewer_process):
            if process.is_alive():
                process.terminate()
                process.join(5)
        shutil.rmtree(directory, ignore_errors=True)
