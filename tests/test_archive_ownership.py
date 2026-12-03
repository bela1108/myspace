'''
Tests for the explicit input-ownership contract in ``ijson.archive``.

The scenarios model an archival service reading one tenant's compliance
package with ijson.  A :class:`~tests.support.controlled.ControlledMemoryReader`
(and its async counterpart) provides deterministic chunk boundaries and close
accounting, which lets the tests trigger cancellation at an exact record
boundary and verify both the last complete entry and the number of input
``close()`` calls under each ownership mode.
'''

import asyncio
import json

import pytest

import ijson
from ijson.archive import (
    ArchiveCancelled,
    ArchiveOutcome,
    ArchiveService,
    CancelToken,
    InputOwnership,
    StopReason,
    TenantArchiveSession,
    aread_tenant_package,
    read_tenant_package,
)

from .support.controlled import ControlledAsyncMemoryReader, ControlledMemoryReader

TENANT_A = "tenant-alpha"
TENANT_B = "tenant-beta"
PREFIX = "compliance_records.item"
KEY = "compliance_records"


def make_record(tenant, index):
    return {
        "record_id": f"{tenant}-C-{index:03d}",
        "tenant_id": tenant,
        "seq": index,
        "kind": "compliance-check",
        "summary": f"compliance entry number {index}",
        "checksum": f"sha256:{index:064d}",
    }


def package_bytes(tenant, records):
    return json.dumps({"tenant_id": tenant, KEY: records}, separators=(",", ":")).encode("utf-8")


def segment_chunks(tenant, records):
    """Exact-boundary chunks: header, one chunk per record, footer."""
    header = json.dumps({"tenant_id": tenant}, separators=(",", ":"))[:-1]
    header += f',"{KEY}":['
    chunks = [header.encode("utf-8")]
    for index, record in enumerate(records):
        piece = json.dumps(record, separators=(",", ":"))
        if index < len(records) - 1:
            piece += ","
        chunks.append(piece.encode("utf-8"))
    chunks.append(b"]}")
    return chunks


def record_ids(outcome):
    return [record["record_id"] for record in outcome.records]


class DownstreamProcessor:
    """Another processor receiving records forwarded as they are parsed."""

    def __init__(self):
        self.received = []

    def handle(self, record):
        self.received.append(record)


class StopAfterRecordSink:
    def __init__(self, session, stop_after_seq):
        self.session = session
        self.stop_after_seq = stop_after_seq
        self.received = []

    def handle(self, record):
        self.received.append(record)
        if record["seq"] == self.stop_after_seq:
            self.session.request_stop()


class BackendSpy:
    """Delegates to a real backend while counting pipeline construction."""

    def __init__(self, inner):
        self._inner = inner
        self.items_coro_calls = 0
        self.parse_coro_calls = 0
        self.items_async_calls = 0
        self.parse_async_calls = 0

    def __getattr__(self, name):
        return getattr(self._inner, name)

    def items_coro(self, *args, **kwargs):
        self.items_coro_calls += 1
        return self._inner.items_coro(*args, **kwargs)

    def parse_coro(self, *args, **kwargs):
        self.parse_coro_calls += 1
        return self._inner.parse_coro(*args, **kwargs)

    def items_async(self, *args, **kwargs):
        self.items_async_calls += 1
        return self._inner.items_async(*args, **kwargs)

    def parse_async(self, *args, **kwargs):
        self.parse_async_calls += 1
        return self._inner.parse_async(*args, **kwargs)


def assert_owner_close(reader, ownership):
    if ownership is InputOwnership.SESSION:
        assert reader.close_count == 1
        assert reader.closed is True
    else:
        assert reader.close_count == 0
        assert reader.closed is False


# ---------------------------------------------------------------------------
# Synchronous items: cancellation, early stop, parse errors, completion.
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("ownership", [InputOwnership.SESSION, InputOwnership.CALLER])
def test_sync_cancellation_last_complete_and_close_count(backend, ownership):
    records = [make_record(TENANT_A, i) for i in range(1, 6)]
    # Read 1 = header, reads 2-4 = records 1-3; read 5 triggers cancellation
    # before the chunk containing record 4 is ever returned.
    reader = ControlledMemoryReader(
        chunks=segment_chunks(TENANT_A, records), cancel_on_read=5
    )
    session = TenantArchiveSession(
        TENANT_A, reader, prefix=PREFIX, ownership=ownership, backend=backend
    )

    outcome = session.run_items()

    assert outcome.reason is StopReason.CANCELLED
    assert isinstance(outcome.error, ArchiveCancelled)
    assert record_ids(outcome) == [
        f"{TENANT_A}-C-001",
        f"{TENANT_A}-C-002",
        f"{TENANT_A}-C-003",
    ]
    assert outcome.last_complete["record_id"] == f"{TENANT_A}-C-003"
    assert session.last_complete is outcome.last_complete
    assert session.outcome is outcome
    assert outcome.source_closed_by_session == (
        ownership is InputOwnership.SESSION
    )
    assert_owner_close(reader, ownership)

    # Session shutdown is idempotent and never closes a caller-owned reader.
    session.close()
    session.close()
    if ownership is InputOwnership.CALLER:
        assert reader.close_count == 0
        # The caller honours its own ownership contract.
        reader.close()
        assert reader.close_count == 1
    else:
        assert reader.close_count == 1


@pytest.mark.parametrize("ownership", [InputOwnership.SESSION, InputOwnership.CALLER])
def test_sync_early_stop_by_predicate(backend, ownership):
    records = [make_record(TENANT_A, i) for i in range(1, 6)]
    reader = ControlledMemoryReader(data=package_bytes(TENANT_A, records), chunk_size=29)
    session = TenantArchiveSession(
        TENANT_A, reader, prefix=PREFIX, ownership=ownership, backend=backend
    )

    outcome = session.run_items(
        should_stop=lambda record: record["seq"] == 3,
    )

    assert outcome.reason is StopReason.EARLY_STOP
    assert [r["seq"] for r in outcome.records] == [1, 2, 3]
    assert outcome.last_complete["seq"] == 3
    assert_owner_close(reader, ownership)
    if ownership is InputOwnership.CALLER:
        reader.close()
        assert reader.close_count == 1


def test_sync_early_stop_from_handler_forwards_to_other_processor(backend):
    records = [make_record(TENANT_A, i) for i in range(1, 6)]
    reader = ControlledMemoryReader(chunks=segment_chunks(TENANT_A, records))
    session = TenantArchiveSession(TENANT_A, reader, prefix=PREFIX, backend=backend)
    downstream = DownstreamProcessor()
    stopping_sink = StopAfterRecordSink(session, stop_after_seq=2)

    outcome = session.run_items(sink=stopping_sink)
    # The forwarding processor and the independent downstream handler both
    # receive the complete records produced before the stop.
    assert outcome.reason is StopReason.EARLY_STOP
    assert [r["seq"] for r in outcome.records] == [1, 2]
    assert [r["seq"] for r in stopping_sink.received] == [1, 2]
    # A separate handler attached after the fact can transfer the retained
    # records too (the "already received records go to another processor" path).
    for record in outcome.records:
        downstream.handle(record)
    assert [r["seq"] for r in downstream.received] == [1, 2]
    assert reader.close_count == 1


def test_sync_parse_error_keeps_completed_records_and_closes(backend):
    complete = [make_record(TENANT_A, i) for i in range(1, 4)]
    truncated_tail = (
        b',{"record_id": "' + TENANT_A.encode() + b'-C-004",'
        b'"seq": 4, "note": "package cut off mid-string'
    )
    payload = package_bytes(TENANT_A, complete)[:-2]  # drop the closing b"]}"
    payload += truncated_tail
    reader = ControlledMemoryReader(data=payload, chunk_size=17)
    session = TenantArchiveSession(TENANT_A, reader, prefix=PREFIX, backend=backend)
    forwarded = DownstreamProcessor()

    outcome = session.run_items(sink=forwarded)

    assert outcome.reason is StopReason.PARSE_ERROR
    assert outcome.parse_failed is True
    assert isinstance(outcome.error, ijson.common.JSONError)
    assert record_ids(outcome) == [
        f"{TENANT_A}-C-001",
        f"{TENANT_A}-C-002",
        f"{TENANT_A}-C-003",
    ]
    assert outcome.last_complete["record_id"] == f"{TENANT_A}-C-003"
    assert [r["record_id"] for r in forwarded.received] == record_ids(outcome)
    assert reader.close_count == 1
    with pytest.raises(ijson.common.JSONError):
        outcome.raise_if_parse_error()


@pytest.mark.parametrize("ownership", [InputOwnership.SESSION, InputOwnership.CALLER])
def test_sync_completed_package_and_context_manager_idempotency(backend, ownership):
    records = [make_record(TENANT_A, i) for i in range(1, 4)]
    reader = ControlledMemoryReader(data=package_bytes(TENANT_A, records), chunk_size=31)

    with TenantArchiveSession(
        TENANT_A, reader, prefix=PREFIX, ownership=ownership, backend=backend
    ) as session:
        outcome = session.run_items()
        assert outcome.reason is StopReason.COMPLETED
        assert [r["seq"] for r in outcome.records] == [1, 2, 3]

    # Context exit performed the contract shutdown; extra close() calls must
    # not close a session-owned reader twice.
    session.close()
    if ownership is InputOwnership.SESSION:
        assert reader.close_count == 1
    else:
        assert reader.close_count == 0
        reader.close()
        assert reader.close_count == 1


def test_cancel_token_acknowledged_at_record_boundary(backend):
    records = [make_record(TENANT_A, i) for i in range(1, 5)]
    reader = ControlledMemoryReader(chunks=segment_chunks(TENANT_A, records))
    session = TenantArchiveSession(TENANT_A, reader, prefix=PREFIX, backend=backend)
    token = CancelToken()

    def sink(record):
        if record["seq"] == 2:
            token.cancel()

    outcome = session.run_items(sink=sink, token=token)

    assert outcome.reason is StopReason.CANCELLED
    assert isinstance(outcome.error, ArchiveCancelled)
    assert [r["seq"] for r in outcome.records] == [1, 2]
    assert outcome.last_complete["seq"] == 2
    assert reader.close_count == 1


def test_manual_iteration_break_invokes_contract_cleanup(backend):
    records = [make_record(TENANT_A, i) for i in range(1, 5)]
    reader = ControlledMemoryReader(chunks=segment_chunks(TENANT_A, records))
    session = TenantArchiveSession(TENANT_A, reader, prefix=PREFIX, backend=backend)

    stream = session.iter_items()
    seen = []
    for record in stream:
        seen.append(record["seq"])
        if len(seen) == 2:
            break
    stream.close()

    assert seen == [1, 2]
    assert [r["seq"] for r in session.records] == [1, 2]
    assert session.last_complete["seq"] == 2
    assert reader.close_count == 1


# ---------------------------------------------------------------------------
# Synchronous events coverage.
# ---------------------------------------------------------------------------

def test_sync_events_early_stop_at_record_boundary(backend):
    records = [make_record(TENANT_A, i) for i in range(1, 5)]
    payload = package_bytes(TENANT_A, records)
    reader = ControlledMemoryReader(data=payload, chunk_size=23)
    session = TenantArchiveSession(TENANT_A, reader, prefix=PREFIX, backend=backend)
    record_ends = []

    def should_stop(event):
        prefix, event_type, _value = event
        if prefix == PREFIX and event_type == "end_map":
            record_ends.append(event)
            return len(record_ends) == 2
        return False

    outcome = session.run_events(should_stop=should_stop)

    assert outcome.mode == "events"
    assert outcome.reason is StopReason.EARLY_STOP
    assert len(record_ends) == 2
    assert session.last_event == (PREFIX, "end_map", None)
    assert outcome.last_event == session.last_event
    assert outcome.event_count == session.event_count
    assert outcome.event_count > 0
    assert reader.close_count == 1


def test_sync_events_cancellation(backend):
    records = [make_record(TENANT_A, i) for i in range(1, 6)]
    reader = ControlledMemoryReader(
        chunks=segment_chunks(TENANT_A, records), cancel_on_read=4
    )
    session = TenantArchiveSession(TENANT_A, reader, prefix=PREFIX, backend=backend)

    outcome = session.run_events()

    assert outcome.reason is StopReason.CANCELLED
    assert isinstance(outcome.error, ArchiveCancelled)
    assert outcome.event_count > 10
    assert len(outcome.last_event) == 3
    assert reader.close_count == 1


# ---------------------------------------------------------------------------
# Asynchronous items/events coverage, including real task cancellation.
# ---------------------------------------------------------------------------

def _run(coro):
    return asyncio.run(coro)


def test_async_items_completion_and_forwarding(backend):
    records = [make_record(TENANT_A, i) for i in range(1, 5)]
    reader = ControlledAsyncMemoryReader(
        chunks=segment_chunks(TENANT_A, records), yield_each_read=True
    )
    session = TenantArchiveSession(TENANT_A, reader, prefix=PREFIX, backend=backend)
    downstream = DownstreamProcessor()

    async def scenario():
        return await session.arun_items(sink=downstream)

    outcome = _run(scenario())

    assert outcome.reason is StopReason.COMPLETED
    assert [r["seq"] for r in outcome.records] == [1, 2, 3, 4]
    assert [r["seq"] for r in downstream.received] == [1, 2, 3, 4]
    assert reader.close_count == 1


@pytest.mark.parametrize("ownership", [InputOwnership.SESSION, InputOwnership.CALLER])
def test_async_task_cancellation_last_complete_and_close(backend, ownership):
    records = [make_record(TENANT_A, i) for i in range(1, 6)]

    async def scenario():
        gate = asyncio.Event()
        reader = ControlledAsyncMemoryReader(
            chunks=segment_chunks(TENANT_A, records),
            gate=gate,
            gate_reads={5},
        )
        session = TenantArchiveSession(
            TENANT_A, reader, prefix=PREFIX, ownership=ownership, backend=backend
        )
        task = asyncio.create_task(session.arun_items())
        await asyncio.wait_for(reader.parked.wait(), timeout=5)
        assert session.last_complete["record_id"] == f"{TENANT_A}-C-003"

        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        # Let the cancelled task's async-generator cleanup settle.
        await asyncio.sleep(0)

        assert session.outcome is not None
        assert session.outcome.reason is StopReason.CANCELLED
        assert record_ids(session.outcome) == [
            f"{TENANT_A}-C-001",
            f"{TENANT_A}-C-002",
            f"{TENANT_A}-C-003",
        ]
        if ownership is InputOwnership.SESSION:
            assert reader.close_count == 1
        else:
            assert reader.close_count == 0
            await reader.aclose()
            assert reader.close_count == 1
        return reader, session

    reader, session = _run(scenario())
    # No lingering close from event-loop teardown beyond the contract.
    assert reader.close_count == 1


def test_async_parse_error_forwards_completed_records(backend):
    complete = [make_record(TENANT_A, i) for i in range(1, 4)]
    payload = package_bytes(TENANT_A, complete)
    payload = payload[:-2] + b',{"record_id":"x","seq":4,"note":"truncated'
    reader = ControlledAsyncMemoryReader(data=payload, chunk_size=19)
    session = TenantArchiveSession(TENANT_A, reader, prefix=PREFIX, backend=backend)
    downstream = DownstreamProcessor()

    async def scenario():
        return await session.arun_items(sink=downstream)

    outcome = _run(scenario())

    assert outcome.reason is StopReason.PARSE_ERROR
    assert isinstance(outcome.error, ijson.common.JSONError)
    assert [r["seq"] for r in outcome.records] == [1, 2, 3]
    assert [r["seq"] for r in downstream.received] == [1, 2, 3]
    assert reader.close_count == 1


def test_async_events_early_stop(backend):
    records = [make_record(TENANT_A, i) for i in range(1, 5)]
    reader = ControlledAsyncMemoryReader(
        data=package_bytes(TENANT_A, records), chunk_size=23, yield_each_read=True
    )
    session = TenantArchiveSession(TENANT_A, reader, prefix=PREFIX, backend=backend)
    ends = []

    def should_stop(event):
        if event[0] == PREFIX and event[1] == "end_map":
            ends.append(event)
            return len(ends) == 2
        return False

    async def scenario():
        return await session.arun_events(should_stop=should_stop)

    outcome = _run(scenario())
    assert outcome.reason is StopReason.EARLY_STOP
    assert session.last_event == (PREFIX, "end_map", None)
    assert len(ends) == 2
    assert reader.close_count == 1


def test_async_events_task_cancellation(backend):
    records = [make_record(TENANT_A, i) for i in range(1, 6)]

    async def scenario():
        gate = asyncio.Event()
        reader = ControlledAsyncMemoryReader(
            chunks=segment_chunks(TENANT_A, records), gate=gate, gate_reads={4}
        )
        session = TenantArchiveSession(TENANT_A, reader, prefix=PREFIX, backend=backend)
        task = asyncio.create_task(session.arun_events())
        await asyncio.wait_for(reader.parked.wait(), timeout=5)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        await asyncio.sleep(0)
        assert session.outcome.reason is StopReason.CANCELLED
        assert session.event_count > 10
        assert reader.close_count == 1

    _run(scenario())


# ---------------------------------------------------------------------------
# Tenant isolation: fresh parser per tenant, no shared generator state.
# ---------------------------------------------------------------------------

def test_shared_service_isolates_tenants_sequentially(backend):
    spy = BackendSpy(backend)
    service = ArchiveService(prefix=PREFIX, ownership=InputOwnership.SESSION, backend=spy)

    records_a = [make_record(TENANT_A, i) for i in range(1, 6)]
    reader_a = ControlledMemoryReader(
        chunks=segment_chunks(TENANT_A, records_a), cancel_on_read=5
    )
    session_a = service.session(TENANT_A, reader_a)
    outcome_a = session_a.run_items()

    records_b = [make_record(TENANT_B, i) for i in range(1, 5)]
    reader_b = ControlledMemoryReader(chunks=segment_chunks(TENANT_B, records_b))
    outcome_b = service.read_tenant(TENANT_B, reader_b)

    # A was cancelled after its third complete record; B is a fresh package.
    assert outcome_a.reason is StopReason.CANCELLED
    assert record_ids(outcome_a) == [f"{TENANT_A}-C-00{i}" for i in range(1, 4)]
    assert outcome_b.reason is StopReason.COMPLETED
    assert record_ids(outcome_b) == [f"{TENANT_B}-C-00{i}" for i in range(1, 5)]
    assert not any(TENANT_A in rid for rid in record_ids(outcome_b))
    assert not any(TENANT_B in rid for rid in record_ids(outcome_a))
    assert session_a is not None
    assert reader_a.close_count == 1
    assert reader_b.close_count == 1

    # One parser pipeline per tenant run, never a shared generator.
    assert spy.items_coro_calls == 2
    assert service.__dict__.keys() == {"prefix", "ownership", "backend", "buf_size"}

    # A third tenant using caller ownership closes its own reader.
    records_c = [make_record("tenant-c", i) for i in range(1, 3)]
    reader_c = ControlledMemoryReader(chunks=segment_chunks("tenant-c", records_c))
    outcome_c = service.read_tenant(
        "tenant-c", reader_c, ownership=InputOwnership.CALLER
    )
    assert outcome_c.reason is StopReason.COMPLETED
    assert reader_c.close_count == 0
    reader_c.close()
    assert reader_c.close_count == 1
    assert spy.items_coro_calls == 3


def test_concurrent_async_tenants_never_share_state(backend):
    records_a = [make_record(TENANT_A, i) for i in range(1, 5)]
    records_b = [make_record(TENANT_B, i) for i in range(1, 5)]
    reader_a = ControlledAsyncMemoryReader(
        chunks=segment_chunks(TENANT_A, records_a), yield_each_read=True
    )
    reader_b = ControlledAsyncMemoryReader(
        chunks=segment_chunks(TENANT_B, records_b), yield_each_read=True
    )
    session_a = TenantArchiveSession(TENANT_A, reader_a, prefix=PREFIX, backend=backend)
    session_b = TenantArchiveSession(TENANT_B, reader_b, prefix=PREFIX, backend=backend)

    async def scenario():
        return await asyncio.gather(
            session_a.arun_items(),
            session_b.arun_items(),
        )

    outcome_a, outcome_b = _run(scenario())

    assert record_ids(outcome_a) == [f"{TENANT_A}-C-00{i}" for i in range(1, 5)]
    assert record_ids(outcome_b) == [f"{TENANT_B}-C-00{i}" for i in range(1, 5)]
    assert reader_a.close_count == 1
    assert reader_b.close_count == 1


def test_top_level_convenience_entries():
    records = [make_record("tenant-d", i) for i in range(1, 3)]
    reader = ControlledMemoryReader(chunks=segment_chunks("tenant-d", records))
    outcome = read_tenant_package("tenant-d", reader, prefix=PREFIX)
    assert outcome.reason is StopReason.COMPLETED
    assert len(outcome.records) == 2
    assert reader.close_count == 1

    async def scenario():
        reader = ControlledAsyncMemoryReader(chunks=segment_chunks("tenant-e", records))
        outcome = await aread_tenant_package("tenant-e", reader, prefix=PREFIX)
        return outcome, reader

    outcome, reader = _run(scenario())
    assert outcome.reason is StopReason.COMPLETED
    assert len(outcome.records) == 2
    assert reader.close_count == 1


def test_sync_accepts_bytes_and_chunk_iterables(backend):
    records = [make_record(TENANT_A, i) for i in range(1, 4)]
    payload = package_bytes(TENANT_A, records)

    outcome = read_tenant_package(TENANT_A, payload, prefix=PREFIX, backend=backend)
    assert outcome.reason is StopReason.COMPLETED
    assert [r["seq"] for r in outcome.records] == [1, 2, 3]

    def chunk_iterable():
        for chunk in segment_chunks(TENANT_A, records):
            yield chunk

    session = TenantArchiveSession(
        TENANT_A, chunk_iterable(), prefix=PREFIX, backend=backend
    )
    outcome = session.run_items()
    assert outcome.reason is StopReason.COMPLETED
    assert [r["seq"] for r in outcome.records] == [1, 2, 3]


def test_contract_api_exported_from_ijson():
    assert ijson.TenantArchiveSession is TenantArchiveSession
    assert ijson.ArchiveService is ArchiveService
    assert ijson.InputOwnership is InputOwnership
    assert ijson.StopReason is StopReason
    assert ijson.ArchiveOutcome is ArchiveOutcome
    assert ijson.ArchiveCancelled is ArchiveCancelled
    assert ijson.CancelToken is CancelToken
    assert ijson.read_tenant_package is read_tenant_package
    assert ijson.aread_tenant_package is aread_tenant_package
