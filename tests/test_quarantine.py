"""Tests for diskcache.quarantine: isolation ledger + sharded duty queue.

The central acceptance story mirrors the operations brief: normal items sit
at both ends of a queue, a middle item is isolated with its original
coordinate recorded, reopening and worker pulls never deliver the isolated
body, and after release the relative order of the surviving original messages
is provable from the persisted ordered keys.
"""

import os
import subprocess
import sys
import threading
import time

import pytest

import diskcache as dc
from diskcache import quarantine as qmod
from diskcache.quarantine import (
    CLAIM_QUARANTINED,
    STATE_HELD,
    STATE_RELEASED,
    STATE_INTENT,
    DutyQueue,
    DutyMessage,
    IsolationRecord,
    IsolationFull,
    MessageNotFound,
    NotIsolated,
    QueueEmpty,
    QueueFull,
)


@pytest.fixture
def queue(tmp_path):
    q = DutyQueue(
        str(tmp_path / "queue"),
        ledger_directory=str(tmp_path / "ledger"),
    )
    yield q
    q.close()


def test_head_middle_tail_isolation_reopen_pull_release_proof(tmp_path):
    qdir = str(tmp_path / "queue")
    ldir = str(tmp_path / "ledger")
    q = DutyQueue(qdir, ledger_directory=ldir)
    messages = ["head", "middle", "tail"]
    keys = {
        mid: q.enqueue("body-" + mid, message_id=mid) for mid in messages
    }
    seqs = {mid: int(key.rsplit("-", 1)[1]) for mid, key in keys.items()}
    assert q.worker_order() == messages

    record = q.isolate("middle", reason="admin-review")
    assert record.state == STATE_HELD
    assert record.queue_key == keys["middle"]
    assert q.worker_order() == ["head", "tail"]
    q.close()

    # Reopen from the same directories: the local isolation account persists.
    q2 = DutyQueue(qdir, ledger_directory=ldir)
    try:
        assert q2.preview(side="front").id == "head"
        assert q2.preview(side="back").id == "tail"
        assert q2.preview(side="front").body == "body-head"

        front_claim = q2.claim("worker-1", side="front")
        assert front_claim.id == "head"
        assert q2.nack(front_claim).requeued is True

        back_claim = q2.claim("worker-2", side="back")
        assert back_claim.id == "tail"
        assert q2.nack(back_claim).requeued is True

        assert q2.worker_order() == ["head", "tail"]
        assert q2.preview_entry(side="front").id == "head"
        assert q2.preview_entry(side="back").id == "tail"

        proof_held = q2.coordinate_proof("middle")
        assert proof_held["state"] == "held"
        assert proof_held["restored_at_origin"] is False
        assert proof_held["origin_key"] == keys["middle"]

        released = q2.release("middle")
        assert released.state == STATE_RELEASED
        assert q2.worker_order() == messages
        assert q2.check_relative_order(messages)

        proof = q2.coordinate_proof("middle")
        assert proof["restored_at_origin"] is True
        assert proof["origin_key"] == keys["middle"]
        assert proof["previous"]["message_id"] == "head"
        assert proof["next"]["message_id"] == "tail"
        assert seqs["head"] < seqs["middle"] < seqs["tail"]
        assert q2.queue_cache.get(keys["middle"]).id == "middle"
    finally:
        q2.close()


def test_isolated_middle_never_reaches_worker_while_draining(queue):
    order = ["h1", "h2", "m", "t2", "t1"]
    keys = {mid: queue.enqueue("b-" + mid, message_id=mid) for mid in order}
    seqs = {mid: int(key.rsplit("-", 1)[1]) for mid, key in keys.items()}

    queue.isolate("m")

    coordinates = queue.coordinates()
    assert [item.message_id for item in coordinates] == order
    middle = next(item for item in coordinates if item.message_id == "m")
    assert middle.state == "isolated"

    seen = []
    for _ in range(10):
        try:
            claim = queue.claim("worker", side="front")
        except QueueEmpty:
            break
        seen.append(claim.id)
        queue.ack(claim)

    assert seen == ["h1", "h2", "t2", "t1"]
    assert "m" not in seen
    assert queue.worker_order() == []

    queue.release("m")
    assert queue.worker_order() == ["m"]
    proof = queue.coordinate_proof("m")
    assert proof["restored_at_origin"] is True
    assert proof["origin_key"] == keys["m"]
    assert seqs["h2"] < proof["origin_seq"] < seqs["t2"]


def test_dual_endpoint_claim_preview_and_empty(queue):
    queue.enqueue("a", message_id="a")
    queue.enqueue("b", message_id="b")
    queue.enqueue("c", message_id="c")

    assert queue.preview(side="front").id == "a"
    assert queue.preview(side="back").id == "c"
    assert queue.peekleft().id == "a"
    assert queue.peek().id == "c"

    key, message = queue.pull(side="front")
    assert message.id == "a" and key.endswith("-500000000000000")

    assert queue.popleft().id == "b"
    assert queue.pop().id == "c"

    assert queue.preview(side="front") is None
    with pytest.raises(QueueEmpty):
        queue.claim()
    with pytest.raises(IndexError):
        queue.peekleft()


def test_sharded_queues_fanout_and_round_robin(tmp_path):
    q = DutyQueue(
        str(tmp_path / "q"),
        ledger_directory=str(tmp_path / "l"),
        shards=3,
    )
    try:
        q.enqueue("s0", message_id="a", shard=0)
        q.enqueue("s1", message_id="b", shard=1)
        q.enqueue("s2", message_id="c", shard=2)

        stats = q.stats()
        assert stats["shards"]["0"]["queued"] == 1
        assert stats["shards"]["1"]["queued"] == 1
        assert stats["shards"]["2"]["queued"] == 1

        assert q.claim(shard=0).id == "a"
        assert q.claim(shard="2").id == "c"
        assert q.claim().id == "b"

        for index in range(6):
            q.enqueue("x%d" % index, message_id="x%d" % index)
        stats = q.stats()
        assert sum(item["queued"] for item in stats["shards"].values()) == 6
        assert [stats["shards"][label]["queued"] for label in ("0", "1", "2")] == [
            2, 2, 2,
        ]

        with pytest.raises(ValueError):
            q.enqueue("bad", message_id="bad", shard=9)
    finally:
        q.close()


def test_shard_isolation_preserves_local_order(tmp_path):
    q = DutyQueue(
        str(tmp_path / "q"),
        ledger_directory=str(tmp_path / "l"),
        shards=2,
    )
    try:
        for mid in ("a1", "a2", "a3"):
            q.enqueue(mid, message_id=mid, shard=0)
        for mid in ("b1", "b2"):
            q.enqueue(mid, message_id=mid, shard=1)

        origin_key = q.ledger.get_location("a2")["key"]
        q.isolate("a2")
        assert q.worker_order(shard=0) == ["a1", "a3"]
        assert q.worker_order(shard=1) == ["b1", "b2"]

        q.release("a2")
        assert q.worker_order(shard=0) == ["a1", "a2", "a3"]
        assert q.worker_order(shard=1) == ["b1", "b2"]
        assert q.ledger.get_location("a2")["key"] == origin_key
        assert q.check_relative_order(["a1", "a2", "a3"], shard=0)
    finally:
        q.close()


def test_message_ttl_expiry_and_lazy_pull(queue):
    queue.enqueue("long-lived", message_id="keep")
    queue.enqueue("expiring", message_id="ttl", side="front", ttl=0.05)

    time.sleep(0.15)
    housekeeping = queue.purge_expired()
    assert housekeeping.queue_expired >= 1
    assert queue.worker_order() == ["keep"]

    queue.enqueue("expiring-front", message_id="ttl-front", side="front", ttl=0.05)
    time.sleep(0.15)
    # pull lazily deletes the expired head and delivers the next live message.
    claim = queue.claim(side="front")
    assert claim.id == "keep"
    assert queue.worker_order() == []


def test_max_queue_size_reject(tmp_path):
    q = DutyQueue(
        str(tmp_path / "q"),
        ledger_directory=str(tmp_path / "l"),
        max_queue_size=2,
    )
    try:
        q.enqueue("a", message_id="a")
        q.enqueue("b", message_id="b")
        with pytest.raises(QueueFull):
            q.enqueue("c", message_id="c")
        assert q.worker_order() == ["a", "b"]
    finally:
        q.close()


def test_max_queue_size_evict_oldest(tmp_path):
    q = DutyQueue(
        str(tmp_path / "q"),
        ledger_directory=str(tmp_path / "l"),
        max_queue_size=2,
        on_full="evict_oldest",
    )
    try:
        q.enqueue("a", message_id="a")
        q.enqueue("b", message_id="b")
        q.enqueue("c", message_id="c")
        assert q.worker_order() == ["b", "c"]
    finally:
        q.close()


def test_max_isolated_limit(tmp_path):
    q = DutyQueue(
        str(tmp_path / "q"),
        ledger_directory=str(tmp_path / "l"),
        max_isolated=1,
    )
    try:
        q.enqueue("a", message_id="a")
        q.enqueue("b", message_id="b")
        q.isolate("a")
        with pytest.raises(IsolationFull):
            q.isolate("b")
        q.release("a")
        q.isolate("b")
        assert q.ledger.count_active() == 1
    finally:
        q.close()


def test_claimed_item_isolation_blocks_automatic_retry(queue):
    queue.enqueue("review-body", message_id="M")
    claim = queue.claim("worker-7")
    assert claim.id == "M"

    record = queue.isolate("M", reason="admin-review")
    assert record.state == STATE_HELD
    assert record.claim_id == claim.claim_id
    assert queue.ledger.get_claim(claim.claim_id).status == CLAIM_QUARANTINED
    assert queue.worker_order() == []

    # Worker failure settlement must not requeue an unreviewed body.
    settlement = queue.settle(claim.claim_id, outcome="fail")
    assert settlement.quarantined is True
    assert settlement.requeued is False

    # The explicit automatic-retry choke is gated too.
    retry = queue.requeue(claim_id=claim.claim_id)
    assert retry.quarantined is True
    assert retry.requeued is False
    assert queue.worker_order() == []

    # Lease reclaim has no open claim left to route.
    assert queue.reclaim_expired_claims() == []

    # Review approves -> exact-origin restore -> a worker may claim it again.
    queue.release("M")
    assert queue.worker_order() == ["M"]
    again = queue.claim("worker-8")
    assert again.id == "M"
    assert again.body == "review-body"
    queue.ack(again)


def test_worker_failure_requeues_at_origin(queue):
    keys = {mid: queue.enqueue("b" + mid, message_id=mid) for mid in ("a", "b", "c")}
    claim = queue.claim(side="front")
    assert claim.id == "a"

    result = queue.nack(claim)
    assert result.requeued is True
    assert result.quarantined is False
    assert queue.worker_order() == ["a", "b", "c"]
    assert queue.ledger.get_location("a")["key"] == keys["a"]
    assert queue.ledger.get_claim(claim.claim_id).status == "requeued"


def test_expired_claim_lease_is_reclaimed(queue):
    queue.enqueue("leased", message_id="L")
    claim = queue.claim("worker", lease=0.05)
    time.sleep(0.15)

    results = queue.reclaim_expired_claims()
    assert len(results) == 1
    assert results[0].requeued is True
    assert queue.worker_order() == ["L"]
    assert queue.ledger.get_claim(claim.claim_id).status == "requeued"


def test_idempotent_isolate_and_terminal_errors(queue):
    queue.enqueue("x", message_id="x")
    first = queue.isolate("x")
    second = queue.isolate("x")
    assert first.state == STATE_HELD
    assert second.state == STATE_HELD
    assert queue.ledger.count_active() == 1

    queue.release("x", decision="discard")
    with pytest.raises(qmod.InvalidIsolationState):
        queue.release("x")

    with pytest.raises(MessageNotFound):
        queue.isolate("does-not-exist")
    with pytest.raises(NotIsolated):
        queue.release("does-not-exist")


def test_plain_values_and_dict_envelopes(queue):
    queue.enqueue(42)
    claim = queue.claim()
    assert claim.body == 42
    queue.ack(claim)

    queue.enqueue({"id": "d1", "body": {"text": "hello"}})
    record = queue.isolate("d1")
    assert record.payload.body == {"text": "hello"}
    queue.release("d1")
    assert queue.claim().body == {"text": "hello"}


def test_concurrent_claims_each_message_once(queue):
    total = 24
    for index in range(total):
        queue.enqueue("msg-%02d" % index, message_id="m%02d" % index)

    seen = []
    lock = threading.Lock()

    def worker(worker_id):
        while True:
            try:
                claim = queue.claim("thread-%d" % worker_id)
            except QueueEmpty:
                return
            with lock:
                seen.append(claim.id)
            queue.ack(claim)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)

    assert sorted(seen) == ["m%02d" % i for i in range(total)]
    assert len(seen) == total
    assert queue.stats()["open_claims"] == 0


def test_public_exports_and_aliases():
    assert dc.DutyQueue is qmod.DutyQueue
    assert dc.IsolationQueue is dc.DutyQueue
    assert dc.IsolatedQueue is dc.DutyQueue
    assert dc.QuarantineQueue is dc.DutyQueue
    assert dc.ReviewQueue is dc.DutyQueue
    assert dc.DutyMessageQueue is dc.DutyQueue
    assert dc.QuarantineLedger is qmod.IsolationLedger
    assert dc.IsolationAccount is qmod.IsolationLedger

    import diskcache.duty_queue as duty_queue_module

    assert duty_queue_module.DutyQueue is dc.DutyQueue
    assert duty_queue_module.IsolationLedger is dc.IsolationLedger

    import diskcache.isolation as isolation_module

    assert isolation_module.DutyQueue is dc.DutyQueue
    assert isolation_module.IsolationQueue is dc.IsolationQueue


def test_len_helpers_and_shared_cache(tmp_path):
    shared = dc.Cache(str(tmp_path / "shared"), eviction_policy="none")
    try:
        q = DutyQueue(queue_cache=shared, ledger_cache=shared)
        q.enqueue("a", message_id="a")
        q.enqueue("b", message_id="b")
        assert len(q) == 2
        assert q.is_isolated("a") is False

        q.isolate("a")
        assert q.is_isolated("a") is True
        assert len(q.list_isolated()) == 1
        assert len(q) == 1

        q.release("a")
        assert q.is_isolated("a") is False
        assert len(q) == 2
        assert q.worker_order() == ["a", "b"]
        q.close()
    finally:
        shared.close()


def test_isolate_by_key_and_body_match(queue):
    key = queue.enqueue("by-key", message_id="k1")
    record = queue.isolate(key=key, reason="by-key")
    assert record.message_id == "k1"
    assert queue.ledger.find_record_by_key(key).message_id == "k1"
    queue.release("k1")
    assert queue.worker_order() == ["k1"]

    queue.enqueue("fuzzy-body", message_id="known-id")
    matched = queue.isolate(message="fuzzy-body")
    assert matched.message_id == "known-id"
    queue.release("known-id")


def test_aliases_snapshot_and_unpacking(queue):
    assert callable(qmod.open_duty_queue)
    queue.push("p", message_id="p1")
    queue.pushleft("pl", message_id="p2")
    queue.append("ap", message_id="p3")
    queue.appendleft("al", message_id="p4")
    queue.put("put", message_id="p5")
    assert queue.worker_order() == ["p4", "p2", "p1", "p3", "p5"]

    queue.quarantine("p1")
    assert queue.is_isolated("p1")
    queue.unquarantine("p1")
    assert not queue.is_isolated("p1")
    assert queue.worker_order() == ["p4", "p2", "p1", "p3", "p5"]

    snapshot = queue.snapshot()
    assert snapshot["stats"]["queue_size"] == 5
    assert {item["message_id"] for item in snapshot["coordinates"]} == {
        "p1", "p2", "p3", "p4", "p5",
    }
    assert isinstance(snapshot["records"], list)

    preview = queue.preview_entry(side="front")
    assert preview.id == "p4"
    preview_key, preview_message = preview
    assert preview_key == preview.key and preview_message.id == "p4"

    claim = queue.claim(side="front")
    assert claim.id == "p4"
    claim_key, claim_message = claim
    assert claim_key == claim.key and claim_message.id == "p4"
    queue.ack(claim)
    assert queue.list_isolated() == []


def test_constructor_validation_and_string_shard_label(tmp_path):
    with pytest.raises(ValueError):
        DutyQueue(str(tmp_path / "a"), shards=0)
    with pytest.raises(ValueError):
        DutyQueue(str(tmp_path / "b"), shards=[])
    with pytest.raises(ValueError):
        DutyQueue(str(tmp_path / "c"), on_full="bogus")
    with pytest.raises(ValueError):
        DutyQueue(str(tmp_path / "d"), max_queue_size=-1)

    q = DutyQueue(
        str(tmp_path / "e"),
        shards="primary",
        ledger_directory=str(tmp_path / "el"),
    )
    try:
        q.enqueue("x", message_id="x", shard="primary")
        assert q.worker_order(shard="primary") == ["x"]
        with pytest.raises(ValueError):
            q.enqueue("y", message_id="y", shard="missing")
        q.close()
    finally:
        q.close()


def test_invalid_review_decision(queue):
    queue.enqueue("x", message_id="x")
    queue.isolate("x")
    with pytest.raises(ValueError):
        queue.release("x", decision="maybe")


def test_message_coercion_variants(queue):
    queue.enqueue(DutyMessage(id="dm", body="b", meta={"k": "v"}))
    claimed = queue.claim()
    assert claimed.id == "dm" and claimed.message.meta == {"k": "v"}
    queue.ack(claimed)

    queue.enqueue("plain", message_id="with-meta", meta={"m": 1})
    assert queue.claim().message.meta == {"m": 1}

    queue.enqueue({"id": "c1", "content": "via-content"})
    assert queue.claim().body == "via-content"

    queue.enqueue({"id": "t1", "text": "via-text"})
    assert queue.claim().body == "via-text"


def test_default_ledger_path_and_interrupted_intent_recovery(tmp_path):
    qdir = str(tmp_path / "q")
    q = DutyQueue(qdir)
    assert q.ledger_directory == os.path.join(qdir, "isolation-ledger")
    q.enqueue("a", message_id="a")
    q.enqueue("m", message_id="m")
    key = q.ledger.get_location("m")["key"]
    payload = q.queue_cache.get(key)
    assert isinstance(payload, DutyMessage)

    # Crash window: ledger INTENT committed, queue row not yet deleted.
    intent = IsolationRecord(
        message_id="m",
        state=STATE_INTENT,
        shard="0",
        queue_key=key,
        seq=int(key.rsplit("-", 1)[1]),
        payload=payload,
        reason="crash-simulation",
    )
    q.ledger.save_record(intent)
    q.close()

    reopened = DutyQueue(qdir)
    try:
        assert reopened.worker_order() == ["a"]
        record = reopened.ledger.get_record("m")
        assert record.state == STATE_HELD
        assert reopened.queue_cache.get(key) is None
        reopened.release("m")
        assert reopened.worker_order() == ["a", "m"]
        assert reopened.check_relative_order(["a", "m"])
    finally:
        reopened.close()


def test_scenario_demo_function():
    assert qmod._scenario_demo() == 0


SUBPROCESS_CODE = """
import sys
from diskcache.quarantine import DutyQueue

base = sys.argv[1]
phase = sys.argv[2]
if phase == "seed":
    q = DutyQueue(base, ledger_directory=base + "/ledger")
    for mid in ("head", "middle", "tail"):
        q.enqueue("body-" + mid, message_id=mid)
    q.isolate("middle")
    q.close()
    print("SEEDED")
elif phase == "verify":
    q = DutyQueue(base, ledger_directory=base + "/ledger")
    order = q.worker_order()
    seen = []
    while True:
        try:
            claim = q.claim("subworker", side="front")
        except Exception:
            break
        seen.append(claim.id)
        q.ack(claim)
    q.release("middle")
    final = q.worker_order()
    print("ORDER=" + ",".join(order))
    print("SEEN=" + ",".join(seen))
    print("FINAL=" + ",".join(final))
    q.close()
"""


def test_reopen_in_separate_process(tmp_path):
    base = str(tmp_path / "spq")
    seed = subprocess.run(
        [sys.executable, "-c", SUBPROCESS_CODE, base, "seed"],
        check=True, capture_output=True, text=True, timeout=60,
    )
    assert "SEEDED" in seed.stdout

    verify = subprocess.run(
        [sys.executable, "-c", SUBPROCESS_CODE, base, "verify"],
        check=True, capture_output=True, text=True, timeout=60,
    )
    assert "ORDER=head,tail" in verify.stdout
    assert "SEEN=head,tail" in verify.stdout
    assert "FINAL=middle" in verify.stdout
