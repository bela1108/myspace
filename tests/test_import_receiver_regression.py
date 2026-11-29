"""Generative regression for the streaming import receiver's safety contract.

The contract this module guards is deliberately small and written down here so
that the plain-Python oracle, the incremental receiver and the failure replay
all agree on it:

1. A record is *accepted* only when its nearest ancestor object's ``category``
   is ``"inbound"`` and the record's own top-level ``registered`` is ``True``.
2. A rejected record reports the first applicable reason, in this order:
   ``category_mismatch``, ``registration_missing``, ``registration_not_passed``.
3. A record becomes visible only when its own object ends.  State from a
   sibling record with the same JSON key path (and from nested objects that
   reuse the name ``registered``) must never leak into a record's decision.
4. Splitting the very same bytes into chunks must not change the accepted set,
   the rejected set, the rejection reasons or the first chunk in which a record
   becomes visible.

The generator is deterministic: one seed drives both the document shape and
the chunk plan.  Every plan cuts inside a multi-byte UTF-8 character and
adjacent to a record object boundary.  Failures shrink the document and the
chunk plan while preserving the same *class* of contract divergence, and the
shrunk case is emitted as a single replayable line.
"""

import copy
import json
import random
from dataclasses import dataclass, field

import pytest

from ijson.adapters import from_iter
from ijson.backends import python as py_backend


# ---------------------------------------------------------------------------
# The written contract
# ---------------------------------------------------------------------------

INBOUND = "inbound"

ACCEPTED = "accepted"
REJECTED = "rejected"

REASON_CATEGORY = "category_mismatch"
REASON_MISSING = "registration_missing"
REASON_NOT_PASSED = "registration_not_passed"


def decide(category, record):
    """Return ``(status, reason)`` using the contract's reason order."""
    if category != INBOUND:
        return REJECTED, REASON_CATEGORY
    if "registered" not in record:
        return REJECTED, REASON_MISSING
    if record["registered"] is not True:
        return REJECTED, REASON_NOT_PASSED
    return ACCEPTED, None


# ---------------------------------------------------------------------------
# Scale limits (the generative space is intentionally bounded)
# ---------------------------------------------------------------------------

MAX_SECTIONS = 3
MAX_RECORDS_PER_SECTION = 4
MAX_TOTAL_RECORDS = 8
MAX_CHUNKS = 12
MAX_EXTRA_CUTS = 3
MAX_SHRINK_STEPS = 300

SEEDS = tuple(range(8))

UNICODE_MARKER = "受入登録·甲"
UNICODE_POOL = ("受入", "登録", "甲", "乙", "β", "é", "🙂", "データ")


# ---------------------------------------------------------------------------
# Documents, spans and deterministic chunk plans
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RecordSpan:
    record: dict
    section: dict
    start: int
    end: int  # byte offset of the record's closing '}'
    order: int


@dataclass
class Sample:
    seed: int
    doc: dict
    text: bytes
    chunks: list
    records: list
    meta: dict = field(default_factory=dict)

    @property
    def record_count(self):
        return len(self.records)


class _Builder:
    """Serialize a document, recording the byte span of each record object.

    ``json.dumps`` is not used for the whole document because it would discard
    the byte offsets we need to state the expected first-visible delivery
    point.  Compact separators are used so offsets are easy to reason about.
    """

    def __init__(self, record_ids):
        self.record_ids = record_ids
        self.parts = []
        self.pos = 0
        self.starts = {}
        self.ends = {}

    def emit(self, data):
        self.parts.append(data)
        self.pos += len(data)

    def walk(self, node):
        marker = id(node)
        if isinstance(node, dict):
            is_record = marker in self.record_ids
            if is_record:
                self.starts[marker] = self.pos
            self.emit(b"{")
            for index, (key, value) in enumerate(node.items()):
                if index:
                    self.emit(b",")
                self.emit(json.dumps(key, ensure_ascii=False).encode("utf-8"))
                self.emit(b":")
                self.walk(value)
            if is_record:
                self.ends[marker] = self.pos  # offset of the '}' about to be written
            self.emit(b"}")
        elif isinstance(node, list):
            self.emit(b"[")
            for index, value in enumerate(node):
                if index:
                    self.emit(b",")
                self.walk(value)
            self.emit(b"]")
        else:
            self.emit(
                json.dumps(node, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            )


def _collect_records(doc):
    pairs = []
    for section in doc["sections"]:
        for record in section["records"]:
            pairs.append((record, section))
    return pairs


def _serialize_document(doc):
    pairs = _collect_records(doc)
    builder = _Builder({id(record) for record, _ in pairs})
    builder.walk(doc)
    text = b"".join(builder.parts)
    spans = [
        RecordSpan(record, section, builder.starts[id(record)], builder.ends[id(record)], order)
        for order, (record, section) in enumerate(pairs)
    ]
    return spans, text


def _plan_chunks(text, seed, spans, extra_cuts):
    """Return ``(chunks, meta)``; cuts are shared by the pull and push runs."""
    rng = random.Random(seed)
    limit = len(text)
    cuts = set()

    # A guaranteed cut inside a multi-byte UTF-8 character (the first CJK
    # character of UNICODE_MARKER is always three bytes wide).
    marker_at = text.find(UNICODE_MARKER.encode("utf-8"))
    assert marker_at >= 0, "the generator must embed the unicode marker"
    utf8_cut = marker_at + 1
    cuts.add(utf8_cut)

    # Cuts immediately before/after the first record's braces, so object
    # boundaries are exercised even if no random cut happens to land there.
    object_cuts = []
    if spans:
        span = spans[0]
        for offset in (span.start, span.start + 1, span.end, span.end + 1):
            cut = min(max(offset, 1), limit - 1)
            cuts.add(cut)
            object_cuts.append(cut)

    for _ in range(min(extra_cuts, MAX_EXTRA_CUTS)):
        cuts.add(rng.randint(1, limit - 1))

    boundaries = sorted(cut for cut in cuts if 0 < cut < limit)
    chunks = []
    previous = 0
    for boundary in boundaries:
        chunks.append((previous, boundary))
        previous = boundary
    chunks.append((previous, limit))
    assert len(chunks) <= MAX_CHUNKS

    meta = {
        "boundaries": sorted(cuts),
        "utf8_cut": utf8_cut,
        "object_cuts": object_cuts,
        "extra_cuts": min(extra_cuts, MAX_EXTRA_CUTS),
    }
    return chunks, meta


def build_sample(doc, seed, extra_cuts=MAX_EXTRA_CUTS):
    spans, text = _serialize_document(doc)
    chunks, meta = _plan_chunks(text, seed, spans, extra_cuts)
    return Sample(seed, doc, text, chunks, spans, meta)


def sample_from_doc_and_chunks(doc, seed, chunks):
    spans, text = _serialize_document(doc)
    if not chunks:
        raise ValueError("a replay needs at least one chunk")
    if chunks[0][0] != 0 or chunks[-1][1] != len(text):
        raise ValueError("replay chunks do not cover the document")
    for (_, end), (start, _) in zip(chunks, chunks[1:]):
        if end != start:
            raise ValueError("replay chunks are not contiguous")
    return Sample(seed, doc, text, [tuple(chunk) for chunk in chunks], spans)


def generate_document(seed):
    rng = random.Random(seed)
    sections = []
    total_records = 0
    section_count = rng.randint(1, MAX_SECTIONS)
    for section_index in range(section_count):
        category = rng.choice((INBOUND, INBOUND, "outbound"))
        label = rng.choice(UNICODE_POOL)
        remaining_budget = MAX_TOTAL_RECORDS - total_records
        slots_left = section_count - section_index
        upper = min(MAX_RECORDS_PER_SECTION, max(1, remaining_budget - (slots_left - 1)))
        record_count = rng.randint(1, upper)
        records = []
        for record_index in range(record_count):
            record_id = "s{}r{}-{}".format(section_index, record_index, seed)
            items = [("id", record_id)]
            if rng.random() < 0.62:
                items.append(("label", rng.choice(UNICODE_POOL)))
            if rng.random() < 0.55:
                # A decoy nested object reusing the field name.
                items.append(("payload", {"registered": rng.choice((True, False))}))
            if rng.random() < 0.30:
                # A record-level decoy reusing the ancestor's field name.
                items.append(("category", rng.choice((INBOUND, "outbound", "internal"))))
            state = rng.choice(("true", "false", "missing", "true", "missing"))
            if state == "true":
                items.append(("registered", True))
            elif state == "false":
                items.append(("registered", False))
            tail = items[1:]
            rng.shuffle(tail)
            record = {items[0][0]: items[0][1]}
            for key, value in tail:
                record[key] = value
            records.append(record)
        total_records += record_count
        sections.append(
            {"category": category, "label": label, "records": records}
        )
    doc = {
        "batch": "import-sample-{}".format(seed),
        "note": UNICODE_MARKER,
        "sections": sections,
    }
    assert total_records <= MAX_TOTAL_RECORDS
    return doc


def generate_sample(seed):
    # One seed drives the document shape *and* the chunk plan.
    return build_sample(generate_document(seed), seed)


# ---------------------------------------------------------------------------
# In-memory receiver driven by ijson parse events
# ---------------------------------------------------------------------------


class _Frame:
    __slots__ = ("kind", "role", "data", "key", "parent", "section", "category")

    def __init__(self, kind, role, parent=None, section=None):
        self.kind = kind
        self.role = role
        self.data = {} if kind == "map" else []
        self.key = None
        self.parent = parent
        self.section = section
        self.category = None


@dataclass(frozen=True)
class Delivery:
    record_id: object
    status: str
    reason: object
    chunk_index: int
    event_index: int


class Receiver:
    """Accumulate decisions from ``ijson.parse`` events.

    Structural frames (rather than the prefix string alone) are used to attach
    fields to their true owner.  Two sibling sections and every record share
    the same ijson prefix, so prefix-keyed bookkeeping is exactly the bug this
    receiver must not have.
    """

    def __init__(self, chunk_source):
        self.chunk_source = chunk_source
        self.stack = []
        self.root = None
        self.accepted = []
        self.rejected = []
        self.deliveries = []
        self.event_index = -1

    def send(self, event):
        prefix, event_name, value = event
        self.event_index += 1
        if event_name in ("start_map", "start_array"):
            self._start(event_name)
        elif event_name == "map_key":
            self.stack[-1].key = value
        elif event_name in ("end_map", "end_array"):
            frame = self.stack.pop()
            if event_name == "end_map" and frame.role == "record":
                self._deliver(frame)
        else:
            frame = self.stack[-1]
            self._observe_scalar(prefix, value)
            if frame.kind == "map":
                frame.data[frame.key] = value
                if frame.role == "section" and frame.key == "category":
                    frame.category = value
            else:
                frame.data.append(value)

    def _start(self, event_name):
        kind = "map" if event_name == "start_map" else "array"
        parent = self.stack[-1] if self.stack else None
        if kind == "map":
            if parent is None:
                role = "root"
            elif parent.role == "sections":
                role = "section"
            elif parent.role == "records":
                role = "record"
            else:
                role = "other"
        else:
            if parent is not None and parent.role == "root" and parent.key == "sections":
                role = "sections"
            elif parent is not None and parent.role == "section" and parent.key == "records":
                role = "records"
            else:
                role = "other"

        section = None
        if role == "records":
            section = parent
        elif role == "record":
            section = parent.section

        frame = _Frame(kind, role, parent=parent, section=section)
        self._attach(frame, frame.data)
        self.stack.append(frame)

    def _attach(self, frame, value):
        parent = frame.parent
        if parent is None:
            self.root = value
        elif parent.kind == "array":
            parent.data.append(value)
        else:
            parent.data[parent.key] = value

    def _observe_scalar(self, prefix, value):
        """Hook for subclasses; the correct receiver ignores raw prefixes."""

    def _classify(self, frame):
        category = frame.section.category if frame.section is not None else None
        return decide(category, frame.data)

    def _deliver(self, frame):
        record = frame.data
        status, reason = self._classify(frame)
        delivery = Delivery(
            record.get("id"),
            status,
            reason,
            self.chunk_source.last_index,
            self.event_index,
        )
        self.deliveries.append(delivery)
        if status == ACCEPTED:
            self.accepted.append(record)
        else:
            self.rejected.append((record.get("id"), reason))

    def finish(self):
        """Called after the input is exhausted; the correct receiver is done."""


class BorrowingReceiver(Receiver):
    """A deliberately wrong receiver: it keys fields by ijson prefix.

    This is only used to prove that the harness detects (and shrinks) the
    sibling-borrowing failure class.  All records share the prefix
    ``sections.item.records.item``, so a missing ``registered`` quietly picks
    up the previous sibling's value.
    """

    def __init__(self, chunk_source):
        super().__init__(chunk_source)
        self._flat = {}

    def _observe_scalar(self, prefix, value):
        self._flat[prefix] = value

    def _classify(self, frame):
        category = self._flat.get("sections.item.category")
        registered_path = "sections.item.records.item.registered"
        if category != INBOUND:
            return REJECTED, REASON_CATEGORY
        if registered_path not in self._flat:
            return REJECTED, REASON_MISSING
        if self._flat[registered_path] is not True:
            return REJECTED, REASON_NOT_PASSED
        return ACCEPTED, None


class LateReceiver(Receiver):
    """A deliberately wrong receiver: records only surface when input ends.

    Decisions are still correct, but the first-visible delivery point is late,
    which violates the streaming contract without changing the classification.
    """

    def __init__(self, chunk_source):
        super().__init__(chunk_source)
        self._held = []

    def _deliver(self, frame):
        self._held.append((frame.data, self._classify(frame)))

    def finish(self):
        for record, (status, reason) in self._held:
            self.deliveries.append(
                Delivery(
                    record.get("id"),
                    status,
                    reason,
                    self.chunk_source.last_index,
                    self.event_index,
                )
            )
            if status == ACCEPTED:
                self.accepted.append(record)
            else:
                self.rejected.append((record.get("id"), reason))
        self._held = []


# ---------------------------------------------------------------------------
# Pull and push drivers over the same chunk plan
# ---------------------------------------------------------------------------


class _ChunkSource:
    def __init__(self, text, chunks):
        self.text = text
        self.chunks = chunks
        self.last_index = -1

    def __iter__(self):
        for index, (start, end) in enumerate(self.chunks):
            self.last_index = index
            yield self.text[start:end]


def consume_pull(sample, receiver_cls=Receiver):
    source = _ChunkSource(sample.text, sample.chunks)
    receiver = receiver_cls(source)
    reader = from_iter(iter(source))
    for event in py_backend.parse(reader):
        receiver.send(event)
    receiver.finish()
    return receiver


def consume_push(sample, receiver_cls=Receiver):
    source = _ChunkSource(sample.text, sample.chunks)
    receiver = receiver_cls(source)
    coro = py_backend.parse_coro(receiver)
    try:
        for chunk in source:
            coro.send(chunk)
    finally:
        coro.close()
    receiver.finish()
    return receiver


# ---------------------------------------------------------------------------
# Oracle and divergence report
# ---------------------------------------------------------------------------


def oracle(sample):
    outcomes = {}
    for span in sample.records:
        outcomes[span.record["id"]] = decide(span.section["category"], span.record)
    return outcomes


def _chunk_for_offset(chunks, offset):
    for index, (start, end) in enumerate(chunks):
        if start <= offset < end:
            return index
    raise AssertionError("offset {} outside document".format(offset))


@dataclass
class Report:
    problems: list
    classes: frozenset

    def format(self, sample):
        lines = ["import-receiver divergence:"]
        lines.extend("  - " + problem for problem in self.problems)
        lines.append("replay: " + replay_line(sample))
        return "\n".join(lines)


def _classify_mismatch(expected, actual):
    expected_status, expected_reason = expected
    actual_status, actual_reason = actual
    if expected_status == ACCEPTED and actual_status == REJECTED:
        return ("classification", "false_reject", actual_reason)
    if expected_status == REJECTED and actual_status == ACCEPTED:
        return ("classification", "false_accept", expected_reason)
    if expected_status == REJECTED and actual_status == REJECTED:
        return ("classification", "wrong_reason", expected_reason, actual_reason)
    return ("classification", "other")


def evaluate(sample, receiver_cls=Receiver):
    expected = oracle(sample)
    expected_order = [span.record["id"] for span in sample.records]
    expected_chunk = {
        span.record["id"]: _chunk_for_offset(sample.chunks, span.end)
        for span in sample.records
    }

    pull = consume_pull(sample, receiver_cls)
    push = consume_push(sample, receiver_cls)
    problems = []
    classes = set()

    for mode, receiver in (("pull", pull), ("push", push)):
        delivered_ids = [delivery.record_id for delivery in receiver.deliveries]
        if len(delivered_ids) != len(set(map(str, delivered_ids))):
            classes.add(("delivery", "duplicate"))
            problems.append("{}: duplicate deliveries {}".format(mode, delivered_ids))

        missing = set(expected) - set(delivered_ids)
        extra = set(delivered_ids) - set(expected)
        if missing:
            classes.add(("delivery", "missing"))
            problems.append("{}: records never delivered {}".format(mode, sorted(missing)))
        if extra:
            classes.add(("delivery", "extra"))
            problems.append("{}: unknown records delivered {}".format(mode, sorted(extra)))

        if delivered_ids != expected_order:
            classes.add(("delivery", "order"))
            problems.append(
                "{}: delivery order {} != {}".format(mode, delivered_ids, expected_order)
            )

        for delivery in receiver.deliveries:
            record_id = delivery.record_id
            if record_id not in expected:
                continue
            actual = (delivery.status, delivery.reason)
            if actual != expected[record_id]:
                mismatch = _classify_mismatch(expected[record_id], actual)
                classes.add(mismatch)
                problems.append(
                    "{}: record {} expected {} got {}".format(
                        mode, record_id, expected[record_id], actual
                    )
                )
            expected_index = expected_chunk[record_id]
            if delivery.chunk_index != expected_index:
                direction = "early" if delivery.chunk_index < expected_index else "late"
                classes.add(("delivery", direction))
                problems.append(
                    "{}: record {} first visible in chunk {} expected {}".format(
                        mode, record_id, delivery.chunk_index, expected_index
                    )
                )

        expected_accepted = [
            span.record for span in sample.records if expected[span.record["id"]][0] == ACCEPTED
        ]
        classification_ok = all(
            (delivery.status, delivery.reason) == expected.get(delivery.record_id)
            for delivery in receiver.deliveries
        ) and set(d.record_id for d in receiver.deliveries) == set(expected)
        if classification_ok and receiver.accepted != expected_accepted:
            classes.add(("payload", "mismatch"))
            problems.append("{}: accepted payloads do not match the oracle".format(mode))

    pull_signature = [
        (d.record_id, d.status, d.reason, d.chunk_index, d.event_index) for d in pull.deliveries
    ]
    push_signature = [
        (d.record_id, d.status, d.reason, d.chunk_index, d.event_index) for d in push.deliveries
    ]
    if pull_signature != push_signature:
        classes.add(("mode_mismatch", "pull_vs_push"))
        problems.append("pull and push consumption disagree")

    return Report(problems, frozenset(classes))


def assert_consistent(sample):
    """Fail with a shrunk, replayable case if the generator finds a divergence."""
    report = evaluate(sample)
    if not report.classes:
        return
    shrunk = shrink(sample, Receiver, report.classes)
    shrunk_report = evaluate(shrunk)
    if shrunk_report.classes == report.classes:
        pytest.fail("generated import-receiver divergence\n" + shrunk_report.format(shrunk))
    pytest.fail("generated import-receiver divergence\n" + report.format(sample))


# ---------------------------------------------------------------------------
# Shrinking, preserving the same divergence class
# ---------------------------------------------------------------------------


def _structural_candidates(doc):
    for section_index, section in enumerate(doc["sections"]):
        for record_index in range(len(section["records"])):
            candidate = copy.deepcopy(doc)
            del candidate["sections"][section_index]["records"][record_index]
            if not candidate["sections"][section_index]["records"]:
                del candidate["sections"][section_index]
            yield candidate

    if len(doc["sections"]) > 1:
        for section_index in range(len(doc["sections"])):
            candidate = copy.deepcopy(doc)
            del candidate["sections"][section_index]
            yield candidate

    for section_index, section in enumerate(doc["sections"]):
        for record_index, record in enumerate(section["records"]):
            for field in ("payload", "label", "score", "note"):
                if field in record:
                    candidate = copy.deepcopy(doc)
                    del candidate["sections"][section_index]["records"][record_index][field]
                    yield candidate


def _smaller(left, right):
    return (left.record_count, len(left.text)) < (right.record_count, len(right.text))


def shrink(sample, receiver_cls, target_classes):
    best = sample
    steps = 0
    improved = True
    while improved and steps < MAX_SHRINK_STEPS:
        improved = False
        for candidate_doc in _structural_candidates(best.doc):
            steps += 1
            if steps >= MAX_SHRINK_STEPS:
                break
            candidate = build_sample(candidate_doc, best.seed, best.meta.get("extra_cuts", 0))
            if evaluate(candidate, receiver_cls).classes != target_classes:
                continue
            if _smaller(candidate, best):
                best = candidate
                improved = True
                break

    for extra_cuts in range(best.meta.get("extra_cuts", 0) - 1, -1, -1):
        candidate = build_sample(best.doc, best.seed, extra_cuts)
        if evaluate(candidate, receiver_cls).classes != target_classes:
            break
        if len(candidate.chunks) <= len(best.chunks):
            best = candidate

    return best


# ---------------------------------------------------------------------------
# Replay log
# ---------------------------------------------------------------------------

REPLAY_PREFIX = "IJSON-IMPORT-REGRESSION "


def replay_line(sample):
    payload = {
        "seed": sample.seed,
        "doc": sample.doc,
        "chunks": [[start, end] for start, end in sample.chunks],
    }
    # A single line: json.dumps escapes newlines inside strings.
    return REPLAY_PREFIX + json.dumps(
        payload, ensure_ascii=False, separators=(",", ":")
    )


def replay_from_line(line):
    if not line.startswith(REPLAY_PREFIX):
        raise ValueError("not an import-receiver replay line")
    payload = json.loads(line[len(REPLAY_PREFIX):])
    return sample_from_doc_and_chunks(payload["doc"], payload["seed"], payload["chunks"])


RECEIVERS = {"correct": Receiver, "borrowing": BorrowingReceiver, "late": LateReceiver}


def _replay(argv):
    """Replay one failure line: ``[correct|borrowing|late] <line>``."""
    if len(argv) == 2:
        name, line = "correct", argv[1]
    elif len(argv) == 3:
        name, line = argv[1], argv[2]
    else:
        raise SystemExit("usage: test_import_receiver_regression [receiver] <replay line>")
    try:
        receiver_cls = RECEIVERS[name]
    except KeyError:
        raise SystemExit("unknown receiver {!r}".format(name))
    sample = replay_from_line(line)
    report = evaluate(sample, receiver_cls)
    for problem in report.problems:
        print(problem)
    print("divergence classes:", sorted(report.classes))


if __name__ == "__main__":
    import sys

    _replay(sys.argv)


# ---------------------------------------------------------------------------
# Hand-built contract checks (independent of the seeded generator)
# ---------------------------------------------------------------------------


def _contract_doc():
    return {
        "batch": "contract",
        "note": UNICODE_MARKER,
        "sections": [
            {
                "category": "outbound",
                "records": [
                    {"id": "category-first"},
                    {"id": "outbound-claims-inbound", "category": "inbound", "registered": True},
                ],
            },
            {
                "category": INBOUND,
                "records": [
                    {"id": "missing", "payload": {"registered": True}},
                    {"id": "not-passed", "registered": False},
                    {"id": "accepted", "registered": True},
                    {"id": "inbound-claims-outbound", "category": "outbound", "registered": True},
                    {"id": "nested-category", "payload": {"category": "outbound"}, "registered": True},
                ],
            },
            {
                "category": INBOUND,
                "records": [
                    {"id": "donor", "registered": True},
                    {"id": "recipient"},
                    {"id": "nested-decoy", "payload": {"registered": True}},
                ],
            },
        ],
    }


def test_reason_order_and_scoping_contract():
    sample = build_sample(_contract_doc(), seed=0, extra_cuts=2)
    expected = oracle(sample)
    assert expected["category-first"] == (REJECTED, REASON_CATEGORY)
    assert expected["outbound-claims-inbound"] == (REJECTED, REASON_CATEGORY)
    assert expected["missing"] == (REJECTED, REASON_MISSING)
    assert expected["not-passed"] == (REJECTED, REASON_NOT_PASSED)
    assert expected["accepted"] == (ACCEPTED, None)
    assert expected["inbound-claims-outbound"] == (ACCEPTED, None)
    assert expected["nested-category"] == (ACCEPTED, None)
    assert expected["recipient"] == (REJECTED, REASON_MISSING)
    assert expected["nested-decoy"] == (REJECTED, REASON_MISSING)

    report = evaluate(sample)
    assert report.classes == frozenset(), report.format(sample)
    for mode in (consume_pull(sample), consume_push(sample)):
        assert mode.rejected == [
            ("category-first", REASON_CATEGORY),
            ("outbound-claims-inbound", REASON_CATEGORY),
            ("missing", REASON_MISSING),
            ("not-passed", REASON_NOT_PASSED),
            ("recipient", REASON_MISSING),
            ("nested-decoy", REASON_MISSING),
        ]


def test_builder_roundtrips_through_json():
    sample = generate_sample(0)
    assert json.loads(sample.text.decode("utf-8")) == sample.doc
    for span in sample.records:
        assert sample.text[span.start:span.start + 1] == b"{"
        assert sample.text[span.end:span.end + 1] == b"}"


def test_one_seed_pins_shape_and_plan_and_coverage():
    for seed in SEEDS:
        first = generate_sample(seed)
        second = generate_sample(seed)
        assert first.text == second.text
        assert first.chunks == second.chunks
        assert first.record_count <= MAX_TOTAL_RECORDS
        assert len(first.chunks) <= MAX_CHUNKS
        utf8_cut = first.meta["utf8_cut"]
        assert utf8_cut in first.meta["boundaries"]
        # The cut really falls between bytes of one multi-byte character.
        assert 0x80 <= first.text[utf8_cut] <= 0xBF
        assert first.text[utf8_cut - 1] >= 0xC0
        for cut in first.meta["object_cuts"]:
            assert cut in first.meta["boundaries"]


def test_corpus_covers_every_outcome():
    outcomes = set()
    for seed in SEEDS:
        outcomes.update(oracle(generate_sample(seed)).values())
    assert (ACCEPTED, None) in outcomes
    assert (REJECTED, REASON_CATEGORY) in outcomes
    assert (REJECTED, REASON_MISSING) in outcomes
    assert (REJECTED, REASON_NOT_PASSED) in outcomes


@pytest.mark.parametrize("seed", SEEDS)
def test_python_backend_pull_and_push_match_reference(seed):
    assert_consistent(generate_sample(seed))


def _classification_signature(receiver):
    return sorted(
        (delivery.record_id, delivery.status, delivery.reason)
        for delivery in receiver.deliveries
    )


def test_whole_sample_matches_chunked_push():
    """The un-split sample and the chunked push must classify identically."""
    for seed in SEEDS:
        sample = generate_sample(seed)
        whole = sample_from_doc_and_chunks(
            sample.doc, sample.seed, [[0, len(sample.text)]]
        )
        whole_receiver = consume_pull(whole)
        chunked_push = consume_push(sample)
        assert _classification_signature(whole_receiver) == _classification_signature(chunked_push)
        assert evaluate(whole).classes == frozenset()


def test_no_record_is_visible_before_its_closing_chunk():
    for seed in SEEDS:
        sample = generate_sample(seed)
        for span in sample.records:
            brace_chunk = _chunk_for_offset(sample.chunks, span.end)
            source = _ChunkSource(sample.text, sample.chunks)
            receiver = Receiver(source)
            coro = py_backend.parse_coro(receiver)
            try:
                for index, chunk in enumerate(source):
                    if index >= brace_chunk:
                        break
                    coro.send(chunk)
                visible_ids = {delivery.record_id for delivery in receiver.deliveries}
                assert span.record["id"] not in visible_ids
                coro.send(sample.text[sample.chunks[brace_chunk][0]:sample.chunks[brace_chunk][1]])
                visible_ids = {delivery.record_id for delivery in receiver.deliveries}
                assert span.record["id"] in visible_ids
            finally:
                try:
                    coro.close()
                except Exception:
                    pass  # the document is deliberately truncated in this probe


def test_harness_detects_shrinks_and_replays_sibling_borrowing():
    sample = build_sample(_contract_doc(), seed=0, extra_cuts=MAX_EXTRA_CUTS)
    report = evaluate(sample, BorrowingReceiver)
    target = report.classes
    assert target, "the borrowing receiver should diverge"
    assert ("classification", "false_accept", REASON_MISSING) in target
    # The correct receiver accepts the same document without a divergence.
    assert evaluate(sample, Receiver).classes == frozenset()

    shrunk = shrink(sample, BorrowingReceiver, target)
    shrunk_report = evaluate(shrunk, BorrowingReceiver)
    assert shrunk_report.classes == target, shrunk_report.format(shrunk)
    assert _smaller(shrunk, sample), "shrinking made no structural progress"
    assert evaluate(shrunk, Receiver).classes == frozenset()

    line = replay_line(shrunk)
    assert "\n" not in line
    restored = replay_from_line(line)
    assert restored.text == shrunk.text
    assert restored.chunks == shrunk.chunks
    assert evaluate(restored, BorrowingReceiver).classes == target


def test_harness_preserves_first_visible_lateness_class():
    sample = build_sample(_contract_doc(), seed=0, extra_cuts=MAX_EXTRA_CUTS)
    report = evaluate(sample, LateReceiver)
    target = report.classes
    assert ("delivery", "late") in target
    assert evaluate(sample, Receiver).classes == frozenset()

    shrunk = shrink(sample, LateReceiver, target)
    shrunk_report = evaluate(shrunk, LateReceiver)
    assert shrunk_report.classes == target, shrunk_report.format(shrunk)
    assert _smaller(shrunk, sample)
    assert evaluate(shrunk, Receiver).classes == frozenset()

    restored = replay_from_line(replay_line(shrunk))
    assert evaluate(restored, LateReceiver).classes == target


def test_replay_line_reconstructs_exact_chunks():
    sample = generate_sample(3)
    restored = replay_from_line(replay_line(sample))
    assert restored.text == sample.text
    assert restored.chunks == sample.chunks
    assert [span.end for span in restored.records] == [span.end for span in sample.records]
