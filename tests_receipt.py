"""Deterministic-seed tests for read receipts on chunked input sources.

Scenario: the receiving end may show an evidence preview only after the
input stream has been read to completion.  After the switch to chunked
(short) reads, a faulty source emits its receipt before the end of the
stream has been confirmed.  This module reproduces that situation with a
fixed seed so a reviewer can determine exactly at which read the receipt
went out early.

Only benign input is generated: plain tags and normal character data.
"""

from __future__ import print_function

import random
import re
import string
import unittest

from xml.sax.handler import ContentHandler

from defusedxml import ElementTree, sax

# Fixed seed: replaying the suite with this seed reproduces every read,
# every outward event and every receipt exactly.
SEED = 20261130

MAX_DEPTH = 3
TAG_CHARS = string.ascii_lowercase
TEXT_CHARS = string.ascii_letters + string.digits + " .,;:-_"


def _random_tag(rng):
    return "".join(rng.choice(TAG_CHARS) for _ in range(rng.randint(3, 8)))


def _random_text(rng):
    return "".join(rng.choice(TEXT_CHARS) for _ in range(rng.randint(4, 24)))


def _build_element(rng, depth):
    tag = _random_tag(rng)
    body = [_random_text(rng)]
    if depth < MAX_DEPTH:
        for _ in range(rng.randint(0, 3)):
            body.append(_build_element(rng, depth + 1))
            if rng.random() < 0.5:
                body.append(_random_text(rng))
    return "<{0}>{1}</{0}>".format(tag, "".join(body))


def generate_input(seed=SEED):
    """Return (payload_bytes, slice_size) for *seed*, fully deterministic.

    The payload contains nothing but ordinary elements and normal
    character data; slice_size is the short-read chunk served per call.
    """
    rng = random.Random(seed)
    children = [_build_element(rng, 1) for _ in range(rng.randint(4, 8))]
    xml = "<root>{0}</root>".format("".join(children))
    slice_size = rng.randint(5, 17)
    return xml.encode("utf-8"), slice_size


class ReceiptStateMachine:
    """Decides when a read receipt may be emitted for a chunked input.

    States: streaming -> paused (and back), streaming -> cancelled,
    streaming -> complete (read to the end).  A receipt is allowed only
    in the complete state.
    """

    STREAMING = "streaming"
    PAUSED = "paused"
    CANCELLED = "cancelled"
    COMPLETE = "complete"

    def __init__(self, expected_length):
        self.expected_length = expected_length
        self.consumed = 0
        self.state = self.STREAMING

    def observe_read(self, returned):
        """Advance the machine with the number of bytes a read returned."""
        if self.state in (self.CANCELLED, self.COMPLETE, self.PAUSED):
            return self.state
        if returned > 0:
            self.consumed += returned
            if self.consumed > self.expected_length:
                self.state = self.CANCELLED
        else:
            if self.consumed == self.expected_length:
                self.state = self.COMPLETE
            else:
                self.state = self.CANCELLED
        return self.state

    def pause(self):
        if self.state == self.STREAMING:
            self.state = self.PAUSED

    def resume(self):
        if self.state == self.PAUSED:
            self.state = self.STREAMING

    def cancel(self):
        self.state = self.CANCELLED

    def receipt_allowed(self):
        return self.state == self.COMPLETE


class ReceiptReport:
    """Timeline of one seeded run: reads, outward events, receipts."""

    def __init__(self, seed, habit):
        self.seed = seed
        self.habit = habit
        self.reads = []
        self.outward_events = []
        self.receipts = []

    def record_read(self, index, requested, returned, state):
        self.reads.append((index, requested, returned, state))

    def record_outward(self, label, read_index):
        self.outward_events.append((label, read_index))

    def record_receipt(self, read_index, state):
        self.receipts.append((read_index, state))

    @property
    def first_outward(self):
        """The first event that truly leaves the parser for the consumer."""
        if self.outward_events:
            return self.outward_events[0]
        return None

    @property
    def receipt_read_index(self):
        if self.receipts:
            return self.receipts[0][0]
        return None

    @property
    def complete_read_index(self):
        for index, _requested, _returned, state in self.reads:
            if state == ReceiptStateMachine.COMPLETE:
                return index
        return None

    @property
    def early_receipt(self):
        receipt = self.receipt_read_index
        complete = self.complete_read_index
        return receipt is not None and complete is not None and receipt < complete

    def summary(self):
        first = self.first_outward
        first_text = "{0}@{1}".format(*first) if first else "none"
        return (
            "seed={0} habit={1} reads={2} first_outward={3} "
            "receipt@{4} complete@{5} early={6}".format(
                self.seed,
                self.habit,
                len(self.reads),
                first_text,
                self.receipt_read_index,
                self.complete_read_index,
                self.early_receipt,
            )
        )


class ShortReadStandIn:
    """File-like byte source serving a seeded payload in short reads.

    Emits its receipt only once the receipt state machine confirms the
    stream has been read to completion.
    """

    habit = "generic"

    def __init__(self, payload, slice_size, machine, report):
        self._payload = payload
        self._slice_size = slice_size
        self._machine = machine
        self._report = report
        self._offset = 0
        self.read_count = 0
        self._receipt_sent = False

    def read(self, size=-1):
        index = self.read_count
        self.read_count += 1
        if size == 0:
            # Zero-length probe, not an end-of-stream signal.
            chunk = b""
            state = self._machine.state
        elif self._offset >= len(self._payload):
            chunk = b""
            state = self._machine.observe_read(0)
        else:
            limit = min(self._offset + self._slice_size, len(self._payload))
            if size is not None and size >= 0:
                limit = min(limit, self._offset + size)
            chunk = self._payload[self._offset : limit]
            self._offset = limit
            state = self._machine.observe_read(len(chunk))
        self._report.record_read(index, size, len(chunk), state)
        self._maybe_send_receipt(index)
        return chunk

    def close(self):
        pass

    def _maybe_send_receipt(self, index):
        if not self._receipt_sent and self._machine.receipt_allowed():
            self._receipt_sent = True
            self._report.record_receipt(index, self._machine.state)


class SaxShortReadStandIn(ShortReadStandIn):
    """Stand-in matching defusedxml.sax's fixed-bufsize read habit."""

    habit = "sax"


class ElementTreeShortReadStandIn(ShortReadStandIn):
    """Stand-in matching defusedxml.ElementTree's read-whole habit."""

    habit = "elementtree"


class EarlyReceiptStandIn(ShortReadStandIn):
    """Faulty stand-in: confirms as soon as the last byte is served.

    The receipt goes out before the stream has reported end-of-input,
    which is exactly the chunked-mode regression under test.
    """

    habit = "early"

    def _maybe_send_receipt(self, index):
        if not self._receipt_sent and self._offset >= len(self._payload):
            self._receipt_sent = True
            self._report.record_receipt(index, self._machine.state)


class _RecordingHandler(ContentHandler):
    """Stamps every SAX callback with the number of reads issued so far."""

    def __init__(self, standin, report):
        self._standin = standin
        self._report = report

    def _stamp(self, label):
        self._report.record_outward(label, self._standin.read_count)

    def startDocument(self):
        self._stamp("startDocument")

    def startElement(self, name, attrs):
        self._stamp("startElement:" + name)

    def endDocument(self):
        self._stamp("endDocument")


def run_sax(seed=SEED, standin_cls=SaxShortReadStandIn):
    payload, slice_size = generate_input(seed)
    machine = ReceiptStateMachine(len(payload))
    report = ReceiptReport(seed, standin_cls.habit)
    standin = standin_cls(payload, slice_size, machine, report)
    sax.parse(standin, _RecordingHandler(standin, report))
    return report


def run_elementtree(seed=SEED, standin_cls=ElementTreeShortReadStandIn):
    payload, slice_size = generate_input(seed)
    machine = ReceiptStateMachine(len(payload))
    report = ReceiptReport(seed, standin_cls.habit)
    standin = standin_cls(payload, slice_size, machine, report)
    tree = ElementTree.parse(standin)
    report.record_outward("root:" + tree.getroot().tag, standin.read_count)
    return report


def offending_read_for_seed(seed=SEED):
    """Replay the seeded SAX run and return the early receipt's read index."""
    return run_sax(seed, standin_cls=EarlyReceiptStandIn).receipt_read_index


class TestSeededPayload(unittest.TestCase):
    def test_deterministic(self):
        self.assertEqual(generate_input(SEED), generate_input(SEED))
        self.assertNotEqual(generate_input(SEED), generate_input(SEED + 1))

    def test_only_normal_tags_and_characters(self):
        payload, _slice_size = generate_input(SEED)
        text = payload.decode("utf-8")
        self.assertNotIn("<!", text)
        self.assertNotIn("&", text)
        self.assertNotIn("]]>", text)
        tags = re.findall(r"<([^>]+)>", text)
        self.assertTrue(tags)
        for tag in tags:
            self.assertRegex(tag, r"^/?[a-z]+$")

    def test_payload_requires_multiple_reads(self):
        payload, slice_size = generate_input(SEED)
        self.assertGreater(len(payload), slice_size * 4)


class TestReceiptStateMachine(unittest.TestCase):
    def test_complete_allows_receipt(self):
        machine = ReceiptStateMachine(10)
        machine.observe_read(6)
        machine.observe_read(4)
        self.assertFalse(machine.receipt_allowed())
        machine.observe_read(0)
        self.assertEqual(machine.state, ReceiptStateMachine.COMPLETE)
        self.assertTrue(machine.receipt_allowed())

    def test_pause_blocks_receipt_until_resumed(self):
        machine = ReceiptStateMachine(4)
        machine.observe_read(2)
        machine.pause()
        self.assertEqual(machine.state, ReceiptStateMachine.PAUSED)
        self.assertFalse(machine.receipt_allowed())
        machine.resume()
        machine.observe_read(2)
        machine.observe_read(0)
        self.assertTrue(machine.receipt_allowed())

    def test_cancel_blocks_receipt(self):
        machine = ReceiptStateMachine(4)
        machine.observe_read(2)
        machine.cancel()
        self.assertEqual(machine.state, ReceiptStateMachine.CANCELLED)
        self.assertFalse(machine.receipt_allowed())
        machine.observe_read(0)
        self.assertFalse(machine.receipt_allowed())

    def test_truncated_stream_is_cancelled_not_complete(self):
        machine = ReceiptStateMachine(10)
        machine.observe_read(4)
        machine.observe_read(0)
        self.assertEqual(machine.state, ReceiptStateMachine.CANCELLED)
        self.assertFalse(machine.receipt_allowed())


class TestReceiptOrdering(unittest.TestCase):
    def test_sax_receipt_waits_for_read_complete(self):
        report = run_sax()
        self.assertFalse(report.early_receipt)
        self.assertEqual(report.receipt_read_index, report.complete_read_index)
        label, at = report.first_outward
        self.assertTrue(label.startswith("start"))
        self.assertLess(at, report.receipt_read_index)

    def test_elementtree_receipt_waits_for_read_complete(self):
        report = run_elementtree()
        self.assertFalse(report.early_receipt)
        self.assertEqual(report.receipt_read_index, report.complete_read_index)
        label, at = report.first_outward
        self.assertTrue(label.startswith("root:"))
        self.assertGreaterEqual(at, report.receipt_read_index)

    def test_sax_habit_is_one_fixed_read_size(self):
        report = run_sax()
        requested = {req for _i, req, _n, _s in report.reads if req}
        self.assertEqual(len(requested), 1)

    def test_elementtree_habit_is_one_fixed_read_size(self):
        report = run_elementtree()
        requested = {req for _i, req, _n, _s in report.reads if req}
        self.assertEqual(len(requested), 1)


class TestEarlyReceiptStandIn(unittest.TestCase):
    def test_early_receipt_flagged_before_read_complete(self):
        report = run_sax(standin_cls=EarlyReceiptStandIn)
        self.assertTrue(report.early_receipt)
        self.assertEqual(report.receipt_read_index, report.complete_read_index - 1)
        _index, state = report.receipts[0]
        self.assertNotEqual(state, ReceiptStateMachine.COMPLETE)

    def test_early_receipt_flagged_for_elementtree_habit(self):
        report = run_elementtree(standin_cls=EarlyReceiptStandIn)
        self.assertTrue(report.early_receipt)
        self.assertEqual(report.receipt_read_index, report.complete_read_index - 1)

    def test_seed_pinpoints_the_offending_read(self):
        first = run_sax(standin_cls=EarlyReceiptStandIn)
        second = run_sax(standin_cls=EarlyReceiptStandIn)
        self.assertEqual(first.summary(), second.summary())
        self.assertEqual(first.receipt_read_index, offending_read_for_seed(SEED))


if __name__ == "__main__":
    unittest.main()
