import hashlib
import json
import tracemalloc
from unittest import TestCase

from json_stream.qualification import (
    ALLOWED,
    DENIED,
    PENDING,
    QualificationPolicy,
    SpilledText,
    qualify_records,
    qualify_scopes,
    qualify_stream,
)

MiB = 1024 * 1024
MARKER = "APPROVAL_HEADER_LAST_042_MARKER"
ORDERS = (
    "qualification_first",
    "explanation_first",
    "mixed",
)


def chunk_bytes(data, size):
    return [data[index : index + size] for index in range(0, len(data), size)]


def build_record(order, status, explanation_size=256):
    explanation = MARKER + ("x" * max(0, explanation_size - len(MARKER)))
    qualification = {
        ALLOWED: True,
        DENIED: False,
        PENDING: "pending",
    }[status]
    fields = {
        "id": "approval-042",
        "public": 42,
        "title": "field order invariant",
        "explanation": explanation,
        "qualification": qualification,
    }
    order_keys = {
        "qualification_first": ("id", "qualification", "title", "explanation", "public"),
        "explanation_first": ("explanation", "id", "public", "title", "qualification"),
        "mixed": ("title", "explanation", "qualification", "id", "public"),
    }[order]
    ordered = {key: fields[key] for key in order_keys}
    return json.dumps(ordered, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


class QualificationGateTests(TestCase):
    def test_classifies_formal_and_unknown_qualification(self):
        cases = [
            (True, ALLOWED),
            (False, DENIED),
            ("approved", ALLOWED),
            ("REJECTED", DENIED),
            ("in_review", PENDING),
            ({"status": "approved", "formal": True, "evidence": "cert-1"}, ALLOWED),
            ({"status": "approved", "formal": False}, PENDING),
            ({"status": "needs_evidence"}, PENDING),
            ([True, False], PENDING),
        ]
        for value, expected in cases:
            with self.subTest(value=value):
                records = list(qualify_records([{"qualification": value}]))
                self.assertEqual(records[0].status, expected)

    def test_field_order_and_chunk_size_do_not_change_decision_or_visible_fields(self):
        policy = QualificationPolicy(inline_limit=1024)
        for status in (ALLOWED, DENIED, PENDING):
            signatures = {}
            for order in ORDERS:
                raw = build_record(order, status, explanation_size=512)
                for chunk_size in (1, 2, 3, 7, 16, 64, 256, 1024):
                    with self.subTest(status=status, order=order, chunk_size=chunk_size):
                        records = list(qualify_stream(iter(chunk_bytes(raw, chunk_size)), policy))
                        self.assertEqual(len(records), 1)
                        record = records[0]
                        self.assertEqual(record.status, status)
                        self.assertEqual(record.record_id, "approval-042")
                        self.assertEqual(list(record.visible_fields), sorted(record.visible_fields))
                        if status == ALLOWED:
                            self.assertEqual(
                                record.read_field("explanation"),
                                MARKER + "x" * (512 - len(MARKER)),
                            )
                            self.assertEqual(record.visible_fields["public"], 42)
                        else:
                            self.assertIn("explanation", record.withheld_fields)
                            self.assertNotIn("explanation", record.visible_fields)
                            self.assertEqual(record.visible_fields["public"], 42)
                            public_json = json.dumps(record.to_dict(), ensure_ascii=False)
                            self.assertNotIn(MARKER, public_json)
                        signature = json.dumps(
                            record.visible_fields,
                            ensure_ascii=False,
                            sort_keys=True,
                            default=lambda value: getattr(value, "sha256", str(value)),
                        )
                        signatures.setdefault(order, signature)
                        self.assertEqual(signatures[order], signature)
            self.assertEqual(len(set(signatures.values())), 1)

    def test_unicode_escapes_and_multibyte_chunk_boundaries(self):
        record = {
            "id": "中文-042",
            "qualification": "approved",
            "explanation": 'a\\"b\\c\n\t\u4e2d\u00e9 😀',
            "public": None,
        }
        raw = json.dumps(record, ensure_ascii=False, separators=(",", ":")).encode()
        for chunk_size in list(range(1, 64)) + [127, 128, 255, 256, 4096]:
            with self.subTest(chunk_size=chunk_size):
                parsed = list(qualify_stream(iter(chunk_bytes(raw, chunk_size))))[0]
                self.assertEqual(parsed.status, ALLOWED)
                self.assertEqual(parsed.record_id, "中文-042")
                self.assertEqual(parsed.read_field("explanation"), record["explanation"])

    def test_six_mib_explanation_positions_and_block_replay(self):
        size = 6 * MiB
        expected = MARKER + ("x" * (size - len(MARKER)))
        expected_hash = hashlib.sha256(expected.encode("utf-8")).hexdigest()
        policy = QualificationPolicy()

        for order in ORDERS:
            raw = build_record(order, ALLOWED, size)
            for chunk_size in (1, 16, 4096, 16 * 1024):
                with self.subTest(order=order, chunk_size=chunk_size):
                    record = list(qualify_stream(iter(chunk_bytes(raw, chunk_size)), policy))[0]
                    self.assertEqual(record.status, ALLOWED)
                    field = record.visible_fields["explanation"]
                    self.assertIsInstance(field, SpilledText)
                    self.assertEqual(field.size, size)
                    self.assertEqual(field.sha256, expected_hash)
                    record.close()

        for status in (DENIED, PENDING):
            for order in ("qualification_first", "explanation_first"):
                raw = build_record(order, status, size)
                for chunk_size in (1, 16 * 1024):
                    with self.subTest(status=status, order=order, chunk_size=chunk_size):
                        record = list(qualify_stream(iter(chunk_bytes(raw, chunk_size)), policy))[0]
                        self.assertEqual(record.status, status)
                        self.assertIn("explanation", record.withheld_fields)
                        self.assertNotIn("explanation", record.visible_fields)
                        self.assertNotIn(MARKER, json.dumps(record.to_dict(), ensure_ascii=False))
                        record.close()

    def test_gate_extra_traced_memory_stays_below_two_mib(self):
        raw = build_record("explanation_first", ALLOWED, 6 * MiB)
        chunks = chunk_bytes(raw, 16 * 1024)
        tracemalloc.start()
        try:
            tracemalloc.reset_peak()
            record = list(qualify_stream(iter(chunks), QualificationPolicy()))[0]
            _, peak = tracemalloc.get_traced_memory()
            self.assertLess(peak, 2 * MiB, peak)
            record.close()
        finally:
            tracemalloc.stop()

    def test_early_close_reports_missing_evidence_and_next_scope_continues(self):
        truncated = b'{"id":"scope-1","explanation":"' + b"z" * 128 + b'","qualification":'
        complete = build_record("qualification_first", ALLOWED, 128)
        scopes = [
            iter(chunk_bytes(truncated, 7)),
            iter(chunk_bytes(complete, 7)),
        ]
        records = list(qualify_scopes(scopes))
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0].status, PENDING)
        self.assertTrue(records[0].truncated)
        self.assertIn("input_closed_before_record_complete", records[0].reasons)
        self.assertEqual(records[1].status, ALLOWED)
        self.assertEqual(records[1].record_id, "approval-042")

    def test_decoded_mappings_use_same_rules(self):
        records = [
            {"id": "a", "qualification": True, "explanation": "public after grant"},
            {"id": "b", "qualification": False, "explanation": "secret"},
        ]
        projected = list(qualify_records(records))
        self.assertEqual([record.status for record in projected], [ALLOWED, DENIED])
        self.assertEqual(projected[0].read_field("explanation"), "public after grant")
        self.assertIn("explanation", projected[1].withheld_fields)
