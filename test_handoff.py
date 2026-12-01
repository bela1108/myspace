"""Tests for the reusable safe-parse handoff layer.

Run with either::

    .venv/bin/python test_handoff.py
    .venv/bin/python -m unittest test_handoff -v

The tests pin the archive-platform contract:

* every handoff binds a source summary, completion status and effective
  policy;
* truncated event streams are preview-only but keep the first nodes readable;
* formal merge explicitly rejects preview handoffs;
* DOM return semantics of the existing entries stay unchanged;
* the defused security refusals still propagate.
"""

from __future__ import print_function

import hashlib
import json
import os
import tempfile
import unittest

from pyexpat import ExpatError

import defusedxml
from defusedxml import minidom
from defusedxml.common import (
    DefusedXmlException,
    DTDForbidden,
    EntitiesForbidden,
    ExternalReferenceForbidden,
)
from defusedxml.handoff import (
    ENTRY_DOM,
    ENTRY_EVENTS,
    HandoffLedger,
    HandoffRejected,
    HandoffStatus,
    HandoffResult,
    ParseHandoff,
    SafetyPolicy,
    SourceSummary,
    admit_source,
    dom_element_text,
    merge_handoff,
    parse_handoff,
    parse_handoff_file,
)

COMPLETE_XML = """<?xml version="1.0" encoding="utf-8"?>
<archive platform="档案平台" batch="20261202">
  <record id="rec-001"><title>第一批卷宗</title><pages>12</pages></record>
  <record id="rec-002"><title>第二批卷宗</title><pages>30</pages></record>
  <record id="rec-003"><title>第三批卷宗</title><pages>7</pages></record>
</archive>
"""

BROKEN_XML = """<?xml version="1.0" encoding="utf-8"?>
<archive platform="档案平台" batch="20261202">
  <record id="rec-001"><title>第一批卷宗</title><pages>12</pages></record>
  <record id="rec-002"><title>第二批卷宗</title><pages>30</pages></record>
  <record id="rec-003"><title>第三批卷宗</title><pages>7</pages></record>
  <record id="rec-004"><title>第四批卷宗</title>
"""

SIMPLE_XML = "<archive><record id='a'>alpha</record><record id='b'>beta</record></archive>"


class SourceSummaryTests(unittest.TestCase):
    def test_digest_matches_sha256_of_bytes(self):
        raw = COMPLETE_XML.encode("utf-8")
        summary = SourceSummary.of_bytes(raw)
        self.assertEqual(summary.algorithm, "sha256")
        self.assertEqual(summary.digest, hashlib.sha256(raw).hexdigest())
        self.assertEqual(summary.size, len(raw))
        self.assertEqual(
            summary.fingerprint(),
            "sha256:{0}:{1}".format(len(raw), hashlib.sha256(raw).hexdigest()),
        )
        self.assertEqual(
            summary.to_dict(),
            {
                "algorithm": "sha256",
                "digest": hashlib.sha256(raw).hexdigest(),
                "size": len(raw),
            },
        )

    def test_bytearray_accepted(self):
        summary = SourceSummary.of_bytes(bytearray(b"<root/>"))
        self.assertEqual(summary.size, 7)
        self.assertEqual(
            summary.digest,
            hashlib.sha256(b"<root/>").hexdigest(),
        )


class SafetyPolicyTests(unittest.TestCase):
    def test_defaults_match_dom_entry(self):
        policy = SafetyPolicy()
        self.assertFalse(policy.forbid_dtd)
        self.assertTrue(policy.forbid_entities)
        self.assertTrue(policy.forbid_external)
        self.assertEqual(
            policy.as_kwargs(),
            {
                "forbid_dtd": False,
                "forbid_entities": True,
                "forbid_external": True,
            },
        )
        # The DOM entry (defusedxml.minidom) carries the same defaults.
        import inspect

        signature = inspect.signature(minidom.parseString)
        self.assertEqual(signature.parameters["forbid_dtd"].default, False)
        self.assertEqual(signature.parameters["forbid_entities"].default, True)
        self.assertEqual(signature.parameters["forbid_external"].default, True)

    def test_fingerprint_binds_effective_switches(self):
        base = SafetyPolicy().fingerprint()
        self.assertEqual(base, "dtd=0|entities=1|external=1")
        self.assertNotEqual(SafetyPolicy(forbid_dtd=True).fingerprint(), base)
        self.assertNotEqual(SafetyPolicy(forbid_entities=False).fingerprint(), base)
        self.assertNotEqual(SafetyPolicy(forbid_external=False).fingerprint(), base)
        self.assertEqual(
            SafetyPolicy(
                forbid_dtd=True, forbid_entities=True, forbid_external=True
            ).fingerprint(),
            "dtd=1|entities=1|external=1",
        )

    def test_from_mapping_accepts_policy_and_mapping(self):
        policy = SafetyPolicy(forbid_dtd=True)
        self.assertIs(SafetyPolicy.from_mapping(policy), policy)
        mapped = SafetyPolicy.from_mapping({"forbid_dtd": True, "forbid_entities": False})
        self.assertTrue(mapped.forbid_dtd)
        self.assertFalse(mapped.forbid_entities)
        self.assertTrue(mapped.forbid_external)


class DomHandoffTests(unittest.TestCase):
    def test_complete_handoff_binds_all_three_claims(self):
        handoff = parse_handoff(COMPLETE_XML, entry=ENTRY_DOM)
        self.assertIsInstance(handoff, ParseHandoff)
        self.assertEqual(handoff.status, HandoffStatus.COMPLETE)
        self.assertTrue(handoff.complete)
        self.assertFalse(handoff.preview_only)
        self.assertEqual(handoff.entry, ENTRY_DOM)

        raw = COMPLETE_XML.encode("utf-8")
        self.assertEqual(handoff.source.digest, hashlib.sha256(raw).hexdigest())
        self.assertEqual(handoff.source.size, len(raw))
        self.assertEqual(handoff.policy, SafetyPolicy())
        self.assertIsNone(handoff.error)

        # The DOM payload is a real minidom Document, exactly as the legacy
        # DOM entry returns.
        from xml.dom.minidom import Document

        self.assertIsInstance(handoff.document, Document)
        records = handoff.document.getElementsByTagName("record")
        self.assertEqual(len(records), 3)
        self.assertEqual(handoff.element_count, len(handoff.document.getElementsByTagName("*")))
        self.assertEqual(handoff.require_complete(), handoff)

    def test_bytes_input_and_explicit_policy(self):
        handoff = parse_handoff(
            SIMPLE_XML.encode("utf-8"),
            entry=ENTRY_DOM,
            forbid_dtd=True,
            forbid_entities=False,
            forbid_external=False,
        )
        self.assertTrue(handoff.complete)
        self.assertEqual(
            handoff.policy.fingerprint(),
            "dtd=1|entities=0|external=0",
        )
        self.assertEqual(
            [node.getAttribute("id") for node in handoff.preview_elements("record")],
            ["a", "b"],
        )

    def test_legacy_dom_return_semantics_are_unchanged(self):
        # Existing DOM API still returns a Document for valid input.
        document = minidom.parseString(SIMPLE_XML)
        from xml.dom.minidom import Document

        self.assertIsInstance(document, Document)
        self.assertEqual(len(document.getElementsByTagName("record")), 2)
        # Truncated input still raises the stdlib expat error from the
        # legacy entry (the handoff layer is additive, not a replacement).
        with self.assertRaises(ExpatError):
            minidom.parseString(BROKEN_XML)

    def test_unknown_entry_and_bad_source(self):
        with self.assertRaises(ValueError):
            parse_handoff(SIMPLE_XML, entry="archive")
        with self.assertRaises(TypeError):
            parse_handoff(12345)


class TruncatedPreviewTests(unittest.TestCase):
    def setUp(self):
        self.handoff = parse_handoff(BROKEN_XML, entry=ENTRY_DOM)

    def test_broken_stream_is_marked_preview(self):
        self.assertEqual(self.handoff.status, HandoffStatus.PREVIEW)
        self.assertFalse(self.handoff.complete)
        self.assertTrue(self.handoff.preview_only)
        self.assertIsNotNone(self.handoff.error)
        self.assertIn("no element found", self.handoff.error)
        # Source and policy are still bound to the interrupted result.
        self.assertEqual(
            self.handoff.source.digest,
            hashlib.sha256(BROKEN_XML.encode("utf-8")).hexdigest(),
        )
        self.assertEqual(self.handoff.policy, SafetyPolicy())

    def test_first_nodes_are_visible_in_partial_dom(self):
        records = self.handoff.preview_elements("record")
        self.assertEqual(
            [node.getAttribute("id") for node in records],
            ["rec-001", "rec-002", "rec-003", "rec-004"],
        )
        expected_titles = ["第一批卷宗", "第二批卷宗", "第三批卷宗", "第四批卷宗"]
        for record, expected in zip(records, expected_titles):
            title = record.getElementsByTagName("title")[0]
            self.assertEqual(dom_element_text(title), expected)
        # The partial tree keeps the root attributes as well.
        root = self.handoff.document.documentElement
        self.assertEqual(root.tagName, "archive")
        self.assertEqual(root.getAttribute("platform"), "档案平台")

    def test_preview_summary_is_json_serializable(self):
        summary = self.handoff.preview_summary()
        self.assertEqual(summary["status"], "preview")
        self.assertFalse(summary["complete"])
        self.assertEqual(summary["source"]["algorithm"], "sha256")
        self.assertEqual(summary["policy"]["forbid_entities"], True)
        names = [node["name"] for node in summary["nodes"]]
        self.assertIn("record", names)
        encoded = json.dumps(summary, ensure_ascii=False)
        self.assertIn("第一批卷宗", encoded)

    def test_require_complete_explicitly_rejects_preview(self):
        with self.assertRaises(HandoffRejected) as ctx:
            self.handoff.require_complete()
        error = ctx.exception
        self.assertIsInstance(error, DefusedXmlException)
        self.assertIsInstance(error, ValueError)
        self.assertIs(error.handoff, self.handoff)
        self.assertIn("preview", error.reason)
        # The functional gate behaves the same way.
        with self.assertRaises(HandoffRejected):
            merge_handoff(self.handoff)


class EventEntryHandoffTests(unittest.TestCase):
    def test_complete_event_stream_records_events(self):
        handoff = parse_handoff(COMPLETE_XML.encode("utf-8"), entry=ENTRY_EVENTS)
        self.assertEqual(handoff.status, HandoffStatus.COMPLETE)
        self.assertTrue(handoff.complete)
        self.assertEqual(handoff.entry, ENTRY_EVENTS)
        self.assertEqual(handoff.element_count, 10)
        names = [event.name for event in handoff.preview_events]
        self.assertEqual(
            names,
            [
                "archive",
                "record",
                "title",
                "pages",
                "record",
                "title",
                "pages",
                "record",
                "title",
                "pages",
            ],
        )
        first_record = handoff.preview_events[1]
        self.assertEqual(dict(first_record.attributes)["id"], "rec-001")
        titles = [event.text for event in handoff.preview_events if event.name == "title"]
        self.assertEqual(
            [text.strip() for text in titles],
            ["第一批卷宗", "第二批卷宗", "第三批卷宗"],
        )

    def test_interrupted_event_stream_is_preview_with_excerpt(self):
        handoff = parse_handoff(BROKEN_XML, entry=ENTRY_EVENTS)
        self.assertEqual(handoff.status, HandoffStatus.PREVIEW)
        self.assertIsNotNone(handoff.error)
        names = [event.name for event in handoff.preview_events]
        self.assertIn("record", names)
        self.assertEqual(names.count("record"), 4)
        title_text = [event.text for event in handoff.preview_events if event.name == "title"]
        self.assertTrue(any("第一批卷宗" in text for text in title_text))
        with self.assertRaises(HandoffRejected):
            merge_handoff(handoff)

    def test_preview_limit_caps_retained_events_but_not_count(self):
        handoff = parse_handoff(COMPLETE_XML, entry=ENTRY_EVENTS, preview_limit=2)
        self.assertTrue(handoff.complete)
        self.assertEqual(len(handoff.preview_events), 2)
        self.assertEqual(handoff.element_count, 10)


class LedgerMergeReuseTests(unittest.TestCase):
    def test_dom_and_events_reuse_one_completed_conclusion(self):
        ledger = HandoffLedger()
        dom_handoff = parse_handoff(COMPLETE_XML, entry=ENTRY_DOM)
        event_handoff = parse_handoff(COMPLETE_XML.encode("utf-8"), entry=ENTRY_EVENTS)

        merged_dom = ledger.merge(dom_handoff)
        self.assertIs(merged_dom, dom_handoff)
        self.assertEqual(len(ledger), 1)

        # The ledger resolves the same bound key from the event entry.
        conclusion = ledger.conclusion_for(event_handoff.source, event_handoff.policy)
        self.assertIs(conclusion, dom_handoff)

        record = ledger.admit(event_handoff)
        self.assertTrue(record.reused)
        self.assertEqual(record.action, "reused")
        self.assertIs(record.conclusion, dom_handoff)
        self.assertEqual([item.action for item in ledger.records], ["registered", "reused"])
        # Merging the event handoff returns the canonical DOM conclusion.
        self.assertIs(ledger.merge(event_handoff), dom_handoff)
        self.assertEqual(len(ledger), 1)

    def test_preview_never_enters_ledger(self):
        ledger = HandoffLedger()
        complete = parse_handoff(SIMPLE_XML)
        preview = parse_handoff(BROKEN_XML)
        ledger.merge(complete)

        with self.assertRaises(HandoffRejected) as ctx:
            ledger.merge(preview)
        self.assertIs(ctx.exception.handoff, preview)
        self.assertEqual(len(ledger), 1)
        self.assertIsNone(ledger.conclusion_for(preview.source, preview.policy))
        self.assertEqual([record.action for record in ledger.records], ["registered"])

    def test_source_and_policy_are_part_of_reuse_key(self):
        ledger = HandoffLedger()
        first = parse_handoff(SIMPLE_XML)
        ledger.merge(first)

        different_source = parse_handoff("<archive><record>other</record></archive>")
        self.assertIsNone(ledger.conclusion_for(different_source.source, different_source.policy))

        different_policy = parse_handoff(SIMPLE_XML, forbid_entities=False)
        self.assertIsNone(ledger.conclusion_for(different_policy.source, different_policy.policy))
        # A formal merge with an explicitly required policy mismatch refuses.
        with self.assertRaises(HandoffRejected):
            ledger.merge(different_policy, expected_policy=SafetyPolicy())
        # The matching policy still merges.
        canonical = ledger.merge(
            different_policy,
            expected_policy=SafetyPolicy(forbid_entities=False),
        )
        self.assertIs(canonical, different_policy)
        self.assertEqual(len(ledger), 2)

    def test_admit_source_workflow_rejects_but_keeps_preview(self):
        ledger = HandoffLedger()
        conclusion = admit_source(ledger, COMPLETE_XML, entry=ENTRY_DOM)
        self.assertIsInstance(conclusion, ParseHandoff)
        self.assertEqual(len(ledger), 1)

        with self.assertRaises(HandoffRejected) as ctx:
            admit_source(ledger, BROKEN_XML, entry=ENTRY_DOM)
        rejected = ctx.exception
        self.assertIsInstance(rejected.handoff, ParseHandoff)
        self.assertTrue(rejected.handoff.preview_only)
        self.assertEqual(len(rejected.handoff.preview_elements("record")), 4)
        self.assertEqual(len(ledger), 1)

        # The same broken source through the event entry is rejected too.
        with self.assertRaises(HandoffRejected):
            admit_source(ledger, BROKEN_XML.encode("utf-8"), entry=ENTRY_EVENTS)


class SafetyPolicyEnforcementTests(unittest.TestCase):
    def test_dtd_refusal_still_propagates(self):
        dtd_xml = '<!DOCTYPE archive SYSTEM "http://127.0.0.1:9/evil.dtd">' "<archive/>"
        with self.assertRaises(DTDForbidden):
            parse_handoff(dtd_xml, forbid_dtd=True)
        with tempfile.TemporaryDirectory() as directory:
            dtd_path = os.path.join(directory, "dtd.xml")
            with open(dtd_path, "w", encoding="utf-8") as handle:
                handle.write(dtd_xml)
            with self.assertRaises(DTDForbidden):
                parse_handoff_file(dtd_path, forbid_dtd=True)
        self.assertTrue(callable(parse_handoff_file))

    def test_entity_refusal_still_propagates_by_default(self):
        entity_xml = (
            '<!DOCTYPE archive [<!ENTITY bomb "' + "x" * 64 + '">]>'
            "<archive><record>&bomb;</record></archive>"
        )
        with self.assertRaises(EntitiesForbidden):
            parse_handoff(entity_xml)

    def test_external_reference_refusal_still_propagates(self):
        external_xml = (
            "<!DOCTYPE archive [<!ENTITY ext SYSTEM "
            '"http://127.0.0.1:9/ext.xml">]>'
            "<archive><record>&ext;</record></archive>"
        )
        with self.assertRaises(ExternalReferenceForbidden):
            parse_handoff(external_xml, forbid_entities=False)

    def test_security_error_is_not_turned_into_preview(self):
        entity_xml = "<!DOCTYPE r [<!ENTITY a 'x'>]><r>&a;</r>"
        try:
            parse_handoff(entity_xml)
        except DefusedXmlException:
            pass
        else:
            self.fail("security refusal must propagate, not return preview")


class FileSourceTests(unittest.TestCase):
    def test_parse_handoff_file_path_and_file_object(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "sample.xml")
            with open(path, "wb") as handle:
                handle.write(COMPLETE_XML.encode("utf-8"))

            from_path = parse_handoff_file(path)
            self.assertTrue(from_path.complete)
            self.assertEqual(
                from_path.source.digest,
                hashlib.sha256(COMPLETE_XML.encode("utf-8")).hexdigest(),
            )

            with open(path, "rb") as handle:
                from_fp = parse_handoff_file(handle, entry=ENTRY_EVENTS)
            self.assertTrue(from_fp.complete)
            self.assertEqual(from_fp.element_count, 10)

            broken_path = os.path.join(directory, "broken.xml")
            with open(broken_path, "wb") as handle:
                handle.write(BROKEN_XML.encode("utf-8"))
            broken = parse_handoff_file(broken_path)
            self.assertTrue(broken.preview_only)
            self.assertEqual(len(broken.preview_elements("record")), 4)
            with self.assertRaises(HandoffRejected):
                merge_handoff(broken)

    def test_parse_handoff_accepts_binary_file_object(self):
        import io

        handoff = parse_handoff(io.BytesIO(SIMPLE_XML.encode("utf-8")))
        self.assertTrue(handoff.complete)
        self.assertEqual(len(handoff.preview_elements("record")), 2)


class PackageExportTests(unittest.TestCase):
    def test_public_api_exported_from_package(self):
        for name in [
            "parse_handoff",
            "parse_handoff_file",
            "merge_handoff",
            "HandoffLedger",
            "HandoffRejected",
            "HandoffStatus",
            "ParseHandoff",
            "SafetyPolicy",
            "SourceSummary",
            "admit_source",
        ]:
            self.assertTrue(hasattr(defusedxml, name), name)
        self.assertIn("parse_handoff", defusedxml.__all__)
        self.assertTrue(issubclass(HandoffRejected, DefusedXmlException))
        self.assertIs(defusedxml.HandoffResult, ParseHandoff)
        self.assertIs(HandoffResult, ParseHandoff)


class DemoScenarioTests(unittest.TestCase):
    def test_demo_runs_and_reports_contract(self):
        from defusedxml import handoff_demo

        outcome = handoff_demo.run_demo()
        self.assertEqual(outcome["dom_status"], "complete")
        self.assertTrue(outcome["reused_same_object"])
        self.assertEqual(outcome["reuse_action"], "reused")
        self.assertEqual(outcome["preview_status"], "preview")
        self.assertEqual(
            outcome["preview_record_ids"],
            ["rec-001", "rec-002", "rec-003", "rec-004"],
        )
        self.assertTrue(outcome["merge_rejected"])
        self.assertEqual(outcome["ledger_size_after_reject"], 1)
        self.assertTrue(outcome["strict_policy_isolated"])
        self.assertEqual(outcome["security_error"], "EntitiesForbidden")
        self.assertEqual(handoff_demo.main(), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
