# Copyright 2026, TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Tests for the offline observation-extension approval entry.

The tests build a real signed TUF image with two same-version (``1.0.0``)
firmware artifacts that have distinct digests, plus local extension records,
and exercise the four bindings, the full TUF verification flow and the
separate current/historical evaluation paths.
"""

from __future__ import annotations

import contextlib
import io
import json
import shutil
import sys
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
EXAMPLE_DIR = REPO_ROOT / "examples" / "offline_approval"
sys.path.insert(0, str(EXAMPLE_DIR))

import image_builder  # noqa: E402

from tuf.api import exceptions as tuf_exceptions  # noqa: E402
from tuf.offline_approval import (  # noqa: E402
    ApprovalRecordError,
    ApprovalReport,
    DispositionStatus,
    ExtensionRecord,
    HistoricalEvidence,
    OfflineApprovalEntry,
    OfflineApprovalError,
    main,
)

NODE_ID = image_builder.NODE_ID
FIXED_NOW = datetime(2026, 12, 8, 4, 0, tzinfo=UTC)
FIXED_NOW_ISO = "2026-12-08T12:00:00+08:00"
LATE_AS_OF = datetime(2030, 1, 1, tzinfo=UTC)


def write_records(image_dir: Path, records: list[dict]) -> Path:
    """Write a local extension-records document into an image directory."""
    approvals_dir = image_dir / "approvals"
    approvals_dir.mkdir(parents=True, exist_ok=True)
    records_path = approvals_dir / "extension-records.json"
    records_path.write_text(
        json.dumps(
            {
                "schema": "tuf-offline-observation-extension/v1",
                "records": records,
            },
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    return records_path


def make_record(
    built: image_builder.BuiltImage,
    *,
    record_id: str,
    digest: str,
    target_path: str,
    node_id: str = NODE_ID,
    deadline: datetime | None = None,
    snapshot_digest: str | None = None,
    snapshot_version: int = 1,
    root_version: int = 1,
    targets_version: int = 1,
    decision: str = "approved",
) -> dict:
    """Build one extension record mapping bound to a built image."""
    return {
        "schema": "tuf-offline-observation-extension/v1",
        "record_id": record_id,
        "decision": decision,
        "node_id": node_id,
        "target": {
            "path": target_path,
            "firmware_version": image_builder.FIRMWARE_VERSION,
            "digest": digest,
        },
        "observation_deadline": (deadline or built.deadline).isoformat(),
        "trust_snapshot": {
            "root_version": root_version,
            "snapshot_version": snapshot_version,
            "targets_version": targets_version,
            "snapshot_digest": snapshot_digest or built.snapshot_digest,
        },
    }


class TestOfflineApprovalImage(unittest.TestCase):
    """Canonical two-firmware image and the required two conclusions."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.image = self.root / "image"
        self.built = image_builder.build_approval_image(
            self.image, now=FIXED_NOW
        )
        self.entry = OfflineApprovalEntry(NODE_ID)

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def _status_by_path(
        self, report: ApprovalReport
    ) -> dict[str, DispositionStatus]:
        return {item.target_path: item.status for item in report.dispositions}

    def test_image_has_two_same_version_distinct_digest_firmwares(self) -> None:
        self.assertEqual(
            image_builder.FIRMWARE_VERSION,
            "1.0.0",
        )
        self.assertNotEqual(
            self.built.primary_digest, self.built.secondary_digest
        )
        primary_bytes = (
            self.image / "targets" / self.built.primary_path
        ).read_bytes()
        secondary_bytes = (
            self.image / "targets" / self.built.secondary_path
        ).read_bytes()
        self.assertEqual(
            image_builder.digest_id(primary_bytes), self.built.primary_digest
        )
        self.assertEqual(
            image_builder.digest_id(secondary_bytes),
            self.built.secondary_digest,
        )

    def test_canonical_image_gives_two_independent_conclusions(self) -> None:
        report = self.entry.evaluate_current(self.image, now=FIXED_NOW)

        self.assertEqual(report.evidence_mode, "current")
        self.assertEqual(len(report.dispositions), 2)
        statuses = self._status_by_path(report)
        self.assertIs(
            statuses[self.built.primary_path],
            DispositionStatus.APPROVED_EXTENDED,
        )
        self.assertIs(
            statuses[self.built.secondary_path],
            DispositionStatus.PENDING_RE_REVIEW,
        )

        approved = report.approved
        self.assertEqual(len(approved), 1)
        self.assertEqual(approved[0].target_path, self.built.primary_path)
        self.assertTrue(approved[0].approved)
        self.assertEqual(approved[0].record_id, self.built.record_id)
        self.assertEqual(len(report.pending_re_review), 1)
        self.assertEqual(
            report.pending_re_review[0].target_path, self.built.secondary_path
        )
        # Both artifacts carry the same declared version: the decision is
        # driven by the digest binding, not by the version label.
        for item in report.dispositions:
            self.assertEqual(item.firmware_version, "1.0.0")

        # The report is JSON serializable and carries the binding evidence.
        encoded = json.loads(report.to_json())
        self.assertEqual(encoded["node_id"], NODE_ID)
        self.assertEqual(
            encoded["tuf_trust"]["snapshot_digest"], self.built.snapshot_digest
        )
        self.assertEqual(len(encoded["dispositions"]), 2)

    def test_approval_follows_digest_in_either_direction(self) -> None:
        # Bind a valid record to the secondary digest only: the secondary
        # artifact is approved and the primary (same version) stays pending.
        write_records(
            self.image,
            [
                make_record(
                    self.built,
                    record_id="EXT-SECONDARY-002",
                    digest=self.built.secondary_digest,
                    target_path=self.built.secondary_path,
                )
            ],
        )
        report = self.entry.evaluate_current(self.image, now=FIXED_NOW)
        statuses = self._status_by_path(report)
        self.assertIs(
            statuses[self.built.secondary_path],
            DispositionStatus.APPROVED_EXTENDED,
        )
        self.assertIs(
            statuses[self.built.primary_path],
            DispositionStatus.PENDING_RE_REVIEW,
        )

    def test_missing_records_directory_keeps_both_pending(self) -> None:
        shutil.rmtree(self.image / "approvals")
        report = self.entry.evaluate_current(self.image, now=FIXED_NOW)
        self.assertEqual(len(report.pending_re_review), 2)
        self.assertEqual(report.approved, [])


class TestBindingChecks(unittest.TestCase):
    """The four record bindings are enforced independently."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.image = self.root / "image"
        self.built = image_builder.build_approval_image(
            self.image, now=FIXED_NOW
        )

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_node_binding_mismatch_rejects_record(self) -> None:
        entry = OfflineApprovalEntry("a-different-isolated-node")
        report = entry.evaluate_current(self.image, now=FIXED_NOW)
        primary = next(
            item
            for item in report.dispositions
            if item.target_path == self.built.primary_path
        )
        self.assertIs(primary.status, DispositionStatus.NODE_MISMATCH)
        self.assertFalse(primary.approved)
        self.assertTrue(
            any("node_binding" in reason for reason in primary.reasons)
        )

    def test_observation_deadline_window(self) -> None:
        deadline = datetime(2026, 12, 1, tzinfo=UTC)
        image = self.root / "deadline-image"
        built = image_builder.build_approval_image(
            image, now=FIXED_NOW, deadline=deadline
        )
        entry = OfflineApprovalEntry(NODE_ID)

        before_deadline = datetime(2026, 11, 30, tzinfo=UTC)
        early_report = entry.evaluate_current(image, now=before_deadline)
        early_primary = next(
            item
            for item in early_report.dispositions
            if item.target_path == built.primary_path
        )
        self.assertIs(early_primary.status, DispositionStatus.APPROVED_EXTENDED)

        late_report = entry.evaluate_current(image, now=FIXED_NOW)
        late_primary = next(
            item
            for item in late_report.dispositions
            if item.target_path == built.primary_path
        )
        self.assertIs(late_primary.status, DispositionStatus.EXTENSION_EXPIRED)
        self.assertTrue(
            any(
                "observation_window_open" in reason
                for reason in late_primary.reasons
            )
        )

    def test_trust_snapshot_digest_binding_mismatch(self) -> None:
        record = make_record(
            self.built,
            record_id="EXT-BAD-SNAPSHOT",
            digest=self.built.primary_digest,
            target_path=self.built.primary_path,
            snapshot_digest=f"sha256:{'0' * 64}",
        )
        write_records(self.image, [record])
        report = OfflineApprovalEntry(NODE_ID).evaluate_current(
            self.image, now=FIXED_NOW
        )
        primary = next(
            item
            for item in report.dispositions
            if item.target_path == self.built.primary_path
        )
        self.assertIs(primary.status, DispositionStatus.TRUST_SNAPSHOT_MISMATCH)
        self.assertTrue(
            any(
                "trust_snapshot_binding" in reason for reason in primary.reasons
            )
        )

    def test_record_bound_to_other_verified_snapshot_is_rejected(self) -> None:
        # A second image with freshly generated keys has a different verified
        # snapshot bytes.  Reusing the first image's record must not authorize
        # against the second trust snapshot.
        other_image = self.root / "other-image"
        other_built = image_builder.build_approval_image(
            other_image, now=FIXED_NOW
        )
        original_records = json.loads(
            (self.image / "approvals" / "extension-records.json").read_text(
                encoding="utf-8"
            )
        )
        write_records(other_image, original_records["records"])

        report = OfflineApprovalEntry(NODE_ID).evaluate_current(
            other_image, now=FIXED_NOW
        )
        primary = next(
            item
            for item in report.dispositions
            if item.target_path == other_built.primary_path
        )
        self.assertIs(primary.status, DispositionStatus.TRUST_SNAPSHOT_MISMATCH)

    def test_non_approved_decision_does_not_grant_extension(self) -> None:
        record = make_record(
            self.built,
            record_id="EXT-REVOKED",
            digest=self.built.primary_digest,
            target_path=self.built.primary_path,
            decision="revoked",
        )
        write_records(self.image, [record])
        report = OfflineApprovalEntry(NODE_ID).evaluate_current(
            self.image, now=FIXED_NOW
        )
        primary = next(
            item
            for item in report.dispositions
            if item.target_path == self.built.primary_path
        )
        self.assertIs(primary.status, DispositionStatus.RECORD_REJECTED)


class TestTUFVerificationFlow(unittest.TestCase):
    """The approval layer never bypasses the library verification flow."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.image = self.root / "image"
        self.built = image_builder.build_approval_image(
            self.image, now=FIXED_NOW
        )
        self.entry = OfflineApprovalEntry(NODE_ID)

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_tampered_artifact_content_fails_tuf_hash_check(self) -> None:
        artifact = self.image / "targets" / self.built.primary_path
        with artifact.open("ab") as handle:
            handle.write(b"tampered-after-verification")
        with self.assertRaises(tuf_exceptions.RepositoryError):
            self.entry.evaluate_current(self.image, now=FIXED_NOW)

    def test_tampered_root_signature_fails_anchor_verification(self) -> None:
        root_path = self.image / "metadata" / "root.json"
        root_document = json.loads(root_path.read_text(encoding="utf-8"))
        signature = root_document["signatures"][0]
        corrupted = signature["sig"][:-2] + (
            "00" if not signature["sig"].endswith("00") else "11"
        )
        signature["sig"] = corrupted
        root_path.write_text(json.dumps(root_document), encoding="utf-8")

        with self.assertRaises(tuf_exceptions.RepositoryError):
            self.entry.evaluate_current(self.image, now=FIXED_NOW)

    def test_expired_metadata_is_rejected_at_reference_time(self) -> None:
        expired_image = self.root / "expired-image"
        image_builder.build_approval_image(
            expired_image, now=FIXED_NOW, metadata_ttl_days=-2
        )
        with self.assertRaises(tuf_exceptions.ExpiredMetadataError):
            self.entry.evaluate_current(expired_image, now=FIXED_NOW)

    def test_missing_metadata_role_is_an_entry_error(self) -> None:
        (self.image / "metadata" / "timestamp.json").unlink()

        with self.assertRaises(OfflineApprovalError):
            self.entry.evaluate_current(self.image, now=FIXED_NOW)


class TestHistoricalReads(unittest.TestCase):
    """Historical evaluation reads a frozen bundle at an explicit as-of time."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.image = self.root / "image"
        self.built = image_builder.build_approval_image(
            self.image, now=FIXED_NOW
        )
        self.entry = OfflineApprovalEntry(NODE_ID)
        self.bundle = self.entry.capture_history(
            self.image, captured_at=FIXED_NOW
        )
        self.bundle_dir = self.root / "history-bundle"
        self.bundle.write(self.bundle_dir)

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_historical_bundle_is_isolated_from_later_live_changes(
        self,
    ) -> None:
        # Later the live image gains a record approving the secondary digest.
        write_records(
            self.image,
            [
                json.loads(
                    (
                        self.bundle_dir / "approvals" / "extension-records.json"
                    ).read_text(encoding="utf-8")
                )["records"][0],
                make_record(
                    self.built,
                    record_id="EXT-SECONDARY-LATER",
                    digest=self.built.secondary_digest,
                    target_path=self.built.secondary_path,
                ),
            ],
        )
        current = self.entry.evaluate_current(self.image, now=FIXED_NOW)
        current_statuses = {
            item.target_path: item.status for item in current.dispositions
        }
        self.assertIs(
            current_statuses[self.built.secondary_path],
            DispositionStatus.APPROVED_EXTENDED,
        )

        # Replaying the frozen bundle from disk at the same instant still
        # sees only the original primary approval.
        historical = self.entry.evaluate_historical(
            self.bundle_dir, as_of=FIXED_NOW
        )
        self.assertEqual(historical.evidence_mode, "historical")
        historical_statuses = {
            item.target_path: item.status for item in historical.dispositions
        }
        self.assertIs(
            historical_statuses[self.built.primary_path],
            DispositionStatus.APPROVED_EXTENDED,
        )
        self.assertIs(
            historical_statuses[self.built.secondary_path],
            DispositionStatus.PENDING_RE_REVIEW,
        )

        # The in-memory frozen evidence object gives the same conclusion and
        # never touches the mutated live directory.
        via_object = self.entry.evaluate_historical(
            self.bundle, as_of=FIXED_NOW
        )
        object_statuses = {
            item.target_path: item.status for item in via_object.dispositions
        }
        self.assertIs(
            object_statuses[self.built.secondary_path],
            DispositionStatus.PENDING_RE_REVIEW,
        )

    def test_historical_replay_respects_deadline_boundary(self) -> None:
        report = self.entry.evaluate_historical(
            self.bundle_dir, as_of=LATE_AS_OF
        )
        primary = next(
            item
            for item in report.dispositions
            if item.target_path == self.built.primary_path
        )
        secondary = next(
            item
            for item in report.dispositions
            if item.target_path == self.built.secondary_path
        )
        self.assertIs(primary.status, DispositionStatus.EXTENSION_EXPIRED)
        self.assertIs(secondary.status, DispositionStatus.PENDING_RE_REVIEW)

    def test_bundle_round_trip_preserves_evidence(self) -> None:
        loaded = HistoricalEvidence.load(self.bundle_dir)
        self.assertEqual(
            set(loaded.metadata),
            {"root.json", "timestamp.json", "snapshot.json", "targets.json"},
        )
        self.assertIn(self.built.primary_path, loaded.artifacts)
        self.assertEqual(len(loaded.records), 1)
        self.assertEqual(loaded.captured_at, FIXED_NOW)


class TestRecordParsingAndCli(unittest.TestCase):
    """Record validation and the command-line entry point."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)
        self.image = self.root / "image"
        self.built = image_builder.build_approval_image(
            self.image, now=FIXED_NOW
        )

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_record_and_digest_parsing(self) -> None:
        record = ExtensionRecord.from_dict(
            json.loads(
                (self.image / "approvals" / "extension-records.json").read_text(
                    encoding="utf-8"
                )
            )["records"][0]
        )
        self.assertEqual(record.node_id, NODE_ID)
        self.assertEqual(
            record.target_digest.identifier, self.built.primary_digest
        )
        self.assertEqual(
            record.trust_snapshot.snapshot_digest.identifier,
            self.built.snapshot_digest,
        )

        with self.assertRaises(ApprovalRecordError):
            ExtensionRecord.from_dict({"record_id": "x", "node_id": NODE_ID})
        with self.assertRaises(ApprovalRecordError):
            ExtensionRecord.from_dict(
                {
                    "record_id": "x",
                    "node_id": NODE_ID,
                    "target_digest": "not-a-digest",
                    "observation_deadline": FIXED_NOW_ISO,
                    "trust_snapshot": {
                        "root_version": 1,
                        "snapshot_version": 1,
                    },
                }
            )

    def test_cli_evaluate_json_and_text(self) -> None:
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            rc = main(
                [
                    "evaluate",
                    "--image",
                    str(self.image),
                    "--node",
                    NODE_ID,
                    "--now",
                    FIXED_NOW_ISO,
                    "--json",
                ]
            )
        self.assertEqual(rc, 0)
        report = json.loads(stdout.getvalue())
        statuses = {
            item["target_path"]: item["status"]
            for item in report["dispositions"]
        }
        self.assertEqual(
            statuses[self.built.primary_path],
            DispositionStatus.APPROVED_EXTENDED.value,
        )
        self.assertEqual(
            statuses[self.built.secondary_path],
            DispositionStatus.PENDING_RE_REVIEW.value,
        )

        text_out = io.StringIO()
        with contextlib.redirect_stdout(text_out):
            rc = main(
                [
                    "evaluate",
                    "--image",
                    str(self.image),
                    "--node",
                    NODE_ID,
                    "--now",
                    FIXED_NOW_ISO,
                ]
            )
        self.assertEqual(rc, 0)
        self.assertIn("approved_extended_observation", text_out.getvalue())
        self.assertIn("pending_re_review", text_out.getvalue())

    def test_cli_history_subcommand(self) -> None:
        bundle = self.root / "bundle"
        OfflineApprovalEntry(NODE_ID).capture_history(
            self.image, captured_at=FIXED_NOW
        ).write(bundle)
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            rc = main(
                [
                    "history",
                    "--bundle",
                    str(bundle),
                    "--node",
                    NODE_ID,
                    "--as-of",
                    FIXED_NOW_ISO,
                    "--json",
                ]
            )
        self.assertEqual(rc, 0)
        report = json.loads(stdout.getvalue())
        self.assertEqual(report["evidence_mode"], "historical")

    def test_cli_missing_image_returns_error_code(self) -> None:
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            rc = main(
                [
                    "evaluate",
                    "--image",
                    str(self.root / "does-not-exist"),
                    "--node",
                    NODE_ID,
                ]
            )
        self.assertEqual(rc, 2)
        self.assertIn("offline approval failed", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
