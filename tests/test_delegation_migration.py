# Copyright 2026, the TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Tests for delegation migration credentials.

The tests use local RepositorySimulator metadata and its in-memory fetcher
implementation as the ``FetcherInterface``.  Three publication goals are
covered:

* retained depth: a target that is not migrated stays on its old role,
* migrated: a target whose two publication sides agree moves to the new role,
* interrupted evidence: a failed migration never becomes the new source and a
  failed local review leaves the previous trusted download set intact.
"""

from __future__ import annotations

import os
import tempfile
import unittest
from dataclasses import replace
from datetime import UTC, datetime, timedelta

from tests.repository_simulator import RepositorySimulator
from tuf.api.metadata import DelegatedRole, Targets
from tuf.ngclient import MigrationCredential, MigrationStatus, Updater
from tuf.ngclient.migration import (
    MigrationCredentialSet,
    ReleaseEvidence,
    TargetIdentity,
)
from tuf.repository.review import LocalReleaseReview, TrustedDownloadSet


class TestDelegationMigration(unittest.TestCase):
    """Reproduce retained, migrated and interrupted migration goals."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.metadata_dir = os.path.join(self.temp_dir.name, "metadata")
        self.targets_dir = os.path.join(self.temp_dir.name, "targets")
        os.mkdir(self.metadata_dir)
        os.mkdir(self.targets_dir)

        self.sim = RepositorySimulator()
        # team-a moves to a new delegation name, team-b keeps its old role.
        self._add_delegation("team-a", ["team-a/*"])
        self._add_delegation("team-a-v2", ["team-a/*"])
        self._add_delegation("team-b", ["team-b/*"])

        self.migrated_path = "team-a/report.txt"
        self.retained_path = "team-b/report.txt"
        content = b"same bytes on both publication sides\n"

        self.sim.add_target("team-a", content, self.migrated_path)
        self.sim.add_target("team-a-v2", content, self.migrated_path)
        self.sim.add_target(
            "team-b", b"retained team-b bytes\n", self.retained_path
        )
        self.sim.update_snapshot()

        self.now = datetime.now(UTC)
        self.good_credential = self._make_credential(
            self.migrated_path, "team-a", "team-a-v2"
        )

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def _add_delegation(self, name: str, paths: list[str]) -> None:
        role = DelegatedRole(name, [], 1, False, paths=paths)
        targets = Targets(expires=self.sim.safe_expiry)
        self.sim.add_delegation(Targets.type, role, targets)

    def _make_credential(
        self, target_path: str, old_role: str, new_role: str
    ) -> MigrationCredential:
        old_target = self.sim.md_delegates[old_role].signed.targets[target_path]
        new_target = self.sim.md_delegates[new_role].signed.targets[target_path]
        return MigrationCredential(
            target_path=target_path,
            old_role=old_role,
            new_role=new_role,
            old_target=TargetIdentity.from_target(old_target),
            new_target=TargetIdentity.from_target(new_target),
            old_evidence=ReleaseEvidence.compute(
                old_role, self.sim.md_delegates[old_role].signed, target_path
            ),
            new_evidence=ReleaseEvidence.compute(
                new_role, self.sim.md_delegates[new_role].signed, target_path
            ),
            valid_from=self.now - timedelta(hours=1),
            valid_until=self.now + timedelta(days=30),
        )

    def _updater(self, credentials: list[MigrationCredential]) -> Updater:
        return Updater(
            self.metadata_dir,
            "https://example.com/metadata/",
            self.targets_dir,
            "https://example.com/targets/",
            self.sim,
            bootstrap=self.sim.signed_roots[0],
            migration_credentials=credentials,
        )

    def _write_local_metadata(self) -> None:
        for role in [Targets.type, "team-a", "team-a-v2", "team-b"]:
            with open(
                os.path.join(self.metadata_dir, f"{role}.json"), "wb"
            ) as file:
                file.write(self.sim.fetch_metadata(role))

    def test_retained_depth_keeps_old_source(self) -> None:
        updater = self._updater([])
        details = updater.get_targetinfo_details(self.retained_path)

        self.assertIsNotNone(details)
        assert details is not None
        self.assertEqual(details.source_role, "team-b")
        self.assertEqual(details.depth, 1)
        self.assertFalse(details.migrated)
        self.assertIsNone(details.migration)
        self.assertEqual(details.target.path, self.retained_path)

    def test_migrated_target_switches_to_new_source(self) -> None:
        updater = self._updater([self.good_credential])
        details = updater.get_targetinfo_details(self.migrated_path)

        self.assertIsNotNone(details)
        assert details is not None
        self.assertEqual(details.source_role, "team-a-v2")
        self.assertEqual(details.depth, 1)
        self.assertTrue(details.migrated)
        assert details.migration is not None
        self.assertEqual(details.migration.status, MigrationStatus.MIGRATED)
        self.assertTrue(details.migration.old_evidence_ok)
        self.assertTrue(details.migration.new_evidence_ok)

    def test_interrupted_evidence_blocks_switch(self) -> None:
        bad_credential = replace(
            self.good_credential,
            new_evidence=replace(
                self.good_credential.new_evidence,
                metadata_sha256="0" * 64,
            ),
        )
        updater = self._updater([bad_credential])
        details = updater.get_targetinfo_details(self.migrated_path)

        self.assertIsNotNone(details)
        assert details is not None
        # The old offline path remains usable, the new path is not accepted.
        self.assertEqual(details.source_role, "team-a")
        self.assertFalse(details.migrated)
        assert details.migration is not None
        self.assertEqual(details.migration.status, MigrationStatus.BLOCKED)
        self.assertFalse(details.migration.new_evidence_ok)
        self.assertIn(
            "new release evidence does not recompute",
            details.migration.reasons,
        )

    def test_differing_identities_never_switch_source(self) -> None:
        bad_credential = replace(
            self.good_credential,
            new_target=TargetIdentity(
                length=self.good_credential.new_target.length,
                hashes={"sha256": "1" * 64},
            ),
        )
        updater = self._updater([bad_credential])
        details = updater.get_targetinfo_details(self.migrated_path)

        self.assertIsNotNone(details)
        assert details is not None
        self.assertEqual(details.source_role, "team-a")
        self.assertFalse(details.migrated)
        assert details.migration is not None
        self.assertEqual(details.migration.status, MigrationStatus.BLOCKED)
        self.assertFalse(details.migration.target_identities_match)
        self.assertIn(
            "old and new target identities differ",
            details.migration.reasons,
        )

    def test_expired_credential_keeps_old_source(self) -> None:
        expired = replace(
            self.good_credential,
            valid_from=self.now - timedelta(days=10),
            valid_until=self.now - timedelta(days=1),
        )
        updater = self._updater([expired])
        details = updater.get_targetinfo_details(self.migrated_path)

        self.assertIsNotNone(details)
        assert details is not None
        self.assertEqual(details.source_role, "team-a")
        assert details.migration is not None
        self.assertFalse(details.migration.valid)
        self.assertIn(
            "credential is outside its validity period",
            details.migration.reasons,
        )

    def test_review_failure_preserves_previous_trusted_set(self) -> None:
        self._write_local_metadata()
        trusted_path = os.path.join(self.temp_dir.name, "trusted.json")

        # Establish a previously trusted download set without any migration.
        baseline = LocalReleaseReview(
            self.metadata_dir, [], trusted_path, self.now
        ).review_and_commit()
        self.assertTrue(baseline.success)
        assert baseline.candidate is not None
        self.assertEqual(
            baseline.candidate.source_role(self.migrated_path), "team-a"
        )
        self.assertEqual(
            baseline.candidate.source_role(self.retained_path), "team-b"
        )

        with open(trusted_path, "rb") as file:
            before = file.read()

        bad_credential = replace(
            self.good_credential,
            new_evidence=replace(
                self.good_credential.new_evidence,
                metadata_sha256="0" * 64,
            ),
        )
        failed = LocalReleaseReview(
            self.metadata_dir, [bad_credential], trusted_path, self.now
        ).review_and_commit()

        self.assertFalse(failed.success)
        self.assertFalse(failed.committed)
        self.assertTrue(failed.retained_previous)
        self.assertFalse(failed.errors == ())
        with open(trusted_path, "rb") as file:
            after = file.read()
        self.assertEqual(before, after)

        retained = TrustedDownloadSet.load(trusted_path)
        self.assertEqual(retained.source_role(self.migrated_path), "team-a")

    def test_review_switches_only_agreed_entries(self) -> None:
        self._write_local_metadata()
        report = LocalReleaseReview(
            self.metadata_dir, [self.good_credential], None, self.now
        ).review_and_commit()

        self.assertTrue(report.success)
        assert report.candidate is not None
        entry = report.candidate.entries[self.migrated_path]
        self.assertEqual(entry.role, "team-a-v2")
        self.assertEqual(entry.migrated_from, "team-a")
        # team-b has no credential, so it is retained at its old source.
        self.assertEqual(
            report.candidate.source_role(self.retained_path), "team-b"
        )

    def test_credential_roundtrip_recomputes_both_sides(self) -> None:
        restored = MigrationCredential.from_dict(self.good_credential.to_dict())
        self.assertEqual(restored, self.good_credential)
        audit = restored.evaluate(
            self.sim.md_delegates["team-a"].signed,
            self.sim.md_delegates["team-a-v2"].signed,
            self.now,
        )
        self.assertEqual(audit.status, MigrationStatus.MIGRATED)

        # Evidence is independently recomputable from the two local roles.
        self.assertTrue(
            restored.old_evidence.matches(
                self.sim.md_delegates["team-a"].signed
            )
        )
        self.assertTrue(
            restored.new_evidence.matches(
                self.sim.md_delegates["team-a-v2"].signed
            )
        )


class TestCredentialSet(unittest.TestCase):
    def test_load_from_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "credentials.json")
            with open(path, "w", encoding="utf-8") as file:
                file.write('{"credentials": []}')
            credentials = MigrationCredentialSet.from_file(path)
            self.assertEqual(len(credentials), 0)


if __name__ == "__main__":
    unittest.main()
