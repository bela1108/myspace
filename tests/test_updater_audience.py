# Copyright 2026, the TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Tests for optional deployment audience approval in ngclient."""

from __future__ import annotations

import os
import tempfile
import unittest

from tests.repository_simulator import RepositorySimulator
from tuf.api.exceptions import AudienceRejectedError
from tuf.api.metadata import DelegatedRole, Targets
from tuf.ngclient import (
    AudienceDecision,
    Updater,
    UpdaterConfig,
)

TARGET_PATH = "apps/shared/pkg.bin"
TARGET_DATA = b"signed target content"


class TestUpdaterAudience(unittest.TestCase):
    """Audience approval with local, two-level signed metadata."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.metadata_dir = os.path.join(self.temp_dir.name, "metadata")
        self.targets_dir = os.path.join(self.temp_dir.name, "targets")
        os.mkdir(self.metadata_dir)
        os.mkdir(self.targets_dir)

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def _new_simulator(self, order: tuple[str, ...]) -> RepositorySimulator:
        """Create a local repository with two two-level delegation branches."""
        sim = RepositorySimulator()
        for group in order:
            dept = f"dept-{group}"
            team = f"team-{group}"
            sim.add_delegation(
                "targets",
                DelegatedRole(dept, [], 1, False, ["apps/*/*"]),
                Targets(expires=sim.safe_expiry),
            )
            sim.add_delegation(
                dept,
                DelegatedRole(team, [], 1, False, ["apps/shared/*"]),
                Targets(expires=sim.safe_expiry),
            )

        for group in order:
            role = f"team-{group}"
            sim.add_target(role, TARGET_DATA, TARGET_PATH)
            target = sim.md_delegates[role].signed.targets[TARGET_PATH]
            target.unrecognized_fields["custom"] = {
                "allowed_groups": [group]
            }

        sim.update_snapshot()
        return sim

    def _new_updater(
        self,
        sim: RepositorySimulator,
        config: UpdaterConfig | None = None,
        **kwargs: object,
    ) -> Updater:
        """Create an Updater that never performs network access."""
        return Updater(
            self.metadata_dir,
            "https://example.com/metadata/",
            self.targets_dir,
            "https://example.com/targets/",
            sim,
            config=config,
            bootstrap=sim.signed_roots[0],
            **kwargs,
        )

    def test_approval_binds_selected_role_digest_groups_and_metadata(
        self,
    ) -> None:
        sim = self._new_simulator(("blue", "green"))
        updater = self._new_updater(sim)

        request = updater.get_audience_request(TARGET_PATH, "blue")
        assert request is not None
        target = sim.md_delegates["team-blue"].signed.targets[TARGET_PATH]

        self.assertEqual(request.role, "team-blue")
        self.assertEqual(request.target_path, TARGET_PATH)
        self.assertEqual(request.allowed_groups, ("blue",))
        self.assertEqual(request.hashes, target.hashes)
        self.assertEqual(request.digest, target.hashes["sha256"])
        self.assertEqual(
            request.trusted_metadata.get("team-blue").version,
            sim.md_delegates["team-blue"].signed.version,
        )
        self.assertEqual(
            request.trusted_metadata.snapshot_version,
            sim.snapshot.version,
        )
        self.assertTrue(request.is_allowed())

        decision = updater.require_target_approval(TARGET_PATH, "blue")
        self.assertTrue(decision.approved)
        self.assertEqual(decision.role, "team-blue")
        self.assertEqual(decision.target_path, TARGET_PATH)
        self.assertEqual(decision.digest, target.hashes["sha256"])
        self.assertEqual(decision.allowed_groups, ("blue",))
        self.assertIn("team-blue", decision.trusted_metadata.roles)
        self.assertEqual(len(updater.audience_decisions), 1)

    def test_same_named_target_follows_delegation_order(self) -> None:
        # Both two-level branches contain the same target path. The first
        # branch in normal preorder traversal must win; approval for the other
        # group must not fall through to the second role.
        sim = self._new_simulator(("blue", "green"))
        updater = self._new_updater(sim)

        request = updater.get_audience_request(TARGET_PATH, "green")
        assert request is not None
        self.assertEqual(request.role, "team-blue")
        self.assertEqual(request.allowed_groups, ("blue",))

        with self.assertRaises(AudienceRejectedError) as raised:
            updater.require_target_approval(TARGET_PATH, "green")

        decision = raised.exception.decision
        assert isinstance(decision, AudienceDecision)
        self.assertFalse(decision.approved)
        self.assertEqual(decision.role, "team-blue")
        self.assertEqual(decision.deployment_group, "green")
        self.assertEqual(decision.allowed_groups, ("blue",))

    def test_downloaded_file_is_rechecked_before_release(self) -> None:
        sim = self._new_simulator(("blue", "green"))
        updater = self._new_updater(sim)

        targetinfo = updater.get_targetinfo(TARGET_PATH)
        assert targetinfo is not None
        downloaded = updater.download_target(targetinfo)
        self.assertIsNotNone(updater.find_cached_target(targetinfo))

        with self.assertRaises(AudienceRejectedError) as raised:
            updater.release_target(downloaded, "green")
        decision = raised.exception.decision
        assert isinstance(decision, AudienceDecision)
        self.assertFalse(decision.approved)
        self.assertEqual(decision.role, "team-blue")
        self.assertEqual(decision.target_path, TARGET_PATH)
        self.assertTrue(os.path.isfile(downloaded))

        released = updater.release_target(downloaded, "blue")
        self.assertEqual(released, downloaded)
        self.assertTrue(updater.last_audience_decision.approved)

    def test_release_installs_only_after_approval(self) -> None:
        sim = self._new_simulator(("green", "blue"))
        updater = self._new_updater(sim)

        targetinfo = updater.get_targetinfo(TARGET_PATH)
        assert targetinfo is not None
        cached = updater.download_target(targetinfo)
        destination = os.path.join(self.temp_dir.name, "release", "pkg.bin")

        with self.assertRaises(AudienceRejectedError):
            updater.install_target(
                cached, "blue", destination=destination
            )
        self.assertFalse(os.path.exists(destination))

        installed = updater.install_target(
            cached, "green", destination=destination
        )
        self.assertEqual(installed, destination)
        with open(destination, "rb") as released_file:
            self.assertEqual(released_file.read(), TARGET_DATA)

    def test_optional_approver_can_only_restrict(self) -> None:
        seen: list[object] = []

        def approver(request: object) -> bool:
            seen.append(request)
            return True

        sim = self._new_simulator(("blue", "green"))
        config = UpdaterConfig(
            audience_approver=approver,
            deployment_group="blue",
            require_audience_approval=True,
        )
        updater = self._new_updater(sim, config=config)

        targetinfo = updater.get_targetinfo(TARGET_PATH)
        assert targetinfo is not None
        self.assertEqual(len(seen), 1)

        updater = self._new_updater(
            sim,
            config=UpdaterConfig(
                audience_approver=lambda _request: False,
                deployment_group="blue",
                require_audience_approval=True,
            ),
        )
        with self.assertRaises(AudienceRejectedError):
            updater.get_targetinfo(TARGET_PATH)

        updater = self._new_updater(
            sim,
            config=UpdaterConfig(
                deployment_group="green",
                require_audience_approval=True,
            ),
        )
        with self.assertRaises(AudienceRejectedError):
            updater.get_targetinfo(TARGET_PATH)


if __name__ == "__main__":
    unittest.main()
