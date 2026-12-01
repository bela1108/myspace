# Copyright 2026, TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Tests for ``tuf.offline_switch``.

These tests build legitimate, properly signed TUF repositories with the
repository library, package them as signed physical-media bundles, and
exercise the offline switch state machine.  The fault injection tests run the
CLI in a real subprocess and kill it with SIGKILL at the atomic pointer swap
point, then verify recovery/cleanup from a fresh process and validate the
served release with the real ``tuf.ngclient.Updater``.
"""

from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import unittest
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

if TYPE_CHECKING:
    from collections.abc import Iterator

from securesystemslib.signer import CryptoSigner

from tuf.api.exceptions import DownloadHTTPError
from tuf.api.metadata import (
    TOP_LEVEL_ROLE_NAMES,
    Metadata,
    MetaFile,
    Root,
    Snapshot,
    TargetFile,
    Targets,
    Timestamp,
)
from tuf.ngclient import Updater
from tuf.ngclient.fetcher import FetcherInterface
from tuf.offline_switch import (
    FAULT_AFTER_SWAP,
    FAULT_BEFORE_SWAP,
    BundleIntegrityError,
    OfflineSwitchManager,
    RecoveryError,
    RepositoryVerificationError,
    RollbackError,
    SignOffError,
    SwitchEvent,
    SwitchPhase,
    create_media_bundle,
    pack_media_bundle,
    verify_tuf_repository,
    write_receipt_key_file,
)
from tuf.repository import Repository

REPO_ROOT = Path(__file__).resolve().parents[1]

V1_TARGETS: dict[str, bytes] = {
    "app/bin": b"release-one-binary-contents\n",
    "config/version": b"version-v1\n",
}

V2_TARGETS: dict[str, bytes] = {
    "app/bin": b"release-two-binary-contents-longer\n",
    "config/version": b"version-v2\n",
    "extra/readme.txt": b"new-target-in-release-two\n",
}


class DiskTestRepository(Repository):
    """A file-backed, signed TUF repository used to build legal test repos."""

    expiry_period = timedelta(days=30)

    def __init__(self, repo_dir: Path) -> None:
        self.repo_dir = Path(repo_dir)
        self.meta_dir = self.repo_dir / "metadata"
        self.target_dir = self.repo_dir / "targets"
        self.meta_dir.mkdir(parents=True, exist_ok=True)
        self.target_dir.mkdir(parents=True, exist_ok=True)
        self.role_cache: dict[str, list[Metadata[Any]]] = defaultdict(list)
        self.signer_cache: dict[str, list[CryptoSigner]] = defaultdict(list)
        self._snapshot_info = MetaFile(1)
        self._targets_infos: dict[str, MetaFile] = defaultdict(
            lambda: MetaFile(1)
        )

        with self.edit_root() as root:
            root.consistent_snapshot = False
            for role in TOP_LEVEL_ROLE_NAMES:
                signer = CryptoSigner.generate_ecdsa()
                self.signer_cache[role].append(signer)
                root.add_key(signer.public_key, role)

        for role in ("timestamp", "snapshot", "targets"):
            with self.edit(role):
                pass

    @property
    def targets_infos(self) -> dict[str, MetaFile]:
        return self._targets_infos

    @property
    def snapshot_info(self) -> MetaFile:
        return self._snapshot_info

    def open(self, role: str) -> Metadata[Any]:
        if role not in self.role_cache:
            signed_type = {
                Root.type: Root,
                Snapshot.type: Snapshot,
                Targets.type: Targets,
                Timestamp.type: Timestamp,
            }.get(role, Targets)
            metadata = Metadata(signed_type())
            metadata.signed.version = 0
            return metadata
        return copy.deepcopy(self.role_cache[role][-1])

    def close(self, role: str, metadata: Metadata[Any]) -> None:
        metadata.signed.version += 1
        metadata.signed.expires = datetime.now(UTC) + self.expiry_period
        metadata.signatures.clear()
        for signer in self.signer_cache[role]:
            metadata.sign(signer, append=True)

        self.role_cache[role].append(metadata)
        data = metadata.to_bytes()
        (self.meta_dir / f"{role}.json").write_bytes(data)

        if role == "snapshot":
            self._snapshot_info = MetaFile.from_data(
                metadata.signed.version, data, ["sha256"]
            )
        elif role not in ("root", "timestamp"):
            self._targets_infos[f"{role}.json"] = MetaFile.from_data(
                metadata.signed.version, data, ["sha256"]
            )

    def add_target(self, target_path: str, data: bytes) -> None:
        destination = self.target_dir / target_path
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(data)
        with self.edit_targets() as targets:
            targets.targets[target_path] = TargetFile.from_data(
                target_path, data
            )
        self.do_snapshot()
        self.do_timestamp()


def build_disk_repo(
    repo_dir: Path, targets: dict[str, bytes]
) -> DiskTestRepository:
    """Build a signed repository containing the given target contents."""
    repository = DiskTestRepository(repo_dir)
    for target_path, data in targets.items():
        repository.add_target(target_path, data)
    return repository


class LocalFileFetcher(FetcherInterface):
    """Fetcher that serves ``file://`` URLs from the local active tree."""

    def _fetch(self, url: str) -> Iterator[bytes]:
        path = urlparse(url).path if "://" in url else url
        target = Path(path)
        if not target.is_file():
            raise DownloadHTTPError(f"file not found: {url}", 404)
        yield target.read_bytes()


def assert_client_sees(
    testcase: unittest.TestCase,
    active: Path,
    expected: dict[str, bytes],
    cache_dir: Path,
) -> None:
    """Drive the real TUF client and assert it downloads exactly ``expected``."""
    root_bytes = (active / "metadata" / "root.json").read_bytes()
    updater = Updater(
        metadata_dir=str(cache_dir),
        metadata_base_url=active.as_uri() + "/metadata/",
        target_dir=str(cache_dir / "targets"),
        target_base_url=active.as_uri() + "/targets/",
        fetcher=LocalFileFetcher(),
        bootstrap=root_bytes,
    )
    updater.refresh()

    download_dir = cache_dir / "downloads"
    download_dir.mkdir(parents=True, exist_ok=True)
    for target_path, expected_bytes in expected.items():
        target_info = updater.get_targetinfo(target_path)
        testcase.assertIsNotNone(
            target_info, f"client lacks target {target_path}"
        )
        destination = download_dir / target_path.replace("/", "_")
        downloaded = updater.download_target(
            target_info, filepath=str(destination)
        )
        testcase.assertEqual(Path(downloaded).read_bytes(), expected_bytes)


class OfflineSwitchTestCase(unittest.TestCase):
    """Shared fixture: two legal releases, signed media and a trust key."""

    def setUp(self) -> None:
        self._temporary = TemporaryDirectory()
        self.tmp = Path(self._temporary.name)

        self.receipt_signer = CryptoSigner.generate_ecdsa()
        self.trusted_keys = [self.receipt_signer.public_key]
        self.key_file = self.tmp / "receipt-key.json"
        write_receipt_key_file(self.receipt_signer.public_key, self.key_file)

        self.repo1 = build_disk_repo(
            self.tmp / "repositories" / "v1", V1_TARGETS
        )
        self.repo2 = build_disk_repo(
            self.tmp / "repositories" / "v2", V2_TARGETS
        )
        self.media1 = create_media_bundle(
            self.repo1.repo_dir,
            self.tmp / "media-v1",
            release_id="edge-release-v1",
            signer=self.receipt_signer,
            media_id="USB-STICK-001",
            sequence=1,
        )
        self.media2 = create_media_bundle(
            self.repo2.repo_dir,
            self.tmp / "media-v2",
            release_id="edge-release-v2",
            signer=self.receipt_signer,
            media_id="USB-STICK-002",
            sequence=2,
        )

    def tearDown(self) -> None:
        self._temporary.cleanup()

    def manager(self, site: Path) -> OfflineSwitchManager:
        return OfflineSwitchManager(site, self.trusted_keys)

    def make_v1_site(self, name: str = "site") -> Path:
        site = self.tmp / name
        self.manager(site).deploy(self.media1, operator="fixture-setup")
        return site

    def run_cli(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        environment = os.environ.copy()
        environment["PYTHONPATH"] = (
            str(REPO_ROOT) + os.pathsep + environment.get("PYTHONPATH", "")
        )
        return subprocess.run(
            [sys.executable, "-m", "tuf.offline_switch", *arguments],
            cwd=REPO_ROOT,
            env=environment,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )

    @staticmethod
    def last_json_line(output: str) -> dict[str, Any]:
        return json.loads(output.strip().splitlines()[-1])


class HappyPathTests(OfflineSwitchTestCase):
    """Normal staging/switch/confirmation behavior and client visibility."""

    def test_full_switch_presents_one_consistent_release(self) -> None:
        site = self.tmp / "site"
        manager = self.manager(site)

        first = manager.deploy(self.media1, operator="ops-a")
        self.assertEqual(first.phase, SwitchPhase.CONFIRMED)
        self.assertEqual(
            os.readlink(site / "current"), "releases/edge-release-v1"
        )
        assert_client_sees(
            self, site / "current", V1_TARGETS, self.tmp / "client-v1"
        )

        second = manager.deploy(
            self.media2, operator="ops-a", note="second physical drop"
        )
        self.assertEqual(second.phase, SwitchPhase.CONFIRMED)
        self.assertEqual(
            os.readlink(site / "current"), "releases/edge-release-v2"
        )
        self.assertTrue((site / "releases" / "edge-release-v1").is_dir())
        assert_client_sees(
            self, site / "current", V2_TARGETS, self.tmp / "client-v2"
        )

        log_lines = (
            (site / "state" / "signoff-log.jsonl")
            .read_text(encoding="utf-8")
            .strip()
            .splitlines()
        )
        events = [json.loads(line)["event"] for line in log_lines]
        self.assertEqual(events, ["CONFIRMED", "CONFIRMED"])

        self.assertEqual(list((site / "staging").iterdir()), [])
        history = list((site / "state" / "history").glob("*.json"))
        self.assertEqual(len(history), 2)

        status = manager.status()
        self.assertTrue(status["active_valid"])
        self.assertEqual(status["active_release"], "edge-release-v2")

    def test_switch_point_is_the_only_visibility_boundary(self) -> None:
        site = self.make_v1_site()
        manager = self.manager(site)
        observations: list[str] = []

        def hook(event: SwitchEvent) -> None:
            if event.point == FAULT_BEFORE_SWAP:
                self.assertEqual(
                    manager._pointer_release_id(), "edge-release-v1"
                )
                check = verify_tuf_repository(
                    site / "releases" / "edge-release-v2"
                )
                self.assertEqual(check.target_count, len(V2_TARGETS))
                assert_client_sees(
                    self, site / "current", V1_TARGETS, self.tmp / "client-mid"
                )
            elif event.point == FAULT_AFTER_SWAP:
                self.assertEqual(
                    manager._pointer_release_id(), "edge-release-v2"
                )
                verify_tuf_repository(site / "current")
                observations.append(event.point)

        record = manager.deploy(self.media2, hook=hook)
        self.assertEqual(record.phase, SwitchPhase.CONFIRMED)
        self.assertEqual(observations, [FAULT_AFTER_SWAP])
        assert_client_sees(
            self, site / "current", V2_TARGETS, self.tmp / "client-after-hook"
        )

    def test_tar_archive_media_import(self) -> None:
        archive = self.tmp / "media-v2.tar.gz"
        pack_media_bundle(self.media2, archive)
        site = self.tmp / "tar-site"
        record = self.manager(site).deploy(archive)
        self.assertEqual(record.release_id, "edge-release-v2")
        self.assertEqual(record.phase, SwitchPhase.CONFIRMED)
        assert_client_sees(
            self, site / "current", V2_TARGETS, self.tmp / "client-tar"
        )

    def test_cli_deploy_and_status(self) -> None:
        site = self.tmp / "cli-site"
        result = self.run_cli(
            "deploy",
            "--site",
            str(site),
            "--media",
            str(self.media1),
            "--receipt-key",
            str(self.key_file),
            "--operator",
            "cli-operator",
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        deployed = self.last_json_line(result.stdout)
        self.assertEqual(deployed["release_id"], "edge-release-v1")
        self.assertEqual(deployed["phase"], SwitchPhase.CONFIRMED)

        status_result = self.run_cli(
            "status", "--site", str(site), "--receipt-key", str(self.key_file)
        )
        self.assertEqual(status_result.returncode, 0, msg=status_result.stderr)
        status = self.last_json_line(status_result.stdout)
        self.assertTrue(status["active_valid"])
        self.assertEqual(status["active_release"], "edge-release-v1")


class SignOffEvidenceTests(OfflineSwitchTestCase):
    """Staging is gated by verified sign-off evidence."""

    def test_tampered_target_content_is_rejected_and_cleaned(self) -> None:
        site = self.make_v1_site()
        manager = self.manager(site)

        target_path = self.media2 / "targets" / "app" / "bin"
        with target_path.open("ab") as handle:
            handle.write(b"tampered-after-signing")

        with self.assertRaises(BundleIntegrityError):
            manager.stage_media(self.media2)

        self.assertEqual(
            os.readlink(site / "current"), "releases/edge-release-v1"
        )
        staging_records = manager.list_staging()
        self.assertEqual(len(staging_records), 1)
        self.assertEqual(staging_records[0].phase, SwitchPhase.REJECTED)

        report = manager.recover()
        self.assertTrue(report.healthy)
        self.assertEqual(report.pointer_release, "edge-release-v1")
        kinds = [action.kind for action in report.actions]
        self.assertIn("removed_terminal_staging", kinds)
        self.assertEqual(list((site / "staging").iterdir()), [])
        assert_client_sees(
            self, site / "current", V1_TARGETS, self.tmp / "client-tamper"
        )

    def test_tampered_receipt_signature_is_rejected(self) -> None:
        site = self.make_v1_site()
        manager = self.manager(site)

        receipt_path = self.media2 / "receipt.json"
        envelope = json.loads(receipt_path.read_text(encoding="utf-8"))
        keyid = next(iter(envelope["signatures"]))
        signature = envelope["signatures"][keyid]["signature"]
        flipped = ("0" if signature[0] != "0" else "1") + signature[1:]
        envelope["signatures"][keyid]["signature"] = flipped
        receipt_path.write_text(json.dumps(envelope), encoding="utf-8")

        with self.assertRaises(SignOffError):
            manager.stage_media(self.media2)
        self.assertEqual(
            os.readlink(site / "current"), "releases/edge-release-v1"
        )

    def test_untrusted_receipt_key_is_rejected(self) -> None:
        site = self.make_v1_site()
        untrusted = OfflineSwitchManager(
            site, [CryptoSigner.generate_ecdsa().public_key]
        )
        with self.assertRaises(SignOffError):
            untrusted.stage_media(self.media2)

    def test_invalid_release_id_rejected_at_bundle_creation(self) -> None:
        with self.assertRaises(SignOffError):
            create_media_bundle(
                self.repo1.repo_dir,
                self.tmp / "bad-media",
                release_id="../escape",
                signer=self.receipt_signer,
                media_id="USB-BAD",
            )

    def test_repository_validator_detects_changed_target(self) -> None:
        repo = self.tmp / "standalone-repo"
        build_disk_repo(repo, {"app/bin": b"original\n"})
        verify_tuf_repository(repo)
        (repo / "targets" / "app" / "bin").write_bytes(b"changed\n")
        with self.assertRaises(RepositoryVerificationError):
            verify_tuf_repository(repo)


class RollbackTests(OfflineSwitchTestCase):
    """Confirmation and rollback re-check behavior."""

    def test_rollback_restores_previous_release_and_rechecks(self) -> None:
        site = self.make_v1_site()
        manager = self.manager(site)
        manager.deploy(self.media2)
        assert_client_sees(
            self,
            site / "current",
            V2_TARGETS,
            self.tmp / "client-before-rollback",
        )

        record = manager.rollback(
            reason="operator rejected v2 sign-off after re-check",
            operator="ops-b",
        )
        self.assertEqual(record.phase, SwitchPhase.ROLLED_BACK)
        self.assertEqual(
            os.readlink(site / "current"), "releases/edge-release-v1"
        )
        assert_client_sees(
            self,
            site / "current",
            V1_TARGETS,
            self.tmp / "client-after-rollback",
        )

        log_entries = [
            json.loads(line)
            for line in (site / "state" / "signoff-log.jsonl")
            .read_text(encoding="utf-8")
            .strip()
            .splitlines()
        ]
        rollback_entries = [
            entry for entry in log_entries if entry["event"] == "ROLLBACK"
        ]
        self.assertEqual(len(rollback_entries), 1)
        self.assertIn("rejected v2", rollback_entries[0]["reason"])

        archived = json.loads(
            (site / "state" / "history" / f"{record.switch_id}.json").read_text(
                encoding="utf-8"
            )
        )
        self.assertEqual(archived["phase"], SwitchPhase.ROLLED_BACK)
        self.assertTrue((site / "releases" / "edge-release-v2").is_dir())

        report = manager.recover()
        self.assertTrue(report.healthy)
        self.assertEqual(report.pointer_release, "edge-release-v1")

    def test_rollback_without_previous_release_fails_safely(self) -> None:
        site = self.make_v1_site()
        manager = self.manager(site)
        with self.assertRaises(RollbackError):
            manager.rollback(reason="nothing to restore")
        self.assertEqual(
            os.readlink(site / "current"), "releases/edge-release-v1"
        )

    def test_cli_rollback(self) -> None:
        site = self.make_v1_site()
        self.manager(site).deploy(self.media2)
        result = self.run_cli(
            "rollback",
            "--site",
            str(site),
            "--receipt-key",
            str(self.key_file),
            "--reason",
            "cli rollback test",
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        rolled_back = self.last_json_line(result.stdout)
        self.assertEqual(rolled_back["phase"], SwitchPhase.ROLLED_BACK)
        self.assertEqual(
            os.readlink(site / "current"), "releases/edge-release-v1"
        )


class RecoveryLogicTests(OfflineSwitchTestCase):
    """In-process reconciliation of residual staging states."""

    def test_recover_resumes_verified_staging(self) -> None:
        site = self.make_v1_site()
        self.manager(site).stage_media(self.media2)

        fresh_manager = self.manager(site)
        report = fresh_manager.recover(policy="resume")
        self.assertTrue(report.healthy)
        self.assertEqual(report.pointer_release, "edge-release-v2")
        kinds = [action.kind for action in report.actions]
        self.assertIn("resumed_switch_after_crash", kinds)
        assert_client_sees(
            self, site / "current", V2_TARGETS, self.tmp / "client-resume"
        )
        self.assertEqual(list((site / "staging").iterdir()), [])

        second = fresh_manager.recover()
        self.assertEqual(
            [action.kind for action in second.actions], ["healthy"]
        )

    def test_recover_cleanup_discards_verified_staging(self) -> None:
        site = self.make_v1_site()
        self.manager(site).stage_media(self.media2)

        report = self.manager(site).recover(policy="cleanup")
        self.assertTrue(report.healthy)
        self.assertEqual(report.pointer_release, "edge-release-v1")
        kinds = [action.kind for action in report.actions]
        self.assertIn("cleaned_incomplete_switch", kinds)
        self.assertFalse((site / "releases" / "edge-release-v2").exists())
        self.assertEqual(list((site / "staging").iterdir()), [])
        assert_client_sees(
            self, site / "current", V1_TARGETS, self.tmp / "client-cleanup"
        )

    def test_orphan_staging_directory_is_removed(self) -> None:
        site = self.make_v1_site()
        orphan = site / "staging" / "sw_orphan_attempt" / "bundle"
        orphan.mkdir(parents=True)
        (orphan / "partial-copy.bin").write_bytes(b"interrupted import")

        report = self.manager(site).recover()
        self.assertTrue(report.healthy)
        self.assertIn(
            "removed_orphan_staging",
            [action.kind for action in report.actions],
        )
        self.assertFalse((site / "staging" / "sw_orphan_attempt").exists())

    def test_repair_missing_pointer_restores_latest_release(self) -> None:
        site = self.make_v1_site()
        os.unlink(site / "current")

        report = self.manager(site).recover()
        self.assertTrue(report.healthy)
        self.assertEqual(report.pointer_release, "edge-release-v1")
        self.assertIn(
            "repaired_missing_pointer",
            [action.kind for action in report.actions],
        )
        assert_client_sees(
            self, site / "current", V1_TARGETS, self.tmp / "client-repair"
        )

    def test_recover_without_recovery_raises_on_unverifiable_active(
        self,
    ) -> None:
        site = self.make_v1_site()
        manager = self.manager(site)
        # Corrupt the active tree after confirmation: recovery must refuse
        # to report a healthy site instead of serving a broken release.
        (
            site / "releases" / "edge-release-v1" / "targets" / "app" / "bin"
        ).write_bytes(b"corrupted\n")
        with self.assertRaises(RecoveryError):
            manager.recover()


@unittest.skipIf(sys.platform == "win32", "POSIX SIGKILL fault injection")
class FaultInjectionSubprocessTests(OfflineSwitchTestCase):
    """Prove crash recovery/cleanup after a real abort at the switch point."""

    def _fault_scenario(self, fault_point: str, policy: str) -> None:
        scenario = f"{fault_point}-{policy}"
        site = self.make_v1_site(name=f"site-{scenario}")

        crashed_process = self.run_cli(
            "switch",
            "--site",
            str(site),
            "--media",
            str(self.media2),
            "--receipt-key",
            str(self.key_file),
            "--fault-at",
            fault_point,
        )
        self.assertEqual(
            crashed_process.returncode,
            -9,
            msg=f"expected SIGKILL abort, got {crashed_process.returncode}; "
            f"stderr={crashed_process.stderr}",
        )

        pointer_after_crash = os.readlink(site / "current")
        if fault_point == FAULT_BEFORE_SWAP:
            self.assertEqual(pointer_after_crash, "releases/edge-release-v1")
            self.assertTrue((site / "releases" / "edge-release-v2").is_dir())
        else:
            self.assertEqual(pointer_after_crash, "releases/edge-release-v2")

        record_files = list((site / "staging").glob("*/switch.json"))
        self.assertEqual(len(record_files), 1)
        crashed_record = json.loads(record_files[0].read_text(encoding="utf-8"))
        self.assertEqual(crashed_record["phase"], SwitchPhase.SWITCHING)
        switch_id = crashed_record["switch_id"]

        recovery = self.run_cli(
            "recover",
            "--site",
            str(site),
            "--receipt-key",
            str(self.key_file),
            "--policy",
            policy,
        )
        self.assertEqual(recovery.returncode, 0, msg=recovery.stderr)
        report = self.last_json_line(recovery.stdout)
        self.assertTrue(report["healthy"], msg=report)

        if policy == "resume":
            self.assertEqual(report["pointer_release"], "edge-release-v2")
            assert_client_sees(
                self,
                site / "current",
                V2_TARGETS,
                self.tmp / f"client-{scenario}",
            )
            self.assertEqual(list((site / "staging").iterdir()), [])
            self.assertTrue(
                (site / "state" / "history" / f"{switch_id}.json").is_file()
            )
        else:
            self.assertEqual(report["pointer_release"], "edge-release-v1")
            assert_client_sees(
                self,
                site / "current",
                V1_TARGETS,
                self.tmp / f"client-{scenario}",
            )
            self.assertFalse((site / "releases" / "edge-release-v2").exists())
            self.assertEqual(list((site / "staging").iterdir()), [])

        # Recovery is idempotent from yet another fresh process.
        second_recovery = self.run_cli(
            "recover",
            "--site",
            str(site),
            "--receipt-key",
            str(self.key_file),
            "--policy",
            policy,
        )
        self.assertEqual(
            second_recovery.returncode, 0, msg=second_recovery.stderr
        )
        second_report = self.last_json_line(second_recovery.stdout)
        self.assertTrue(second_report["healthy"])
        expected_release = (
            "edge-release-v2" if policy == "resume" else "edge-release-v1"
        )
        self.assertEqual(second_report["pointer_release"], expected_release)

    def test_before_swap_abort_then_resume(self) -> None:
        self._fault_scenario(FAULT_BEFORE_SWAP, "resume")

    def test_after_swap_abort_then_resume(self) -> None:
        self._fault_scenario(FAULT_AFTER_SWAP, "resume")

    def test_before_swap_abort_then_cleanup(self) -> None:
        self._fault_scenario(FAULT_BEFORE_SWAP, "cleanup")

    def test_after_swap_abort_then_cleanup(self) -> None:
        self._fault_scenario(FAULT_AFTER_SWAP, "cleanup")


if __name__ == "__main__":
    unittest.main(verbosity=2)
