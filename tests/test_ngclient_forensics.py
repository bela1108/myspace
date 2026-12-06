# Copyright 2026, the TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Tests for offline ngclient metadata path reconstruction."""

from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path

from securesystemslib.signer import CryptoSigner

from tuf.api.metadata import (
    DelegatedRole,
    Delegations,
    Metadata,
    MetaFile,
    Root,
    Snapshot,
    TargetFile,
    Targets,
    Timestamp,
)
from tuf.ngclient.forensics import (
    EvidenceBundle,
    MetadataArchive,
    PathCandidate,
    PathLineage,
    ReconstructionReport,
    TargetArtifact,
    load_bundle_directory,
    main,
    reconstruct_bundle,
)

REFERENCE_TIME = datetime(2026, 12, 7, tzinfo=UTC)
EXPIRY = REFERENCE_TIME + timedelta(days=30)


class ForensicFixture:
    """Builds signed TUF chains with separate role keys."""

    def __init__(self) -> None:
        self.root_signer = CryptoSigner.generate_ed25519()
        self.timestamp_signer = CryptoSigner.generate_ed25519()
        self.snapshot_signer = CryptoSigner.generate_ed25519()
        self.targets_signer = CryptoSigner.generate_ed25519()

        self.root_md = Metadata(Root(expires=EXPIRY))
        for role, signer in [
            (Root.type, self.root_signer),
            (Timestamp.type, self.timestamp_signer),
            (Snapshot.type, self.snapshot_signer),
            (Targets.type, self.targets_signer),
        ]:
            self.root_md.signed.add_key(signer.public_key, role)
        self.root_md.sign(self.root_signer)
        self.root_bytes = self.root_md.to_bytes()

    def chain(
        self,
        target_contents: dict[str, bytes],
        *,
        targets_version: int = 1,
        snapshot_version: int = 1,
        timestamp_version: int = 1,
        expires: datetime = EXPIRY,
    ) -> tuple[dict[str, bytes], dict[str, TargetFile]]:
        target_infos = {
            path: TargetFile.from_data(path, content, ["sha256"])
            for path, content in target_contents.items()
        }
        targets_md = Metadata(
            Targets(
                version=targets_version,
                expires=expires,
                targets=dict(target_infos),
            )
        )
        targets_md.sign(self.targets_signer)
        targets_bytes = targets_md.to_bytes()

        snapshot_md = Metadata(
            Snapshot(
                version=snapshot_version,
                expires=expires,
                meta={
                    "targets.json": MetaFile.from_data(
                        targets_version, targets_bytes, ["sha256"]
                    )
                },
            )
        )
        snapshot_md.sign(self.snapshot_signer)
        snapshot_bytes = snapshot_md.to_bytes()

        timestamp_md = Metadata(
            Timestamp(
                version=timestamp_version,
                expires=expires,
                snapshot_meta=MetaFile.from_data(
                    snapshot_version, snapshot_bytes, ["sha256"]
                ),
            )
        )
        timestamp_md.sign(self.timestamp_signer)
        timestamp_bytes = timestamp_md.to_bytes()

        files = {
            Root.type: self.root_bytes,
            Timestamp.type: timestamp_bytes,
            Snapshot.type: snapshot_bytes,
            Targets.type: targets_bytes,
        }
        return files, target_infos

    def archive(
        self, archive_id: str, files: dict[str, bytes]
    ) -> MetadataArchive:
        return MetadataArchive(
            archive_id=archive_id,
            metadata=dict(files),
            sources={role: f"{role}.json" for role in files},
        )


def candidate_for(
    report: ReconstructionReport, artifact_id: str, target_path: str
) -> PathCandidate:
    for candidate in report.paths:
        if (
            candidate.artifact_id == artifact_id
            and candidate.target_path == target_path
        ):
            return candidate
    raise AssertionError(f"Missing candidate {artifact_id}/{target_path}")


def lineage_for(report: ReconstructionReport, target_path: str) -> PathLineage:
    for lineage in report.lineages:
        if lineage.target_path == target_path:
            return lineage
    raise AssertionError(f"Missing lineage {target_path}")


class TestForensicReconstruction(unittest.TestCase):
    def test_identical_digest_only_trusted_snapshot_attribution(self) -> None:
        fixture = ForensicFixture()
        incident = b"incident target content\n"
        control = b"independent normal update content\n"

        trusted_files, _ = fixture.chain(
            {
                "release/app.bin": incident,
                "release/control.bin": control,
            }
        )
        trusted_archive = fixture.archive("trusted-side", trusted_files)

        orphan_target = TargetFile.from_data(
            "release/app.bin", incident, ["sha256"]
        )
        orphan_md = Metadata(
            Targets(
                version=2,
                expires=EXPIRY,
                targets={"release/app.bin": orphan_target},
            )
        )
        orphan_signer = CryptoSigner.generate_ed25519()
        orphan_md.sign(orphan_signer)
        orphan_archive = MetadataArchive(
            archive_id="duplicate-side",
            metadata={Targets.type: orphan_md.to_bytes()},
            sources={Targets.type: "targets.json"},
        )

        bundle = EvidenceBundle(
            trusted_root=fixture.root_bytes,
            archives=[trusted_archive, orphan_archive],
            artifacts=[
                TargetArtifact("app", incident, "app.bin"),
                TargetArtifact("control", control, "control.bin"),
            ],
            reference_time=REFERENCE_TIME,
        )
        report = reconstruct_bundle(bundle)
        serialized = json.loads(report.to_json())

        self.assertTrue(report.trust_anchor_verified)
        app = candidate_for(report, "app", "release/app.bin")
        self.assertEqual(app.status, "confirmed")
        self.assertEqual(app.attribution_archive_id, "trusted-side")
        self.assertEqual(app.attribution_role, Targets.type)
        self.assertEqual(
            [route.archive_id for route in app.routes],
            ["trusted-side", "duplicate-side"],
        )
        self.assertEqual(
            [route.trust_state for route in app.routes],
            ["verified", "incomplete"],
        )
        self.assertTrue(app.missing_signature_materials)
        self.assertIn(
            "timestamp.json metadata file is absent",
            app.missing_signature_materials[0],
        )
        self.assertIn(
            fixture.targets_signer.public_key.keyid,
            json.dumps(serialized),
        )

        lineage = lineage_for(report, "release/app.bin")
        self.assertEqual(lineage.relation, "same_digest_reoccurrence")
        self.assertEqual(
            lineage.trusted_occurrence_keys,
            ["trusted-side/targets/release/app.bin"],
        )

        control_candidate = candidate_for(
            report, "control", "release/control.bin"
        )
        self.assertEqual(control_candidate.status, "confirmed")
        self.assertEqual(
            report.verified_target_paths,
            ["release/app.bin", "release/control.bin"],
        )

    def test_unverified_candidate_lists_missing_signature_materials(
        self,
    ) -> None:
        fixture = ForensicFixture()
        content = b"only an unsigned-looking description remains\n"
        target = TargetFile.from_data("pkg/app", content, ["sha256"])
        targets_md = Metadata(
            Targets(expires=EXPIRY, targets={"pkg/app": target})
        )
        unrelated_signer = CryptoSigner.generate_ed25519()
        targets_md.sign(unrelated_signer)
        archive = MetadataArchive(
            "orphan",
            {Targets.type: targets_md.to_bytes()},
            {Targets.type: "targets.json"},
        )

        report = reconstruct_bundle(
            EvidenceBundle(
                trusted_root=fixture.root_bytes,
                archives=[archive],
                artifacts=[TargetArtifact("app", content)],
                reference_time=REFERENCE_TIME,
            )
        )

        candidate = candidate_for(report, "app", "pkg/app")
        self.assertEqual(candidate.status, "possible_unverified")
        route = candidate.routes[0]
        self.assertEqual(route.trust_state, "incomplete")
        materials = "\n".join(candidate.missing_signature_materials)
        self.assertIn("timestamp.json metadata file is absent", materials)
        self.assertIn("snapshot.json metadata file is absent", materials)
        self.assertIn("targets: threshold 1", materials)
        self.assertIn(fixture.targets_signer.public_key.keyid, materials)

    def test_signed_versions_order_replaced_digest_generations(self) -> None:
        fixture = ForensicFixture()
        old_content = b"old release content\n"
        new_content = b"new release content with different digest\n"
        old_files, _ = fixture.chain(
            {"release/rotated.bin": old_content},
            targets_version=1,
            snapshot_version=1,
            timestamp_version=1,
        )
        new_files, _ = fixture.chain(
            {"release/rotated.bin": new_content},
            targets_version=2,
            snapshot_version=2,
            timestamp_version=2,
        )

        report = reconstruct_bundle(
            EvidenceBundle(
                trusted_root=fixture.root_bytes,
                archives=[
                    fixture.archive("old-generation", old_files),
                    fixture.archive("new-generation", new_files),
                ],
                artifacts=[
                    TargetArtifact("old", old_content),
                    TargetArtifact("new", new_content),
                ],
                reference_time=REFERENCE_TIME,
            )
        )

        old_candidate = candidate_for(report, "old", "release/rotated.bin")
        new_candidate = candidate_for(report, "new", "release/rotated.bin")
        self.assertEqual(old_candidate.status, "confirmed")
        self.assertEqual(old_candidate.attribution_archive_id, "old-generation")
        self.assertEqual(new_candidate.status, "confirmed")
        self.assertEqual(new_candidate.attribution_archive_id, "new-generation")

        lineage = lineage_for(report, "release/rotated.bin")
        self.assertEqual(lineage.relation, "replaced_digest_generations")
        self.assertIn("[1, 1, 1]", lineage.time_basis[0])
        self.assertIn("[2, 2, 2]", lineage.time_basis[1])

    def test_expired_chain_remains_cryptographically_attributable(self) -> None:
        fixture = ForensicFixture()
        content = b"historical update content\n"
        expired = REFERENCE_TIME - timedelta(days=1)
        files, _ = fixture.chain(
            {"release/historical.bin": content}, expires=expired
        )

        report = reconstruct_bundle(
            EvidenceBundle(
                trusted_root=fixture.root_bytes,
                archives=[fixture.archive("historical", files)],
                artifacts=[TargetArtifact("historical", content)],
                reference_time=REFERENCE_TIME,
            )
        )

        candidate = candidate_for(
            report, "historical", "release/historical.bin"
        )
        self.assertEqual(candidate.status, "confirmed")
        self.assertEqual(candidate.routes[0].freshness_state, "expired")
        self.assertTrue(
            any(
                "incident validity window" in reason
                for reason in candidate.reasons
            )
        )

    def test_directory_bundle_loader_and_json_report(self) -> None:
        fixture = ForensicFixture()
        content = b"directory bundle target\n"
        files, _ = fixture.chain({"release/app.bin": content})

        with tempfile.TemporaryDirectory() as temporary:
            bundle_dir = Path(temporary)
            target_dir = bundle_dir / "targets"
            archive_dir = bundle_dir / "archives" / "captured-state"
            target_dir.mkdir(parents=True)
            archive_dir.mkdir(parents=True)
            (target_dir / "app.bin").write_bytes(content)
            (bundle_dir / "trusted-root.json").write_bytes(fixture.root_bytes)
            for role, data in files.items():
                filename = f"{role}.json"
                (archive_dir / filename).write_bytes(data)

            bundle = load_bundle_directory(
                bundle_dir, reference_time=REFERENCE_TIME
            )
            report = reconstruct_bundle(bundle)

            self.assertEqual(bundle.artifacts[0].artifact_id, "app.bin")
            self.assertEqual(bundle.archives[0].archive_id, "captured-state")
            candidate = candidate_for(report, "app.bin", "release/app.bin")
            self.assertEqual(candidate.status, "confirmed")
            json.loads(report.to_json())

    def test_delegated_role_chain_is_reconstructed(self) -> None:
        fixture = ForensicFixture()
        delegate_signer = CryptoSigner.generate_ed25519()
        delegate_role = DelegatedRole(
            name="packages",
            keyids=[],
            threshold=1,
            terminating=False,
            paths=["packages/*"],
        )
        top_targets = Targets(
            expires=EXPIRY,
            delegations=Delegations({}, roles={"packages": delegate_role}),
        )
        top_targets.add_key(delegate_signer.public_key, "packages")
        top_md = Metadata(top_targets)
        top_md.sign(fixture.targets_signer)
        top_bytes = top_md.to_bytes()

        delegated_content = b"delegated package content\n"
        delegated_target = TargetFile.from_data(
            "packages/app.bin", delegated_content, ["sha256"]
        )
        delegated_md = Metadata(
            Targets(
                version=1,
                expires=EXPIRY,
                targets={"packages/app.bin": delegated_target},
            )
        )
        delegated_md.sign(delegate_signer)
        delegated_bytes = delegated_md.to_bytes()

        snapshot_md = Metadata(
            Snapshot(
                version=1,
                expires=EXPIRY,
                meta={
                    "targets.json": MetaFile.from_data(
                        1, top_bytes, ["sha256"]
                    ),
                    "packages.json": MetaFile.from_data(
                        1, delegated_bytes, ["sha256"]
                    ),
                },
            )
        )
        snapshot_md.sign(fixture.snapshot_signer)
        snapshot_bytes = snapshot_md.to_bytes()

        timestamp_md = Metadata(
            Timestamp(
                version=1,
                expires=EXPIRY,
                snapshot_meta=MetaFile.from_data(1, snapshot_bytes, ["sha256"]),
            )
        )
        timestamp_md.sign(fixture.timestamp_signer)
        timestamp_bytes = timestamp_md.to_bytes()

        archive = MetadataArchive(
            "delegated-archive",
            {
                Root.type: fixture.root_bytes,
                Timestamp.type: timestamp_bytes,
                Snapshot.type: snapshot_bytes,
                Targets.type: top_bytes,
                "packages": delegated_bytes,
            },
        )
        report = reconstruct_bundle(
            EvidenceBundle(
                trusted_root=fixture.root_bytes,
                archives=[archive],
                artifacts=[TargetArtifact("pkg", delegated_content)],
                reference_time=REFERENCE_TIME,
            )
        )

        candidate = candidate_for(report, "pkg", "packages/app.bin")
        self.assertEqual(candidate.status, "confirmed")
        self.assertEqual(candidate.attribution_role, "packages")
        self.assertEqual(candidate.routes[0].trust_state, "verified")

    def test_cli_writes_json_report(self) -> None:
        fixture = ForensicFixture()
        content = b"cli bundle target\n"
        files, _ = fixture.chain({"release/cli.bin": content})

        with tempfile.TemporaryDirectory() as temporary:
            bundle_dir = Path(temporary)
            target_dir = bundle_dir / "targets"
            archive_dir = bundle_dir / "archives" / "captured-state"
            target_dir.mkdir(parents=True)
            archive_dir.mkdir(parents=True)
            (target_dir / "cli.bin").write_bytes(content)
            (bundle_dir / "trusted-root.json").write_bytes(fixture.root_bytes)
            for role, data in files.items():
                (archive_dir / f"{role}.json").write_bytes(data)

            output_path = bundle_dir / "report.json"
            stdout = io.StringIO()
            reference_time = REFERENCE_TIME.isoformat().replace("+00:00", "Z")
            with contextlib.redirect_stdout(stdout):
                return_code = main(
                    [
                        "--bundle",
                        str(bundle_dir),
                        "--reference-time",
                        reference_time,
                        "--output",
                        str(output_path),
                    ]
                )

            self.assertEqual(return_code, 0)
            self.assertEqual(stdout.getvalue(), "")
            report_data = json.loads(output_path.read_text(encoding="utf-8"))
            self.assertTrue(report_data["trust_anchor_verified"])
            self.assertEqual(report_data["paths"][0]["status"], "confirmed")


if __name__ == "__main__":
    unittest.main()
