#!/usr/bin/env python3
# Copyright 2026 python-tuf contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Offline renewal preview rehearsal for a synthetic TUF repository.

This script builds a small but realistic repository graph with a fixed clock
and deterministic synthetic Ed25519 signing fixtures (keys are derived from
fixed seeds, so every run is reproducible and fully offline).

The graph exercises a three-level parent/child chain::

    root
    +-- targets
        +-- ops (delegated targets role, v2)
            +-- catalog (v3) -- renewal within the on-call span cap
            |                    -> READY with a signed draft
            +-- infra   (v1) -- 180d span exceeds the 30d on-call cap and
                                 only an on-call approval is attached
                                 -> PENDING_APPROVAL (maintainer missing)
        +-- legacy (v1) -- its existing signature is corrupted
                           -> INVALID (concretely defective object)

It runs the preview_renewals planner from tuf.repository.renewal_preview
against the metadata files written to the output directory (metadata-file
layer) and writes a review bundle: structured JSON report, Chinese Markdown
review, plain-text summary, current metadata and proposed draft metadata.

Usage::

    python examples/renewal_preview/renewal_preview_demo.py \
        --out renewal-preview
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # noqa: E402
    Ed25519PrivateKey,
)
from securesystemslib.signer import CryptoSigner, Key, Signature  # noqa: E402

from tuf.api.metadata import (  # noqa: E402
    DelegatedRole,
    Delegations,
    Metadata,
    Root,
    Signed,
    Snapshot,
    Targets,
    Timestamp,
)
from tuf.repository.renewal_preview import (  # noqa: E402
    Approval,
    RenewalGraph,
    RenewalPolicy,
    RenewalRequest,
    format_utc,
    preview_renewals,
)

#: Fixed rehearsal clock (the date of this evaluation scenario).
FIXED_CLOCK = datetime(2026, 12, 4, 0, 0, 0, tzinfo=UTC)
DEFAULT_CLOCK_TEXT = "2026-12-04T00:00:00Z"

# Fixed expiry timestamps for the synthetic current metadata.
ROOT_EXPIRES = datetime(2027, 6, 30, 0, 0, 0, tzinfo=UTC)
TOP_TARGETS_EXPIRES = datetime(2027, 1, 15, 0, 0, 0, tzinfo=UTC)
OPS_EXPIRES = datetime(2027, 1, 1, 0, 0, 0, tzinfo=UTC)
CATALOG_EXPIRES = datetime(2026, 12, 14, 0, 0, 0, tzinfo=UTC)
INFRA_EXPIRES = datetime(2026, 12, 12, 0, 0, 0, tzinfo=UTC)
LEGACY_EXPIRES = datetime(2026, 12, 8, 0, 0, 0, tzinfo=UTC)
NEAR_EXPIRY = datetime(2026, 12, 10, 0, 0, 0, tzinfo=UTC)

ROLE_KEYIDS = {
    "root": "fix-root",
    "timestamp": "fix-timestamp",
    "snapshot": "fix-snapshot",
    "targets": "fix-targets",
    "ops": "fix-ops",
    "catalog": "fix-catalog",
    "infra": "fix-infra",
    "legacy": "fix-legacy",
}


def fixture_signer(keyid: str) -> CryptoSigner:
    """Build a deterministic Ed25519 fixture signer for the given keyid.

    The private seed is derived with SHA-256 from a fixed domain-separated
    label and the keyid, so signatures are reproducible across runs while
    still exercising the real TUF/securesystemslib verification path.
    """
    seed = hashlib.sha256(
        b"tuf-renewal-preview/fixture-v1/" + keyid.encode("utf-8")
    ).digest()
    private_key = Ed25519PrivateKey.from_private_bytes(seed)
    public_hex = private_key.public_key().public_bytes_raw().hex()
    public_key = Key.from_dict(
        keyid,
        {
            "keytype": "ed25519",
            "scheme": "ed25519",
            "keyval": {"public": public_hex},
        },
    )
    return CryptoSigner(private_key, public_key)


def sign_metadata(signed: Signed, signer: CryptoSigner) -> Metadata:
    """Wrap a payload in Metadata and sign it with the fixture signer."""
    metadata = Metadata(signed)
    metadata.sign(signer)
    return metadata


def corrupt_signature(metadata: Metadata, keyid: str) -> None:
    """Flip the first nibble of an existing signature to make it invalid."""
    signature = metadata.signatures[keyid]
    replacement = "0" if signature.signature[0] != "0" else "1"
    corrupted = replacement + signature.signature[1:]
    metadata.signatures[keyid] = Signature(keyid=signature.keyid, sig=corrupted)


def build_synthetic_repository() -> tuple[
    dict[str, Metadata], dict[str, CryptoSigner]
]:
    """Construct the deterministic synthetic metadata graph in memory."""
    signers = {
        role: fixture_signer(keyid) for role, keyid in ROLE_KEYIDS.items()
    }

    root_signed = Root(version=1, expires=ROOT_EXPIRES)
    for role_name in ("root", "timestamp", "snapshot", "targets"):
        root_signed.add_key(signers[role_name].public_key, role_name)
    root_md = sign_metadata(root_signed, signers["root"])

    timestamp_md = sign_metadata(
        Timestamp(version=1, expires=NEAR_EXPIRY), signers["timestamp"]
    )
    snapshot_md = sign_metadata(
        Snapshot(version=1, expires=NEAR_EXPIRY), signers["snapshot"]
    )

    ops_key = signers["ops"].public_key
    legacy_key = signers["legacy"].public_key
    targets_signed = Targets(
        version=1,
        expires=TOP_TARGETS_EXPIRES,
        delegations=Delegations(
            keys={ops_key.keyid: ops_key, legacy_key.keyid: legacy_key},
            roles={
                "ops": DelegatedRole(
                    name="ops",
                    keyids=[ops_key.keyid],
                    threshold=1,
                    terminating=False,
                    paths=["ops/*"],
                ),
                "legacy": DelegatedRole(
                    name="legacy",
                    keyids=[legacy_key.keyid],
                    threshold=1,
                    terminating=False,
                    paths=["legacy/*"],
                ),
            },
        ),
    )
    targets_md = sign_metadata(targets_signed, signers["targets"])

    catalog_key = signers["catalog"].public_key
    infra_key = signers["infra"].public_key
    ops_signed = Targets(
        version=2,
        expires=OPS_EXPIRES,
        delegations=Delegations(
            keys={catalog_key.keyid: catalog_key, infra_key.keyid: infra_key},
            roles={
                "catalog": DelegatedRole(
                    name="catalog",
                    keyids=[catalog_key.keyid],
                    threshold=1,
                    terminating=False,
                    paths=["ops/catalog/*"],
                ),
                "infra": DelegatedRole(
                    name="infra",
                    keyids=[infra_key.keyid],
                    threshold=1,
                    terminating=False,
                    paths=["ops/infra/*"],
                ),
            },
        ),
    )
    ops_md = sign_metadata(ops_signed, signers["ops"])

    catalog_md = sign_metadata(
        Targets(version=3, expires=CATALOG_EXPIRES), signers["catalog"]
    )
    infra_md = sign_metadata(
        Targets(version=1, expires=INFRA_EXPIRES), signers["infra"]
    )

    legacy_md = sign_metadata(
        Targets(version=1, expires=LEGACY_EXPIRES), signers["legacy"]
    )
    corrupt_signature(legacy_md, ROLE_KEYIDS["legacy"])

    metadata = {
        "root": root_md,
        "timestamp": timestamp_md,
        "snapshot": snapshot_md,
        "targets": targets_md,
        "ops": ops_md,
        "catalog": catalog_md,
        "infra": infra_md,
        "legacy": legacy_md,
    }
    return metadata, signers


def build_requests() -> list[RenewalRequest]:
    """Build the three rehearsal requests covering all verdicts."""
    return [
        RenewalRequest(
            role="catalog",
            renew_for=timedelta(days=21),
            approvals=[
                Approval(
                    approver="oncall",
                    ticket="ONCALL-20261204-CATALOG-01",
                    note="21d extension inside the 30d on-call cap",
                )
            ],
            reason="routine near-expiry renewal of the catalog role",
        ),
        RenewalRequest(
            role="infra",
            renew_for=timedelta(days=180),
            approvals=[
                Approval(
                    approver="oncall",
                    ticket="ONCALL-20261204-INFRA-02",
                    note="on-call recorded it but lacks span authority",
                )
            ],
            reason="quarterly infrastructure renewal exceeding the cap",
        ),
        RenewalRequest(
            role="legacy",
            renew_for=timedelta(days=14),
            approvals=[
                Approval(
                    approver="oncall",
                    ticket="ONCALL-20261204-LEGACY-03",
                )
            ],
            reason="renew the archived legacy role",
        ),
    ]


def write_fixture_manifest(
    path: Path, signers: dict[str, CryptoSigner]
) -> None:
    """Write a JSON manifest describing the synthetic fixture keys."""
    manifest: dict[str, Any] = {
        "description": (
            "Deterministic synthetic Ed25519 fixtures for the offline "
            "renewal preview rehearsal"
        ),
        "fixed_clock": format_utc(FIXED_CLOCK),
        "seed_derivation": (
            "Ed25519 seed = SHA-256(b'tuf-renewal-preview/fixture-v1/' "
            "+ keyid) digest (first 32 bytes)"
        ),
        "roles": {
            role: {
                "keyid": ROLE_KEYIDS[role],
                "keytype": "ed25519",
                "scheme": "ed25519",
                "public_hex": signers[role].public_key.keyval["public"],
            }
            for role in ROLE_KEYIDS
        },
    }
    path.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8"
    )


def run(out_dir: Path, clock_text: str = DEFAULT_CLOCK_TEXT) -> int:
    """Run the rehearsal and write the review bundle; return process code."""
    clock = datetime.strptime(clock_text, "%Y-%m-%dT%H:%M:%SZ").replace(
        tzinfo=UTC
    )
    if clock != FIXED_CLOCK:
        print(f"note: using requested fixed clock {format_utc(clock)}")

    metadata, signers = build_synthetic_repository()

    metadata_dir = out_dir / "metadata"
    drafts_dir = out_dir / "drafts"
    report_dir = out_dir / "report"
    metadata_dir.mkdir(parents=True, exist_ok=True)
    drafts_dir.mkdir(parents=True, exist_ok=True)
    report_dir.mkdir(parents=True, exist_ok=True)

    for role, role_metadata in metadata.items():
        (metadata_dir / f"{role}.json").write_bytes(role_metadata.to_bytes())

    write_fixture_manifest(report_dir / "synthetic-fixtures.json", signers)

    # Exercise the metadata-file layer: reload the written repository and
    # resolve the parent/child graph from the JSON files.
    graph = RenewalGraph.from_directory(metadata_dir)
    policy = RenewalPolicy(oncall_max_span=timedelta(days=30))
    requests = build_requests()
    draft_signers = {
        role: [signers[role]] for role in ("catalog", "infra", "legacy")
    }
    report = preview_renewals(
        graph,
        requests,
        policy,
        clock=clock,
        actor="oncall",
        signers=draft_signers,
    )

    report.write_json(report_dir / "renewal-preview-report.json")
    (out_dir / "RENEWAL_PREVIEW.md").write_text(
        report.render_markdown(), encoding="utf-8"
    )
    (report_dir / "renewal-preview.txt").write_text(
        report.render_text(), encoding="utf-8"
    )

    for preview in report.roles:
        if preview.draft is None:
            continue
        if preview.draft_signed:
            draft_path = drafts_dir / f"{preview.role}.renewed.json"
        else:
            draft_path = drafts_dir / f"{preview.role}.renewed.draft.json"
        draft_path.write_bytes(preview.draft.to_bytes())

    print(report.render_text())
    print()
    print(f"review bundle written to: {out_dir}")
    print(f"  - Markdown review: {out_dir / 'RENEWAL_PREVIEW.md'}")
    print(f"  - JSON report:     {report_dir / 'renewal-preview-report.json'}")
    print(f"  - Current metadata: {metadata_dir}")
    print(f"  - Draft metadata:   {drafts_dir}")

    summary = report.to_dict()["summary"]
    if summary["ready"] != 1 or summary["pending_approval"] != 1:
        print(
            "unexpected rehearsal outcome: expected exactly one READY and "
            "one PENDING_APPROVAL role",
            file=sys.stderr,
        )
        return 2
    return 0


def main(argv: list[str] | None = None) -> int:
    """Parse CLI arguments and run the rehearsal."""
    parser = argparse.ArgumentParser(
        description="Offline TUF role renewal preview rehearsal"
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=Path("renewal-preview"),
        help="directory for the review bundle (default: ./renewal-preview)",
    )
    parser.add_argument(
        "--clock",
        default=DEFAULT_CLOCK_TEXT,
        help="fixed UTC clock as YYYY-MM-DDTHH:MM:SSZ "
        f"(default: {DEFAULT_CLOCK_TEXT})",
    )
    args = parser.parse_args(argv)
    return run(args.out, args.clock)


if __name__ == "__main__":
    raise SystemExit(main())
