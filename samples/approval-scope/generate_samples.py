#!/usr/bin/env python3
"""Generate the approval-scope dual-line sample bundles and reports.

This script reproduces the acceptance story offline: one change is built
first on a prerelease line and then on a formal/release line, both using
the same signed approval.  It writes two bundle manifests and the
corresponding JSON/text review reports under the sample directory.

Run from the repository root:

    .venv/bin/python samples/approval-scope/generate_samples.py

The approval is signed with the in-toto test RSA fixture key under
tests/pems; it is a public test key, not a real approver credential.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from in_toto.approval_scope import (  # noqa: E402
    render_text,
    review_approval_sharing,
    sign_approval,
)
from in_toto.models._signer import (  # noqa: E402
    load_crypto_signer_from_pkcs8_file,
    load_public_key_from_file,
)

SAMPLE_DIR = Path(__file__).resolve().parent
PEMS_DIR = ROOT / "tests" / "pems"

APPROVAL_ID = "APR-2026-009"
CHANGE_ID = "CHG-20261202-42"
APPROVER = "alice@example.com"
LICENSE_PERMIT_ID = "SHR-LICENSE"


def digest(label: str) -> str:
    """Return a stable sha256 hex digest for a semantic label."""
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def write_json(path: Path, data: Any) -> None:
    """Write pretty, sorted JSON to path."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False)
        + chr(10),
        encoding="utf-8",
    )


def write_text(path: Path, text: str) -> None:
    """Write a UTF-8 text report."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text + chr(10), encoding="utf-8")


def app_item(package: str, name: str, digest_value: str) -> dict[str, Any]:
    """Build a package item document."""
    return {
        "item_id": f"{package}::{name}",
        "package": package,
        "name": name,
        "path": name,
        "hashes": {"sha256": digest_value},
    }


def license_item(package: str, license_digest: str) -> dict[str, Any]:
    """Build the shared license package item."""
    return app_item(package, "src/license.txt", license_digest)


def sharing_policy(license_digest: str) -> dict[str, Any]:
    """Build the explicit cross-line sharing policy."""
    return {
        "policy_id": "SHARE-POLICY-1",
        "permits": [
            {
                "permit_id": LICENSE_PERMIT_ID,
                "kind": "material",
                "path": "src/license.txt",
                "hashes": {"sha256": license_digest},
                "from_line": "prerelease",
                "to_line": "release",
                "granted_by": "compliance@example.com",
                "reason": "Unchanged third-party license may cross lines",
            }
        ],
    }


def negative_bundle(  # noqa: PLR0913
    app_pre: str,
    app_rel: str,
    license_digest: str,
    layout_pre: str,
    layout_rel: str,
    signer: Any,
) -> dict[str, Any]:
    """Build the story where the release app source digest diverges."""
    approval = {
        "approval_id": APPROVAL_ID,
        "change_id": CHANGE_ID,
        "approver": APPROVER,
        "approver_keyid": "alice-demo-key",
        "issued_at": "2026-12-02T00:30:00Z",
        "summary": "Approval issued against the prerelease layout/materials",
        "lines": ["prerelease"],
        "materials": [
            {"path": "src/app.py", "hashes": {"sha256": app_pre}},
            {"path": "src/license.txt", "hashes": {"sha256": license_digest}},
        ],
        "layouts": [
            {
                "layout_id": "layout-prerelease-v1",
                "hashes": {"sha256": layout_pre},
            }
        ],
    }
    sign_approval(approval, signer)
    return {
        "change_id": CHANGE_ID,
        "approvals": [approval],
        "sharing_policy": sharing_policy(license_digest),
        "lines": [
            {
                "line_id": "prerelease",
                "role": "prerelease",
                "label": "Prerelease build line",
                "layout": {
                    "layout_id": "layout-prerelease-v1",
                    "hashes": {"sha256": layout_pre},
                },
                "approval_ids": [APPROVAL_ID],
                "items": [
                    app_item(
                        "dist/myapp-1.4.0-rc1.tar.gz",
                        "src/app.py",
                        app_pre,
                    ),
                    license_item("dist/myapp-1.4.0-rc1.tar.gz", license_digest),
                ],
            },
            {
                "line_id": "release",
                "role": "release",
                "label": "Formal release package line",
                "layout": {
                    "layout_id": "layout-release-v1",
                    "hashes": {"sha256": layout_rel},
                },
                "approval_ids": [APPROVAL_ID],
                "items": [
                    app_item(
                        "dist/myapp-1.4.0.tar.gz",
                        "src/app.py",
                        app_rel,
                    ),
                    license_item("dist/myapp-1.4.0.tar.gz", license_digest),
                ],
            },
        ],
    }


def positive_bundle(  # noqa: PLR0913
    app_pre: str,
    app_rel: str,
    license_digest: str,
    layout_pre: str,
    layout_rel: str,
    signer: Any,
) -> dict[str, Any]:
    """Build the control story where scope explicitly covers both lines."""
    approval = {
        "approval_id": APPROVAL_ID,
        "change_id": CHANGE_ID,
        "approver": APPROVER,
        "approver_keyid": "alice-demo-key",
        "issued_at": "2026-12-02T01:00:00Z",
        "summary": "Approval covering both build lines and both source revs",
        "lines": ["prerelease", "release"],
        "materials": [
            {"path": "src/app.py", "hashes": {"sha256": app_pre}},
            {"path": "src/app.py", "hashes": {"sha256": app_rel}},
            {"path": "src/license.txt", "hashes": {"sha256": license_digest}},
        ],
        "layouts": [
            {
                "layout_id": "layout-prerelease-v1",
                "hashes": {"sha256": layout_pre},
            },
            {
                "layout_id": "layout-release-v1",
                "hashes": {"sha256": layout_rel},
            },
        ],
    }
    sign_approval(approval, signer)
    return {
        "change_id": CHANGE_ID,
        "approvals": [approval],
        "sharing_policy": sharing_policy(license_digest),
        "lines": [
            {
                "line_id": "prerelease",
                "role": "prerelease",
                "layout": {
                    "layout_id": "layout-prerelease-v1",
                    "hashes": {"sha256": layout_pre},
                },
                "approval_ids": [APPROVAL_ID],
                "items": [
                    app_item(
                        "dist/myapp-1.4.0-rc1.tar.gz",
                        "src/app.py",
                        app_pre,
                    ),
                    license_item("dist/myapp-1.4.0-rc1.tar.gz", license_digest),
                ],
            },
            {
                "line_id": "release",
                "role": "release",
                "layout": {
                    "layout_id": "layout-release-v1",
                    "hashes": {"sha256": layout_rel},
                },
                "approval_ids": [APPROVAL_ID],
                "items": [
                    app_item(
                        "dist/myapp-1.4.0.tar.gz",
                        "src/app.py",
                        app_rel,
                    ),
                    license_item("dist/myapp-1.4.0.tar.gz", license_digest),
                ],
            },
        ],
    }


def generate() -> int:
    """Write all sample bundles, keys and reports; return process code."""
    signer = load_crypto_signer_from_pkcs8_file(
        PEMS_DIR / "rsa_private_unencrypted.pem"
    )
    public_key = load_public_key_from_file(PEMS_DIR / "rsa_public.pem")
    approver_keys = {str(public_key["keyid"]): public_key}

    app_pre = digest("src/app.py@prerelease-change-42")
    app_rel = digest("src/app.py@release-change-42")
    license_digest = digest("src/license.txt@unchanged")
    layout_pre = digest("layout-set:prerelease-v1")
    layout_rel = digest("layout-set:release-v1")

    scenarios = [
        (
            "flagship-negative",
            negative_bundle(
                app_pre,
                app_rel,
                license_digest,
                layout_pre,
                layout_rel,
                signer,
            ),
        ),
        (
            "flagship-positive",
            positive_bundle(
                app_pre,
                app_rel,
                license_digest,
                layout_pre,
                layout_rel,
                signer,
            ),
        ),
    ]

    for name, bundle in scenarios:
        bundle_dir = SAMPLE_DIR / "bundles" / name
        report_dir = SAMPLE_DIR / "reports"
        write_json(bundle_dir / "bundle.json", bundle)
        shutil.copyfile(
            PEMS_DIR / "rsa_public.pem", bundle_dir / "approver_public.pem"
        )

        report = review_approval_sharing(bundle, approver_keys)
        write_json(report_dir / f"{name}-report.json", report)
        write_text(report_dir / f"{name}-report.txt", render_text(report))
        print(f"{name}: status={report['status']} verdict={report['verdict']}")

    print("Samples written under", SAMPLE_DIR)
    return 0


if __name__ == "__main__":
    raise SystemExit(generate())
