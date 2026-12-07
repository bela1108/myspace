# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""Synthetic three-chain scenario for optional path coverage review.

The same four-node layout policy is used for three short evidence snapshots:

1. ``blocked``: third-party packaging reaches the release artifact but the
   mandatory internal acceptance link is absent and the chain is delivered.
2. ``allowed``: build, third-party packaging, internal acceptance and release
   all have signed evidence and hash-linked artifacts.
3. ``pending``: only build and third-party packaging evidence is present;
   acceptance and release proofs have not arrived yet.

The missing chain can be advanced with :func:`add_late_evidence` to model
late-arriving proof and the resulting pending-to-allowed transition.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from in_toto.models.layout import Layout, Step
from in_toto.models.link import FILENAME_FORMAT, Link
from in_toto.models.metadata import Metablock
from in_toto.path_coverage import (
    STATUS_ALLOWED,
    STATUS_BLOCKED,
    STATUS_PENDING,
    PathCoverageReport,
    review_path_coverage,
)
from tests.common import SignerStore

BUILD_STEP = "build"
VENDOR_STEP = "third-party-package"
ACCEPTANCE_STEP = "internal-acceptance"
RELEASE_STEP = "release"
TARGET_ARTIFACT = "dist/app.tar.gz"

POLICY: dict[str, Any] = {
    "version": 1,
    "targets": [
        {
            "artifact": TARGET_ARTIFACT,
            "terminal_step": RELEASE_STEP,
            "routes": [
                {
                    "name": "third-party-reviewed",
                    "steps": [
                        BUILD_STEP,
                        VENDOR_STEP,
                        ACCEPTANCE_STEP,
                        RELEASE_STEP,
                    ],
                    "branch": "third_party",
                    "optional": True,
                    "third_party_steps": [VENDOR_STEP],
                    "acceptance_steps": [ACCEPTANCE_STEP],
                }
            ],
        }
    ],
}

CHAIN_BLOCKED = "01-third-party-without-acceptance"
CHAIN_ALLOWED = "02-complete-reviewed-branch"
CHAIN_PENDING = "03-missing-evidence-pending"


@dataclass
class ChainScenario:
    """One synthesized chain directory and its current review result."""

    name: str
    directory: Path
    expected_status: str
    layout: Layout
    layout_metadata: Metablock
    links: dict[str, Link] = field(default_factory=dict)
    report: PathCoverageReport | None = None
    keyid: str = ""


@dataclass
class ThreeChainScenario:
    """The three short chains used by the demo and tests."""

    root: Path
    blocked: ChainScenario
    allowed: ChainScenario
    pending: ChainScenario

    @property
    def chains(self) -> list[ChainScenario]:
        """Return chains in the required presentation order."""
        return [self.blocked, self.allowed, self.pending]


def write_artifact(directory: Path, relative_path: str, data: bytes) -> Path:
    """Write a synthetic artifact under a chain directory."""
    path = directory / relative_path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def hash_file(path: Path) -> dict[str, str]:
    """Hash a file using SHA-256."""
    digest = hashlib.sha256()
    with path.open("rb") as artifact_file:
        for chunk in iter(lambda: artifact_file.read(65536), b""):
            digest.update(chunk)
    return {"sha256": digest.hexdigest()}


def build_layout(directory: Path) -> tuple[Layout, Metablock, str]:
    """Create, sign and write the shared four-step layout."""
    signer = SignerStore.rsa
    public_key = SignerStore.rsa_pub
    keyid = public_key["keyid"]

    layout = Layout(
        keys={keyid: public_key},
        steps=[
            Step(
                name=BUILD_STEP,
                pubkeys=[keyid],
                expected_command=["demo", "build"],
            ),
            Step(
                name=VENDOR_STEP,
                pubkeys=[keyid],
                expected_command=["demo", "vendor-package"],
            ),
            Step(
                name=ACCEPTANCE_STEP,
                pubkeys=[keyid],
                expected_command=["demo", "internal-acceptance"],
            ),
            Step(
                name=RELEASE_STEP,
                pubkeys=[keyid],
                expected_command=["demo", "release"],
            ),
        ],
        path_coverage=POLICY,
    )
    layout_metadata = Metablock(signed=layout)
    layout_metadata.create_signature(signer)
    layout_metadata.dump(str(directory / "root.layout"))
    return layout, layout_metadata, keyid


def write_signed_link(
    chain: ChainScenario,
    step_name: str,
    materials: dict[str, dict[str, str]],
    products: dict[str, dict[str, str]],
    path_coverage: dict[str, Any] | None = None,
) -> Link:
    """Create, sign, persist and register one link for a chain."""
    link = Link(
        name=step_name,
        materials=materials,
        products=products,
        command=["demo", step_name],
        environment={"chain": chain.name},
        path_coverage=path_coverage,
    )
    metadata = Metablock(signed=link)
    metadata.create_signature(SignerStore.rsa)
    filename = FILENAME_FORMAT.format(step_name=step_name, keyid=chain.keyid)
    metadata.dump(str(chain.directory / filename))
    chain.links[step_name] = link
    return link


def _build_base_chain(root: Path, chain_name: str) -> ChainScenario:
    directory = root / chain_name
    directory.mkdir(parents=True, exist_ok=True)
    layout, layout_metadata, keyid = build_layout(directory)
    return ChainScenario(
        name=chain_name,
        directory=directory,
        expected_status=STATUS_PENDING,
        layout=layout,
        layout_metadata=layout_metadata,
        keyid=keyid,
    )


def _add_build_and_vendor(
    chain: ChainScenario, chain_label: str
) -> dict[str, dict[str, str]]:
    core_path = write_artifact(
        chain.directory, "build/core.bin", f"core-{chain_label}\n".encode()
    )
    core_hash = hash_file(core_path)
    write_signed_link(
        chain,
        BUILD_STEP,
        materials={},
        products={"build/core.bin": core_hash},
    )

    vendor_path = write_artifact(
        chain.directory,
        "vendor/pkg.bin",
        b"third-party package wrapper around " + core_path.read_bytes(),
    )
    vendor_hash = hash_file(vendor_path)
    write_signed_link(
        chain,
        VENDOR_STEP,
        materials={"build/core.bin": core_hash},
        products={"vendor/pkg.bin": vendor_hash},
        path_coverage={
            "route": "third-party-reviewed",
            "branch": "third_party",
            "stage": "packaging",
        },
    )
    return {"core": core_hash, "vendor": vendor_hash}


def build_three_chains(root: str | Path) -> ThreeChainScenario:
    """Build the blocked, allowed and pending chains under ``root``."""
    root_path = Path(root)
    root_path.mkdir(parents=True, exist_ok=True)

    blocked = _build_base_chain(root_path, CHAIN_BLOCKED)
    blocked.expected_status = STATUS_BLOCKED
    hashes = _add_build_and_vendor(blocked, "blocked")
    app_path = write_artifact(
        blocked.directory,
        TARGET_ARTIFACT,
        b"release artifact from unreviewed third-party package\n",
    )
    write_signed_link(
        blocked,
        RELEASE_STEP,
        materials={"vendor/pkg.bin": hashes["vendor"]},
        products={TARGET_ARTIFACT: hash_file(app_path)},
    )
    blocked.report = review_path_coverage(blocked.layout, blocked.links)

    allowed = _build_base_chain(root_path, CHAIN_ALLOWED)
    allowed.expected_status = STATUS_ALLOWED
    hashes = _add_build_and_vendor(allowed, "allowed")
    accepted_path = write_artifact(
        allowed.directory,
        "accepted/pkg.bin",
        b"internal acceptance approved the third-party package\n"
        + (allowed.directory / "vendor/pkg.bin").read_bytes(),
    )
    accepted_hash = hash_file(accepted_path)
    write_signed_link(
        allowed,
        ACCEPTANCE_STEP,
        materials={"vendor/pkg.bin": hashes["vendor"]},
        products={"accepted/pkg.bin": accepted_hash},
        path_coverage={
            "route": "third-party-reviewed",
            "decision": "approved",
            "reviewer": "internal-qa",
            "covers": ["vendor/pkg.bin"],
        },
    )
    app_path = write_artifact(
        allowed.directory,
        TARGET_ARTIFACT,
        b"release artifact from accepted third-party branch\n",
    )
    write_signed_link(
        allowed,
        RELEASE_STEP,
        materials={"accepted/pkg.bin": accepted_hash},
        products={TARGET_ARTIFACT: hash_file(app_path)},
        path_coverage={"route": "third-party-reviewed", "branch": "release"},
    )
    allowed.report = review_path_coverage(allowed.layout, allowed.links)

    pending = _build_base_chain(root_path, CHAIN_PENDING)
    pending.expected_status = STATUS_PENDING
    _add_build_and_vendor(pending, "pending")
    pending.report = review_path_coverage(pending.layout, pending.links)

    return ThreeChainScenario(
        root=root_path,
        blocked=blocked,
        allowed=allowed,
        pending=pending,
    )


def add_late_evidence(chain: ChainScenario) -> PathCoverageReport:
    """Add missing acceptance/release links and re-review a pending chain."""
    vendor_hash = hash_file(chain.directory / "vendor/pkg.bin")

    accepted_path = write_artifact(
        chain.directory,
        "accepted/pkg.bin",
        b"late internal acceptance evidence\n"
        + (chain.directory / "vendor/pkg.bin").read_bytes(),
    )
    accepted_hash = hash_file(accepted_path)
    write_signed_link(
        chain,
        ACCEPTANCE_STEP,
        materials={"vendor/pkg.bin": vendor_hash},
        products={"accepted/pkg.bin": accepted_hash},
        path_coverage={
            "route": "third-party-reviewed",
            "decision": "approved",
            "arrival": "late",
        },
    )

    app_path = write_artifact(
        chain.directory,
        TARGET_ARTIFACT,
        b"release artifact after late acceptance\n",
    )
    write_signed_link(
        chain,
        RELEASE_STEP,
        materials={"accepted/pkg.bin": accepted_hash},
        products={TARGET_ARTIFACT: hash_file(app_path)},
    )

    chain.report = review_path_coverage(chain.layout, chain.links)
    return chain.report


def status_label(status: str) -> str:
    """Return a Chinese operator-facing status label."""
    return {
        STATUS_ALLOWED: "正常放行",
        STATUS_BLOCKED: "扣下",
        STATUS_PENDING: "仍待核",
    }.get(status, status)
