#!/usr/bin/env python3
"""Offline signed-batch receipt reconciliation demonstration.

Run with the project virtualenv::

    .venv/bin/python examples/offline_receipt_demo.py

The demo creates three ordinary signed attachments, signs their digests with a
local in-memory Ed25519 key, then reconciles a staging directory in which an
intermediate repository has renamed one file and attached extra copies.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from securesystemslib.exceptions import VerificationError  # noqa: E402
from securesystemslib.receipt import (  # noqa: E402
    ManifestEntry,
    ReceiptJournal,
    ReceiptManifest,
    digest_bytes,
    reconcile,
    scan_directory,
)
from securesystemslib.signer import CryptoSigner  # noqa: E402


def _write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def _print_report(title: str, report) -> None:
    print(f"\n{title}")
    print("-" * len(title))
    print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))


def _local_test_signer():
    """Load the repository test key, or generate one outside the repo."""

    key_path = _REPO_ROOT / "tests" / "data" / "pems" / "ed25519_private.pem"
    if key_path.exists():
        from cryptography.hazmat.primitives.serialization import (  # noqa: PLC0415
            load_pem_private_key,
        )

        private_key = load_pem_private_key(key_path.read_bytes(), password=None)
        return CryptoSigner(private_key)
    return CryptoSigner.generate_ed25519()


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="receipt-demo-") as directory:
        workdir = Path(directory)
        signed_dir = workdir / "signed"
        staging = workdir / "staging"

        # Exactly three ordinary attachments are signed.  They are the
        # "approved scope" for this delivery.
        attachments = {
            "alpha.txt": b"alpha: ordinary attachment\n",
            "beta.txt": b"beta: ordinary attachment\n",
            "gamma.txt": b"gamma: ordinary attachment\n",
        }
        entries = []
        for name, data in attachments.items():
            _write(signed_dir / name, data)
            entries.append(ManifestEntry(name, digest_bytes(data), len(data)))

        signer = _local_test_signer()
        manifest = ReceiptManifest(entries, batch_id="demo-batch")
        manifest.sign(signer)
        print(f"local signing key: {signer.public_key.keyid}")
        print(f"signed manifest payload: {manifest.payload_bytes().decode()}")

        # The staging area still contains alpha and gamma, but beta was renamed.
        _write(staging / "alpha.txt", attachments["alpha.txt"])
        _write(staging / "renamed-beta.txt", attachments["beta.txt"])
        _write(staging / "gamma.txt", attachments["gamma.txt"])

        # An extra copy with the same name and the same bytes is an equivalent
        # duplicate.  The quarantine copy reuses the name but has bad bytes.
        _write(staging / "nested" / "gamma.txt", attachments["gamma.txt"])
        _write(staging / "quarantine" / "gamma.txt", b"forged gamma\n")
        _write(staging / "stray.txt", b"not part of the signed delivery\n")

        journal_path = workdir / "receipts.json"
        journal = ReceiptJournal(journal_path, batch_id="demo-batch")

        # Simulate an interrupted first pass: only alpha was confirmed before
        # the process stopped.  The journal is already durable on disk.
        first = reconcile(
            manifest,
            signer.public_key,
            [staging / "alpha.txt"],
            approved_scope=set(attachments),
            root=staging,
            journal=journal,
        )
        _print_report("first pass (interrupted after alpha)", first)
        print(f"journal now holds {len(journal.receipts)} confirmed receipt(s)")

        # A new process resumes the same batch.  Alpha is not in this pass's
        # observation list but is still re-read from disk and kept confirmed.
        resumed = ReceiptJournal(journal_path, batch_id="demo-batch")
        second = reconcile(
            manifest,
            signer.public_key,
            scan_directory(staging),
            approved_scope=set(attachments),
            root=staging,
            journal=resumed,
        )
        _print_report("resumed pass (full staging scan)", second)
        print(f"journal now holds {len(resumed.receipts)} receipt(s)")

        # A confirmed receipt is retained, but its actual bytes are checked
        # again.  Changing alpha makes the retained receipt stale.
        _write(staging / "alpha.txt", b"changed after confirmation\n")
        stale = reconcile(
            manifest,
            signer.public_key,
            scan_directory(staging),
            approved_scope=set(attachments),
            root=staging,
            journal=resumed,
        )
        _print_report("resume after alpha bytes changed", stale)

        # Show that reconciliation never runs before signature verification.
        forged_manifest = ReceiptManifest.from_dict(manifest.to_dict())
        forged_manifest.entries["alpha.txt"] = ManifestEntry(
            "alpha.txt", digest_bytes(b"forged alpha\n")
        )
        try:
            reconcile(
                forged_manifest,
                signer.public_key,
                scan_directory(staging),
                root=staging,
            )
        except VerificationError as error:
            print(f"\nforged manifest rejected before reconciliation: {error}")

        print(f"\ndemo files: {workdir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
