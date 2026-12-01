# Copyright 2026, TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""End-to-end demonstration of the offline media release switch.

This script builds two legitimate, signed TUF repositories (release v1 and
release v2), packages each as a signed physical-media bundle with a sign-off
receipt, and then proves the crash-recovery guarantee with real process
aborts:

1. A switch is aborted with SIGKILL *before* the atomic pointer swap; the
   residual staging is recovered by finishing the switch and the TUF client
   sees release v2.
2. A switch is aborted with SIGKILL *after* the pointer swap; recovery with
   the ``cleanup`` policy rolls the pointer back to v1 and removes the
   incomplete release and staging; the TUF client sees release v1.

Run from the repository root::

    python examples/offline_switch/demo_offline_switch.py

The durable, assertion-based version of this proof is
``tests/test_offline_switch.py`` (``FaultInjectionSubprocessTests``).
"""

from __future__ import annotations

import copy
import json
import os
import subprocess
import sys
import tempfile
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import urlparse

if TYPE_CHECKING:
    from collections.abc import Iterator

# Allow running the script directly from a checkout without installing tuf.
REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from securesystemslib.signer import CryptoSigner  # noqa: E402

from tuf.api.exceptions import DownloadHTTPError  # noqa: E402
from tuf.api.metadata import (  # noqa: E402
    TOP_LEVEL_ROLE_NAMES,
    Metadata,
    MetaFile,
    Root,
    Snapshot,
    TargetFile,
    Targets,
    Timestamp,
)
from tuf.ngclient import Updater  # noqa: E402
from tuf.ngclient.fetcher import FetcherInterface  # noqa: E402
from tuf.offline_switch import (  # noqa: E402
    FAULT_AFTER_SWAP,
    FAULT_BEFORE_SWAP,
    OfflineSwitchManager,
    create_media_bundle,
    write_receipt_key_file,
)
from tuf.repository import Repository  # noqa: E402

V1_TARGETS = {"app/bin": b"release-one\n", "version": b"v1\n"}
V2_TARGETS = {
    "app/bin": b"release-two-longer\n",
    "version": b"v2\n",
    "readme": b"new in v2\n",
}


class DemoRepository(Repository):
    """Minimal file-backed signed TUF repository for the demonstration."""

    expiry_period = timedelta(days=30)

    def __init__(self, repo_dir: Path) -> None:
        self.repo_dir = repo_dir
        self.meta_dir = repo_dir / "metadata"
        self.target_dir = repo_dir / "targets"
        self.meta_dir.mkdir(parents=True, exist_ok=True)
        self.target_dir.mkdir(parents=True, exist_ok=True)
        self.role_cache: dict[str, list[Metadata]] = defaultdict(list)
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

    def open(self, role: str) -> Metadata:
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

    def close(self, role: str, metadata: Metadata) -> None:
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

    def add_target(self, path: str, data: bytes) -> None:
        destination = self.target_dir / path
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(data)
        with self.edit_targets() as targets:
            targets.targets[path] = TargetFile.from_data(path, data)
        self.do_snapshot()
        self.do_timestamp()


class DemoFileFetcher(FetcherInterface):
    """Serve repository files from the local active pointer tree."""

    def _fetch(self, url: str) -> Iterator[bytes]:
        path = urlparse(url).path if "://" in url else url
        target = Path(path)
        if not target.is_file():
            raise DownloadHTTPError(f"not found: {url}", 404)
        yield target.read_bytes()


def client_contents(active: Path, cache_dir: Path) -> dict[str, bytes]:
    """Use the real TUF client to read every target from the active release."""
    root_bytes = (active / "metadata" / "root.json").read_bytes()
    updater = Updater(
        metadata_dir=str(cache_dir),
        metadata_base_url=active.as_uri() + "/metadata/",
        target_dir=str(cache_dir / "targets"),
        target_base_url=active.as_uri() + "/targets/",
        fetcher=DemoFileFetcher(),
        bootstrap=root_bytes,
    )
    updater.refresh()
    contents: dict[str, bytes] = {}
    for target_path in V1_TARGETS | V2_TARGETS:
        info = updater.get_targetinfo(target_path)
        if info is None:
            continue
        destination = cache_dir / target_path.replace("/", "_")
        downloaded = updater.download_target(info, filepath=str(destination))
        contents[target_path] = Path(downloaded).read_bytes()
    return contents


def run_cli(*arguments: str) -> subprocess.CompletedProcess[str]:
    """Run the offline_switch CLI in a subprocess."""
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


def build_media(
    workdir: Path,
    name: str,
    targets: dict[str, bytes],
    signer: CryptoSigner,
    release_id: str,
    media_id: str,
    sequence: int,
) -> Path:
    """Build a signed repository and a signed media bundle."""
    repository = DemoRepository(workdir / f"repo-{name}")
    for target_path, data in targets.items():
        repository.add_target(target_path, data)
    return create_media_bundle(
        repository.repo_dir,
        workdir / f"media-{name}",
        release_id=release_id,
        signer=signer,
        media_id=media_id,
        sequence=sequence,
    )


def main() -> int:
    """Run the demonstration and return a process exit code."""
    with tempfile.TemporaryDirectory(prefix="tuf-offline-demo-") as temporary:
        workdir = Path(temporary)
        print(f"[demo] workspace: {workdir}")

        receipt_signer = CryptoSigner.generate_ecdsa()
        key_file = workdir / "receipt-key.json"
        write_receipt_key_file(receipt_signer.public_key, key_file)

        media_v1 = build_media(
            workdir, "v1", V1_TARGETS, receipt_signer, "edge-v1", "USB-001", 1
        )
        media_v2 = build_media(
            workdir, "v2", V2_TARGETS, receipt_signer, "edge-v2", "USB-002", 2
        )
        print("[demo] built signed TUF repositories and sign-off bundles")

        # --- Scenario A: abort before the swap, then resume recovery -------
        site_a = workdir / "site-a"
        OfflineSwitchManager(site_a, [receipt_signer.public_key]).deploy(
            media_v1
        )
        print("[demo] site A live on edge-v1")

        crashed = run_cli(
            "switch",
            "--site",
            str(site_a),
            "--media",
            str(media_v2),
            "--receipt-key",
            str(key_file),
            "--fault-at",
            FAULT_BEFORE_SWAP,
        )
        assert crashed.returncode == -9, crashed.stderr
        print(
            "[demo] A: SIGKILL at before_pointer_swap; pointer stays",
            os.readlink(site_a / "current"),
        )

        recovered = run_cli(
            "recover",
            "--site",
            str(site_a),
            "--receipt-key",
            str(key_file),
            "--policy",
            "resume",
        )
        assert recovered.returncode == 0, recovered.stderr
        report = json.loads(recovered.stdout.strip().splitlines()[-1])
        print(
            "[demo] A: recovery actions:",
            [a["kind"] for a in report["actions"]],
        )
        assert report["healthy"] and report["pointer_release"] == "edge-v2"
        contents_a = client_contents(site_a / "current", workdir / "client-a")
        assert contents_a == V2_TARGETS, contents_a
        print("[demo] A: client now sees exactly edge-v2 targets")

        # --- Scenario B: abort after the swap, then cleanup recovery ------
        site_b = workdir / "site-b"
        OfflineSwitchManager(site_b, [receipt_signer.public_key]).deploy(
            media_v1
        )

        crashed_b = run_cli(
            "switch",
            "--site",
            str(site_b),
            "--media",
            str(media_v2),
            "--receipt-key",
            str(key_file),
            "--fault-at",
            FAULT_AFTER_SWAP,
        )
        assert crashed_b.returncode == -9, crashed_b.stderr
        print(
            "[demo] B: SIGKILL at after_pointer_swap; pointer is",
            os.readlink(site_b / "current"),
        )

        cleaned = run_cli(
            "recover",
            "--site",
            str(site_b),
            "--receipt-key",
            str(key_file),
            "--policy",
            "cleanup",
        )
        assert cleaned.returncode == 0, cleaned.stderr
        report_b = json.loads(cleaned.stdout.strip().splitlines()[-1])
        print(
            "[demo] B: recovery actions:",
            [a["kind"] for a in report_b["actions"]],
        )
        assert report_b["healthy"] and report_b["pointer_release"] == "edge-v1"
        assert not (site_b / "releases" / "edge-v2").exists()
        contents_b = client_contents(site_b / "current", workdir / "client-b")
        assert contents_b == V1_TARGETS, contents_b
        print("[demo] B: cleanup restored edge-v1; client sees exactly v1")

    print("[demo] PROOF OK: aborted switch residuals were recovered/cleaned;")
    print(
        "[demo]         clients observed one consistent release in each case."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
