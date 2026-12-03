# Copyright 2026, New York University and the TUF contributors
# SPDX-License-Identifier: MIT OR Apache-2.0

"""Acceptance tests for the optional capacity-aware target cache.

The scenario models an intranet client with a very small cache directory
while old and new versions are still pending approval:

* ``app-v1.bin`` is the currently trusted, known-good fallback artifact;
* ``manual-keep.bin`` is an operator-approved retention item;
* a failed compressed spool in staging and one verified disposable entry
  are the only reclaimable content;
* the new ``app-v2`` download cannot fit after every evictable byte has
  been reclaimed, so the capacity gate records it as the download that must
  wait and the protected files stay on disk.

A threaded two-download choreography additionally proves that the download
which cannot be admitted blocks until space is released and then proceeds,
while the trusted fallback and the manual retention item survive.
"""

from __future__ import annotations

import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterator

from tests.repository_simulator import RepositorySimulator
from tuf.api.exceptions import (
    DownloadError,
    DownloadHTTPError,
    LengthOrHashMismatchError,
)
from tuf.api.metadata import TargetFile
from tuf.ngclient import Updater
from tuf.ngclient.cache import (
    CacheCapacityError,
    CacheCapacityTimeoutError,
    CapacityPolicy,
    CapacityWait,
    TargetCache,
)
from tuf.ngclient.config import UpdaterConfig
from tuf.ngclient.fetcher import FetcherInterface


class ScriptedFetcher(FetcherInterface):
    """Fake fetcher that serves scripted bytes and optional blocking gates."""

    def __init__(
        self,
        routes: dict[str, bytes] | None = None,
        gates: dict[str, threading.Event] | None = None,
        failing_urls: set[str] | None = None,
    ) -> None:
        self.routes = routes or {}
        self.gates = gates or {}
        self.failing_urls = failing_urls or set()
        self.entered: dict[str, threading.Event] = {}
        self.calls: list[str] = []

    def wait_entered(self, url: str, timeout: float = 5.0) -> bool:
        """Wait until ``_fetch`` for ``url`` has started executing."""
        deadline = time.monotonic() + timeout
        while url not in self.entered:
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.01)
        return self.entered[url].wait(timeout)

    def _fetch(self, url: str) -> Iterator[bytes]:
        self.calls.append(url)
        entered = threading.Event()
        self.entered[url] = entered
        entered.set()

        gate = self.gates.get(url)
        if gate is not None and not gate.wait(timeout=10.0):
            raise TimeoutError(f"scripted fetcher gate timed out: {url}")

        if url in self.failing_urls:
            raise DownloadError(f"scripted download failure: {url}")

        try:
            data = self.routes[url]
        except KeyError:
            raise DownloadHTTPError(
                f"no scripted route for {url}", 404
            ) from None

        for start in range(0, len(data), 16):
            yield data[start : start + 16]


def make_target_info(target_path: str, data: bytes) -> TargetFile:
    """Build real TUF target metadata (length + sha256) for ``data``."""
    return TargetFile.from_data(target_path, data, ["sha256"])


class CapacityAcceptanceTests(unittest.TestCase):
    """Fake-fetcher + tiny-temp-dir acceptance for the capacity policy."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name) / "cache"
        self.targets = self.root / "targets"
        self.staging = self.root / ".staging"
        self.targets.mkdir(parents=True)

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def test_shortfall_keeps_fallback_and_pinned_and_names_waiting(
        self,
    ) -> None:
        fallback_data = b"fallback-v1-known-good-" * 2
        approved_data = b"manually-approved-retention-item"
        disposable_data = b"disposable-verified-logs" * 2
        compressed_leftover = (
            b"\x1f\x8b\x08\x00" + b"failed-compressed-spool" * 4
        )
        new_data = b"new-v2-pending-approval-" + b"x" * 96

        protected_total = len(fallback_data) + len(approved_data)
        cache = TargetCache(
            self.root, CapacityPolicy(max_bytes=protected_total + 8)
        )

        fallback_path = self.targets / "app-v1.bin"
        approved_path = self.targets / "manual-keep.bin"
        disposable_path = self.targets / "debug-logs.bin"
        compressed_path = self.staging / "app-v2.candidate.gz.part"

        fallback_path.write_bytes(fallback_data)
        approved_path.write_bytes(approved_data)
        disposable_path.write_bytes(disposable_data)
        self.staging.mkdir(parents=True, exist_ok=True)
        compressed_path.write_bytes(compressed_leftover)

        cache.mark_trusted(fallback_path)
        cache.approve(approved_path, reason="operator manually retained")
        cache.note_verified(disposable_path)

        new_info = make_target_info("release/app-v2", new_data)
        url = "https://repo.example/targets/release/app-v2"
        fetcher = ScriptedFetcher({url: new_data})
        new_destination = self.targets / "app-v2.bin"

        with self.assertRaises(CacheCapacityError) as context:
            cache.download(
                fetcher,
                url,
                new_info,
                new_destination,
                wait=False,
            )

        wait = context.exception.wait
        self.assertIsNotNone(wait)
        assert wait is not None
        self.assertEqual(wait.key, "targets/app-v2.bin")
        self.assertEqual(wait.requested_bytes, len(new_data))
        self.assertIn("targets/app-v1.bin", wait.protected_keys)
        self.assertIn("targets/manual-keep.bin", wait.protected_keys)
        self.assertEqual(cache.wait_history[-1].key, "targets/app-v2.bin")

        # The usable fallback and the manually approved item remain byte-identical.
        self.assertEqual(fallback_path.read_bytes(), fallback_data)
        self.assertEqual(approved_path.read_bytes(), approved_data)
        # Reclamation only removed the unverified compressed leftover and the
        # verified-but-unprotected LRU entry.
        self.assertFalse(compressed_path.exists())
        self.assertFalse(disposable_path.exists())
        # The rejected download committed nothing and left no staging file.
        self.assertFalse(new_destination.exists())
        self.assertEqual(list(self.staging.iterdir()), [])

    def test_second_download_waits_for_space_then_proceeds(
        self,
    ) -> None:
        fallback_data = b"fallback-v1-" * 4
        approved_data = b"approved-keep-" * 2
        candidate_a_data = b"candidate-a-" * 4
        candidate_b_data = b"candidate-b-" * 4

        cache = TargetCache(self.root, CapacityPolicy(max_bytes=128))

        fallback_path = self.targets / "app-v1.bin"
        approved_path = self.targets / "manual-keep.bin"
        path_a = self.targets / "candidate-a.bin"
        path_b = self.targets / "candidate-b.bin"

        fallback_path.write_bytes(fallback_data)
        approved_path.write_bytes(approved_data)
        cache.mark_trusted(fallback_path)
        cache.approve(approved_path)

        url_a = "https://repo.example/targets/candidate-a"
        url_b = "https://repo.example/targets/candidate-b"
        release_a_gate = threading.Event()
        fetcher = ScriptedFetcher(
            routes={url_a: candidate_a_data, url_b: candidate_b_data},
            gates={url_a: release_a_gate},
        )

        b_waiting = threading.Event()
        waited_keys: list[str] = []

        def on_wait(wait: CapacityWait) -> None:
            waited_keys.append(wait.key)
            b_waiting.set()

        def download_a() -> str:
            info_a = make_target_info("candidate-a", candidate_a_data)
            return cache.download(fetcher, url_a, info_a, path_a)

        def download_b() -> str:
            info_b = make_target_info("candidate-b", candidate_b_data)
            return cache.download(
                fetcher, url_b, info_b, path_b, on_wait=on_wait
            )

        with ThreadPoolExecutor(max_workers=2) as executor:
            future_a = executor.submit(download_a)
            self.assertTrue(fetcher.wait_entered(url_a))
            future_b = executor.submit(download_b)

            # Download B is the one that must wait: A holds an active staging
            # reservation and the protected residents cannot be evicted.
            self.assertTrue(
                b_waiting.wait(5.0), "candidate-b never reached the gate"
            )
            self.assertEqual(waited_keys, ["targets/candidate-b.bin"])
            self.assertFalse(future_b.done())
            self.assertFalse(path_b.exists())
            self.assertEqual(fallback_path.read_bytes(), fallback_data)
            self.assertEqual(approved_path.read_bytes(), approved_data)

            # Let A finish; its commit wakes B, which reclaims A as LRU and proceeds.
            release_a_gate.set()
            result_a = future_a.result(timeout=15.0)
            result_b = future_b.result(timeout=15.0)

        self.assertEqual(result_a, str(path_a))
        self.assertEqual(result_b, str(path_b))
        self.assertEqual(path_b.read_bytes(), candidate_b_data)
        # A was verified but unprotected and is evicted to admit waiting B.
        self.assertFalse(path_a.exists())
        # The trusted fallback and manual approval survive the pressure.
        self.assertEqual(fallback_path.read_bytes(), fallback_data)
        self.assertEqual(approved_path.read_bytes(), approved_data)
        self.assertEqual(list(self.staging.iterdir()), [])
        self.assertTrue(
            any(
                wait.key == "targets/candidate-b.bin"
                for wait in cache.wait_history
            )
        )

    def test_cleanup_staging_sweeps_failed_compressed_temps(self) -> None:
        cache = TargetCache(self.root, CapacityPolicy(max_bytes=10_000_000))

        partial = self.staging / "download.part"
        compressed = self.staging / "app-v2.gz.tmp"
        named_temp = self.staging / "tmpAbCd123"
        partial.write_bytes(b"partial-bytes")
        compressed.write_bytes(b"\x1f\x8b" + b"compressed-spool")
        named_temp.write_bytes(b"temporary-bytes")

        with cache.acquire(self.targets / "active.bin", 16) as admission:
            removed = cache.cleanup_staging()
            removed_names = {path.name for path in removed}
            self.assertIn("download.part", removed_names)
            self.assertIn("app-v2.gz.tmp", removed_names)
            self.assertIn("tmpAbCd123", removed_names)
            self.assertTrue(admission.staging_path.exists())
            self.assertNotIn(admission.staging_path, removed)

        self.assertFalse(admission.staging_path.exists())
        self.assertEqual(list(self.staging.iterdir()), [])

    def test_verification_failure_aborts_staging_and_keeps_destination(
        self,
    ) -> None:
        cache = TargetCache(self.root, CapacityPolicy(max_bytes=10_000_000))
        good_data = b"correct-target-bytes"
        info = make_target_info("t", good_data)
        fetcher = ScriptedFetcher({"https://repo/t": b"tampered-bytes"})
        destination = self.targets / "t.bin"

        with self.assertRaises(LengthOrHashMismatchError):
            cache.download(fetcher, "https://repo/t", info, destination)

        self.assertFalse(destination.exists())
        self.assertEqual(list(self.staging.iterdir()), [])

    def test_fetcher_failure_aborts_staging(self) -> None:
        cache = TargetCache(self.root)
        info = make_target_info("t", b"any-bytes")
        fetcher = ScriptedFetcher(failing_urls={"https://repo/t"})
        destination = self.targets / "t.bin"

        with self.assertRaises(DownloadError):
            cache.download(fetcher, "https://repo/t", info, destination)

        self.assertFalse(destination.exists())
        self.assertEqual(list(self.staging.iterdir()), [])

    def test_approval_and_trust_persist_across_cache_reopen(self) -> None:
        cache = TargetCache(self.root, CapacityPolicy(max_bytes=64))
        keep = self.targets / "keep.bin"
        fallback = self.targets / "fallback.bin"
        keep.write_bytes(b"keep-bytes")
        fallback.write_bytes(b"fallback-bytes")
        cache.approve(keep, reason="pinned by operator")
        cache.mark_trusted(fallback)

        reopened = TargetCache(self.root, CapacityPolicy(max_bytes=64))
        self.assertTrue(reopened.is_protected(keep))
        self.assertTrue(reopened.is_protected(fallback))
        self.assertEqual(set(reopened.protected_paths()), {fallback, keep})

    def test_blocking_acquire_times_out_when_protected_files_fill_capacity(
        self,
    ) -> None:
        cache = TargetCache(
            self.root, CapacityPolicy(max_bytes=16, wait_timeout=0.02)
        )
        pinned = self.targets / "pinned.bin"
        pinned.write_bytes(b"pinned-content-bytes" * 2)
        cache.approve(pinned)

        with self.assertRaises(CacheCapacityTimeoutError) as context:
            cache.acquire(self.targets / "new.bin", size=128)

        self.assertIsInstance(context.exception, CacheCapacityError)
        self.assertEqual(cache.wait_history[0].key, "targets/new.bin")
        self.assertIn(
            "targets/pinned.bin", cache.wait_history[0].protected_keys
        )

    def test_policy_validation(self) -> None:
        with self.assertRaises(ValueError):
            CapacityPolicy(max_bytes=-1)
        with self.assertRaises(ValueError):
            CapacityPolicy(min_free_bytes=10, max_bytes=5)
        with self.assertRaises(ValueError):
            CapacityPolicy(wait_timeout=0)

    def test_default_policy_downloads_without_capacity_enforcement(
        self,
    ) -> None:
        cache = TargetCache(self.root)
        data = b"ordinary-download-bytes"
        info = make_target_info("ordinary", data)
        url = "https://repo/ordinary"
        fetcher = ScriptedFetcher({url: data})
        destination = self.targets / "ordinary.bin"

        returned = cache.download(fetcher, url, info, destination)

        self.assertEqual(returned, str(destination))
        self.assertEqual(destination.read_bytes(), data)
        self.assertEqual(list(self.staging.iterdir()), [])


class UpdaterCacheIntegrationTests(unittest.TestCase):
    """The optional cache must not change the ordinary Updater flow."""

    def setUp(self) -> None:
        self.temp_dir = tempfile.TemporaryDirectory()
        self.metadata_dir = Path(self.temp_dir.name) / "metadata"
        self.targets_dir = Path(self.temp_dir.name) / "targets"
        self.metadata_dir.mkdir()
        self.targets_dir.mkdir()
        self.sim = RepositorySimulator()

    def tearDown(self) -> None:
        self.temp_dir.cleanup()

    def _init_updater(
        self,
        cache: TargetCache | None = None,
        config: UpdaterConfig | None = None,
    ) -> Updater:
        return Updater(
            str(self.metadata_dir),
            "https://example.com/metadata/",
            str(self.targets_dir),
            "https://example.com/targets/",
            self.sim,
            config=config,
            bootstrap=self.sim.signed_roots[0],
            target_cache=cache,
        )

    def test_updater_downloads_through_capacity_cache(self) -> None:
        data = b"release-artifact-content-" * 4
        self.sim.targets.version += 1
        self.sim.add_target("targets", data, "release/app.bin")
        self.sim.update_snapshot()

        cache = TargetCache(
            self.targets_dir, CapacityPolicy(max_bytes=10_000_000)
        )
        updater = self._init_updater(cache)

        info = updater.get_targetinfo("release/app.bin")
        self.assertIsNotNone(info)
        assert info is not None

        expected_path = str(self.targets_dir / "release%2Fapp.bin")
        path = updater.download_target(info)

        self.assertEqual(path, expected_path)
        self.assertEqual(Path(path).read_bytes(), data)
        self.assertEqual(updater.find_cached_target(info), expected_path)
        self.assertIn("release%2Fapp.bin", cache._entries)
        self.assertEqual(list((self.targets_dir / ".staging").iterdir()), [])

    def test_updater_cache_download_without_hash_prefix(self) -> None:
        # Guards the ordinary URL branch: full_url is built even when the
        # hash-prefix conditional is skipped (consistent snapshot disabled or
        # prefix_targets_with_hash=False).
        data = b"plain-url-artifact-" * 4
        self.sim.prefix_targets_with_hash = False
        self.sim.targets.version += 1
        self.sim.add_target("targets", data, "release/plain.bin")
        self.sim.update_snapshot()

        cache = TargetCache(
            self.targets_dir, CapacityPolicy(max_bytes=10_000_000)
        )
        config = UpdaterConfig(prefix_targets_with_hash=False)
        updater = self._init_updater(cache, config=config)

        info = updater.get_targetinfo("release/plain.bin")
        self.assertIsNotNone(info)
        assert info is not None

        path = updater.download_target(info)
        self.assertEqual(Path(path).read_bytes(), data)
        self.assertEqual(list((self.targets_dir / ".staging").iterdir()), [])

    def test_updater_failed_verification_keeps_previous_good_file(self) -> None:
        good_data = b"good-version-one" * 4
        self.sim.targets.version += 1
        self.sim.add_target("targets", good_data, "release/app.bin")
        self.sim.update_snapshot()

        cache = TargetCache(
            self.targets_dir, CapacityPolicy(max_bytes=10_000_000)
        )
        updater = self._init_updater(cache)

        info = updater.get_targetinfo("release/app.bin")
        assert info is not None
        path = updater.download_target(info)
        self.assertEqual(Path(path).read_bytes(), good_data)

        self.sim.target_files["release/app.bin"].data = b"tampered"
        with self.assertRaises(LengthOrHashMismatchError):
            updater.download_target(info)

        self.assertEqual(Path(path).read_bytes(), good_data)
        self.assertEqual(list((self.targets_dir / ".staging").iterdir()), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
