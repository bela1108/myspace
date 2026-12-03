# SPDX-License-Identifier: MIT OR Apache-2.0

"""Optional capacity-aware cache management for downloaded targets.

The :class:`TargetCache` coordinates the pieces that matter when a client
runs on a machine with very little writable temporary space:

* downloads are spooled into a staging directory and only promoted to their
  final location after TUF length/hash verification succeeds;
* interrupted or failed downloads (including compressed temporary spools)
  are removed from staging instead of occupying capacity;
* the currently trusted artifact (the usable fallback) and explicitly
  approved retention items are never evicted;
* when a download cannot be admitted even after reclaiming evictable
  content, the capacity gate either raises :class:`CacheCapacityError`
  (non-blocking mode or timeout) or makes the download wait until space is
  released.

The feature is opt-in: ``Updater`` keeps its original download path when no
``TargetCache`` is configured, and a ``TargetCache`` without a
:class:`CapacityPolicy`` (or without ``max_bytes``) only adds atomic staged
commits without enforcing a capacity limit.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import shutil
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import quote

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator
    from types import TracebackType
    from typing import Self

    from tuf.api.metadata import TargetFile
    from tuf.ngclient.fetcher import FetcherInterface

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class CapacityWait:
    """Details of a capacity-gate decision for a download that had to wait.

    Attributes:
        key: Cache-relative POSIX key of the requested destination.
        requested_bytes: Expected download size (``TargetFile.length``).
        usage_bytes: Cache usage in bytes when the decision was made.
        capacity_bytes: Configured ``max_bytes`` or ``None`` if unlimited.
        budget_headroom: Remaining budget after admitting the request,
            ``max_bytes - min_free_bytes - usage_bytes - requested_bytes``;
            a negative value is the shortfall that triggers waiting.
        protected_keys: Keys protected as current trust or manual retention.
        reclaimable_bytes: Bytes still reclaimable from evictable content.
        attempt: One-based number of the wait attempt.
    """

    key: str
    requested_bytes: int
    usage_bytes: int
    capacity_bytes: int | None
    budget_headroom: int
    protected_keys: tuple[str, ...]
    reclaimable_bytes: int
    attempt: int


class CacheCapacityError(Exception):
    """A target download cannot be admitted under the capacity policy.

    Raised by :meth:`TargetCache.acquire` and
    :meth:`TargetCache.download` in non-blocking mode or when a blocking
    wait exceeds :attr:`CapacityPolicy.wait_timeout`.

    Attributes:
        wait: Details of the capacity decision that rejected the request.
            ``None`` only for errors that are not capacity decisions.
    """

    def __init__(
        self, message: str, *, wait: CapacityWait | None = None
    ) -> None:
        super().__init__(message)
        self.wait = wait


class CacheCapacityTimeoutError(CacheCapacityError):
    """A download waited for cache space and the wait timeout expired."""


@dataclass(frozen=True)
class CapacityPolicy:
    """Optional capacity policy for a :class:`TargetCache`.

    Args:
        max_bytes: Maximum logical size in bytes of the managed cache root.
            ``None`` (the default) disables capacity enforcement: downloads
            are still staged and committed atomically but never evict or
            wait.
        min_free_bytes: Bytes of headroom that must remain free below
            ``max_bytes`` when admitting a download.
        wait_timeout: Maximum number of seconds a blocking admission may
            wait for space. ``None`` waits indefinitely (the download stays
            queued until another cache operation releases space).
        evict_verified: Allow eviction of verified, unprotected cache entries
            using least-recently-used order. Staging leftovers are always
            reclaimable. Protected (trusted or approved) files are never
            evicted regardless of this flag.

    Raises:
        ValueError: The policy values are invalid.
    """

    max_bytes: int | None = None
    min_free_bytes: int = 0
    wait_timeout: float | None = None
    evict_verified: bool = True

    def __post_init__(self) -> None:
        if self.max_bytes is not None and self.max_bytes < 0:
            raise ValueError("max_bytes must be non-negative or None")
        if self.min_free_bytes < 0:
            raise ValueError("min_free_bytes must be non-negative")
        if self.max_bytes is not None and self.min_free_bytes > self.max_bytes:
            raise ValueError("min_free_bytes must not exceed max_bytes")
        if self.wait_timeout is not None and self.wait_timeout <= 0:
            raise ValueError("wait_timeout must be positive or None")


def _encoded_target_name(target_path: str) -> str:
    """Return the flat cache filename used by ``Updater`` for a target."""
    return quote(target_path, "")


def _format_capacity_message(wait: CapacityWait) -> str:
    capacity = (
        "unlimited" if wait.capacity_bytes is None else wait.capacity_bytes
    )
    return (
        f"cache capacity insufficient for {wait.key!r}: "
        f"requested={wait.requested_bytes} B, usage={wait.usage_bytes} B, "
        f"capacity={capacity} B, headroom={wait.budget_headroom} B, "
        f"protected={list(wait.protected_keys)}, "
        f"reclaimable={wait.reclaimable_bytes} B"
    )


class Admission:
    """A granted capacity reservation for one target download.

    The staging path is pre-allocated to the requested size and registered
    as an in-flight download so eviction never removes it. After the
    downloaded payload has been verified and written to the staging path,
    call :meth:`commit` to atomically move it to the final destination.
    Call :meth:`abort` (or use the admission as a context manager) to discard
    the staging file after a failure.
    """

    def __init__(
        self,
        cache: TargetCache,
        key: str,
        size: int,
        staging_path: Path,
    ) -> None:
        self._cache = cache
        self._key = key
        self._size = size
        self._staging_path = staging_path
        self.settled = False
        self.committed = False

    @property
    def key(self) -> str:
        """Cache-relative key of the destination."""
        return self._key

    @property
    def size(self) -> int:
        """Reserved size in bytes (the expected target length)."""
        return self._size

    @property
    def staging_path(self) -> Path:
        """Path of the private staging file for this download."""
        return self._staging_path

    def commit(self, destination: str | os.PathLike[str]) -> str:
        """Atomically promote the staged payload to ``destination``."""
        return self._cache.commit_admission(self, Path(destination))

    def abort(self) -> None:
        """Discard the staging file and release the reservation."""
        self._cache.abort_admission(self)

    def __enter__(self) -> Self:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        if not self.settled:
            self.abort()


class TargetCache:
    """Capacity-aware cache root for TUF target downloads.

    The cache root contains final verified artifacts (by default using the
    same URL-encoded flat filenames as ``Updater.target_dir``) and a private
    ``.staging`` directory for in-flight and leftover downloads. Capacity
    accounting counts regular files under the root; the small state file is
    excluded.

    Eviction order when space is needed:

    1. stale files in ``.staging`` (interrupted downloads, partial and
       compressed temporary spools); active staging files are protected;
    2. verified cache entries that are neither current trust nor manually
       approved, least-recently-used first.

    The current trusted fallback and manual retention items are protected
    unconditionally: an unverified or oversized download can never cause
    their removal.
    """

    STATE_FILENAME = ".tuf-capacity-state.json"
    STAGING_DIRNAME = ".staging"

    def __init__(
        self,
        cache_dir: str | os.PathLike[str],
        policy: CapacityPolicy | None = None,
    ) -> None:
        self.root = Path(cache_dir)
        self.policy = policy or CapacityPolicy()
        self.staging_dir = self.root / self.STAGING_DIRNAME
        self._state_path = self.root / self.STATE_FILENAME
        self._state_temp_prefix = f".{self.STATE_FILENAME}."

        self._lock = threading.RLock()
        self._condition = threading.Condition(self._lock)
        self._active_staging: set[Path] = set()
        self._approved: dict[str, dict[str, Any]] = {}
        self._trusted: dict[str, dict[str, Any]] = {}
        self._entries: dict[str, dict[str, Any]] = {}
        # Capacity decisions made while admissions had to wait; useful for
        # clients and acceptance checks to identify which download waited.
        self.wait_history: list[CapacityWait] = []

        self.root.mkdir(parents=True, exist_ok=True)
        self.staging_dir.mkdir(parents=True, exist_ok=True)
        self._load_state()

    # -- state and path helpers -----------------------------------------

    def _key(self, path: Path) -> str:
        """Return the cache-relative POSIX key for ``path``."""
        try:
            relative = path.resolve().relative_to(self.root.resolve())
        except ValueError as exc:
            raise ValueError(
                f"path {path!s} is outside cache root {self.root!s}"
            ) from exc
        return relative.as_posix()

    def _load_state(self) -> None:
        try:
            with open(self._state_path, "rb") as state_file:
                data = json.load(state_file)
        except FileNotFoundError:
            return
        except (OSError, json.JSONDecodeError) as exc:
            logger.warning(
                "Ignoring unreadable cache state %s: %s",
                self._state_path,
                exc,
            )
            return
        self._approved = data.get("approved", {})
        self._trusted = data.get("trusted", {})
        self._entries = data.get("entries", {})

    def _save_state_locked(self) -> None:
        data = {
            "version": 1,
            "approved": self._approved,
            "trusted": self._trusted,
            "entries": self._entries,
        }
        temp_path = self._state_path.with_name(
            f"{self._state_temp_prefix}{uuid.uuid4().hex}.tmp"
        )
        try:
            with open(temp_path, "w", encoding="utf-8") as state_file:
                json.dump(data, state_file, sort_keys=True)
                state_file.flush()
                os.fsync(state_file.fileno())
            os.replace(temp_path, self._state_path)
        except OSError:
            with contextlib.suppress(OSError):
                temp_path.unlink()
            raise

    def _is_state_file(self, path: Path) -> bool:
        return path == self._state_path or path.name.startswith(
            self._state_temp_prefix
        )

    def _iter_cache_files(self) -> Iterator[Path]:
        for dirpath, _dirnames, filenames in os.walk(self.root):
            for filename in filenames:
                path = Path(dirpath) / filename
                if self._is_state_file(path):
                    continue
                yield path

    def _usage_locked(self) -> int:
        total = 0
        for path in self._iter_cache_files():
            try:
                total += path.stat().st_size
            except OSError:
                # The file may have been removed by another process/thread.
                continue
        return total

    def usage(self) -> int:
        """Return the current logical size in bytes of cache content."""
        with self._lock:
            return self._usage_locked()

    def is_protected(self, path: str | os.PathLike[str]) -> bool:
        """Return whether ``path`` is current trust or manual retention."""
        key = self._key(Path(path))
        with self._lock:
            return key in self._approved or key in self._trusted

    def protected_paths(self) -> tuple[Path, ...]:
        """Return the existing paths protected by trust or approval."""
        with self._lock:
            keys = set(self._approved) | set(self._trusted)
            return tuple(
                self.root / key
                for key in sorted(keys)
                if (self.root / key).exists()
            )

    # -- trust and manual retention ------------------------------------

    def mark_trusted(self, path: str | os.PathLike[str]) -> None:
        """Mark ``path`` as the currently trusted artifact (the fallback).

        Trusted artifacts are excluded from eviction. The marker is persisted
        in the cache state so the protection survives a client restart.
        """
        key = self._key(Path(path))
        with self._lock:
            self._trusted[key] = {"marked_at": time.time()}
            self._save_state_locked()
            logger.debug("Cache path marked trusted: %s", key)

    def unmark_trusted(self, path: str | os.PathLike[str]) -> None:
        """Remove the current-trust marker from ``path``."""
        key = self._key(Path(path))
        with self._lock:
            self._trusted.pop(key, None)
            self._save_state_locked()

    def approve(
        self,
        path: str | os.PathLike[str],
        *,
        reason: str | None = None,
    ) -> None:
        """Manually approve ``path`` as a retention item.

        Approved items are never evicted by the capacity policy, even when
        they are not the current TUF-trusted version. The approval and
        optional human-readable ``reason`` are persisted.
        """
        key = self._key(Path(path))
        with self._lock:
            self._approved[key] = {
                "reason": reason,
                "approved_at": time.time(),
            }
            self._save_state_locked()
            logger.info(
                "Cache path approved for retention: %s (%s)", key, reason
            )

    def revoke_approval(self, path: str | os.PathLike[str]) -> None:
        """Remove the manual retention approval from ``path``."""
        key = self._key(Path(path))
        with self._lock:
            self._approved.pop(key, None)
            self._save_state_locked()
            self._condition.notify_all()

    def note_verified(self, path: str | os.PathLike[str]) -> None:
        """Register an existing verified artifact for LRU eviction tracking.

        Downloads committed through :meth:`download` are registered
        automatically. This method is useful for pre-seeded caches and tests.
        """
        path = Path(path)
        key = self._key(path)
        try:
            size = path.stat().st_size
        except OSError:
            size = 0
        with self._lock:
            self._entries[key] = {"size": size, "last_used": time.time()}
            self._save_state_locked()

    def remove_path(self, path: str | os.PathLike[str]) -> None:
        """Delete a cache file and its verified-entry metadata.

        This is an explicit operator/client removal; it wakes downloads
        waiting for capacity. Trust and approval markers are kept.
        """
        key = self._key(Path(path))
        with self._condition:
            self._delete_file_locked(self.root / key)
            self._entries.pop(key, None)
            self._save_state_locked()
            self._condition.notify_all()

    # -- staging cleanup and eviction ----------------------------------

    def cleanup_staging(self) -> list[Path]:
        """Remove all stale files from the staging directory.

        This sweeps partial downloads, interrupted temporary files and
        compressed temporary spools (for example ``*.part``, ``*.tmp``,
        ``tmp*`` or ``*.gz`` leftovers) left by failed processes or failed
        verification. Files belonging to an active :class:`Admission` are
        kept. Returns the removed paths.
        """
        removed: list[Path] = []
        with self._condition:
            if self.staging_dir.is_dir():
                for path in sorted(self.staging_dir.iterdir()):
                    if path in self._active_staging:
                        continue
                    if path.is_file() or path.is_symlink():
                        self._delete_file_locked(path)
                        removed.append(path)
            if removed:
                self._condition.notify_all()
        logger.info(
            "Removed %d stale staging file(s) from %s",
            len(removed),
            self.staging_dir,
        )
        return removed

    def _delete_file_locked(self, path: Path) -> None:
        with contextlib.suppress(FileNotFoundError):
            path.unlink()

    def _candidate_victims_locked(self, exclude_key: str | None) -> list[Path]:
        """Return eviction candidates in priority order."""
        victims: list[Path] = []

        # Tier 1: every non-active file in staging is unverified leftover.
        if self.staging_dir.is_dir():
            for path in sorted(self.staging_dir.iterdir()):
                if path in self._active_staging:
                    continue
                if path.is_file() or path.is_symlink():
                    victims.append(path)

        # Tier 2: verified, unprotected final artifacts, LRU first.
        if self.policy.evict_verified:
            entries: list[tuple[float, str, Path]] = []
            for key, metadata in self._entries.items():
                if key == exclude_key:
                    continue
                if key in self._approved or key in self._trusted:
                    continue
                path = self.root / key
                if not path.is_file():
                    # Drop registry entries for files that vanished externally.
                    self._entries.pop(key, None)
                    continue
                last_used = float(metadata.get("last_used", 0.0))
                entries.append((last_used, key, path))
            entries.sort(key=lambda item: (item[0], item[1]))
            victims.extend(path for _last_used, _key, path in entries)

        return victims

    def _reclaimable_bytes_locked(self, exclude_key: str | None) -> int:
        total = 0
        for path in self._candidate_victims_locked(exclude_key):
            try:
                total += path.stat().st_size
            except OSError:
                continue
        return total

    def _budget_locked(self) -> int | None:
        if self.policy.max_bytes is None:
            return None
        return self.policy.max_bytes - self.policy.min_free_bytes

    def _evict_to_fit_locked(self, size: int, exclude_key: str | None) -> bool:
        """Evict candidates until ``usage + size`` fits the budget."""
        budget = self._budget_locked()
        if budget is None:
            return True

        def fits() -> bool:
            return self._usage_locked() + size <= budget

        if fits():
            return True

        state_changed = False
        for victim in self._candidate_victims_locked(exclude_key):
            if fits():
                break
            key = None
            with contextlib.suppress(ValueError):
                key = self._key(victim)
            self._delete_file_locked(victim)
            if key is not None and key in self._entries:
                self._entries.pop(key, None)
                state_changed = True
            logger.debug("Evicted cache victim %s", victim)

        if state_changed:
            self._save_state_locked()
        return fits()

    def _build_wait_locked(
        self, key: str, size: int, usage: int, attempt: int
    ) -> CapacityWait:
        budget = self._budget_locked()
        protected = tuple(
            sorted(
                key
                for key in set(self._approved) | set(self._trusted)
                if (self.root / key).exists()
            )
        )
        headroom = budget - usage - size if budget is not None else 0
        return CapacityWait(
            key=key,
            requested_bytes=size,
            usage_bytes=usage,
            capacity_bytes=self.policy.max_bytes,
            budget_headroom=headroom,
            protected_keys=protected,
            reclaimable_bytes=self._reclaimable_bytes_locked(key),
            attempt=attempt,
        )

    # -- admission and download orchestration --------------------------

    def acquire(
        self,
        destination: str | os.PathLike[str],
        size: int,
        *,
        wait: bool = True,
        on_wait: Callable[[CapacityWait], None] | None = None,
    ) -> Admission:
        """Reserve capacity for a download of ``size`` bytes.

        Runs eviction planning first. If the request still does not fit and
        ``wait`` is true, blocks on the internal condition until space is
        released (or ``wait_timeout`` expires). In non-blocking mode or on
        timeout raises :class:`CacheCapacityError` /
        :class:`CacheCapacityTimeoutError`.

        The returned :class:`Admission` owns a pre-allocated staging file;
        commit it after verification or abort it on failure.
        """
        if size < 0:
            raise ValueError("size must be non-negative")

        dest_path = Path(destination)
        key = self._key(dest_path)
        deadline = (
            None
            if self.policy.wait_timeout is None
            else time.monotonic() + self.policy.wait_timeout
        )
        wait_announced = False
        attempt = 0

        with self._condition:
            while True:
                fits = self._evict_to_fit_locked(size, exclude_key=key)
                usage = self._usage_locked()
                if fits:
                    break

                attempt += 1
                wait_info = self._build_wait_locked(key, size, usage, attempt)
                self.wait_history.append(wait_info)
                if on_wait is not None and not wait_announced:
                    on_wait(wait_info)
                    wait_announced = True

                if not wait:
                    raise CacheCapacityError(
                        _format_capacity_message(wait_info), wait=wait_info
                    )

                remaining = None
                if deadline is not None:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise CacheCapacityTimeoutError(
                            _format_capacity_message(wait_info),
                            wait=wait_info,
                        )
                self._condition.wait(timeout=remaining)

            staging_name = (
                f".{key.replace('/', '__')}.{os.getpid()}."
                f"{uuid.uuid4().hex[:8]}.part"
            )
            staging_path = self.staging_dir / staging_name
            staging_path.parent.mkdir(parents=True, exist_ok=True)
            with open(staging_path, "wb") as staging_file:
                staging_file.truncate(size)
            admission = Admission(self, key, size, staging_path)
            self._active_staging.add(staging_path)
            return admission

    def commit_admission(self, admission: Admission, destination: Path) -> str:
        """Atomically move a verified staging file to its destination."""
        with self._condition:
            if admission.settled:
                return str(destination)
            if self._key(destination) != admission.key:
                raise ValueError(
                    "destination key "
                    f"{self._key(destination)!r} does not match admission key "
                    f"{admission.key!r}"
                )
            destination.parent.mkdir(parents=True, exist_ok=True)
            os.replace(admission.staging_path, destination)
            self._active_staging.discard(admission.staging_path)
            admission.settled = True
            admission.committed = True
            try:
                final_size = destination.stat().st_size
            except OSError:
                final_size = admission.size
            self._entries[admission.key] = {
                "size": final_size,
                "last_used": time.time(),
            }
            self._save_state_locked()
            self._condition.notify_all()
        logger.debug("Committed cache artifact %s", admission.key)
        return str(destination)

    def abort_admission(self, admission: Admission) -> None:
        """Remove the staging file of an unfinished admission."""
        with self._condition:
            if admission.settled:
                return
            admission.settled = True
            self._active_staging.discard(admission.staging_path)
            self._delete_file_locked(admission.staging_path)
            self._condition.notify_all()
        logger.debug("Aborted cache admission %s", admission.key)

    def download(
        self,
        fetcher: FetcherInterface,
        url: str,
        targetinfo: TargetFile,
        destination: str | os.PathLike[str] | None = None,
        *,
        wait: bool = True,
        on_wait: Callable[[CapacityWait], None] | None = None,
    ) -> str:
        """Download, verify and commit one target under the capacity policy.

        The standard :meth:`FetcherInterface.download_file` path is used,
        so every compatible fetcher (including scripted test fetchers)
        works unchanged. The downloaded bytes are verified with
        ``targetinfo.verify_length_and_hashes`` before they are copied into
        the staged file and atomically committed; any failure aborts the
        admission and removes the staging file.

        Args:
            fetcher: Fetcher implementation used for the download.
            url: Full target URL.
            targetinfo: TUF target metadata used for verification and size.
            destination: Final local path. Defaults to the cache root with
                the URL-encoded target path as filename (same convention as
                ``Updater``).
            wait: Whether to wait for capacity instead of raising.
            on_wait: Optional callback invoked once when the download first
                has to wait for space.

        Returns:
            The final destination path as a string.

        Raises:
            CacheCapacityError: Capacity could not be reserved.
            DownloadError: The fetcher failed.
            LengthOrHashMismatchError: Verification failed.
            OSError: The file could not be written.
        """
        if destination is None:
            destination = self.root / _encoded_target_name(targetinfo.path)
        result_path = os.fspath(destination)
        dest_path = Path(destination)

        with self.acquire(
            dest_path,
            targetinfo.length,
            wait=wait,
            on_wait=on_wait,
        ) as admission:
            with fetcher.download_file(url, targetinfo.length) as downloaded:
                targetinfo.verify_length_and_hashes(downloaded)
                downloaded.seek(0)
                with open(admission.staging_path, "r+b") as staging_file:
                    shutil.copyfileobj(downloaded, staging_file)
                    staging_file.truncate(staging_file.tell())
                    staging_file.flush()
                    os.fsync(staging_file.fileno())
            admission.commit(dest_path)

        logger.debug("Downloaded and cached target %s", targetinfo.path)
        return result_path
