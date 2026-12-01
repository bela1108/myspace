"""Hot-reloadable, generation-tagged CSP policy snapshots for staged rollouts.

A PolicyGenerationRegistry publishes immutable PolicySnapshot generations from
csp.policy_compiler. Publishing a new generation is a single atomic pointer
swap; snapshots are retained, so a request that started under generation N
keeps serving the complete generation N even if two further reloads land
while its view is in flight.

SnapshotCSPMiddleware binds the current snapshot to each request in
process_request and writes the header from that bound snapshot in
process_response. It never re-reads the registry while producing the
response, which is what makes per-request generation boundaries exact.
"""

from __future__ import annotations

import threading
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from django.utils.deprecation import MiddlewareMixin

from csp.policy_compiler import (
    MODE_ENFORCE,
    MODE_REPORT_ONLY,
    PolicySnapshot,
    VerificationReport,
    compile_policy,
    verify_policies,
)

if TYPE_CHECKING:
    from django.http import HttpRequest, HttpResponseBase

#: Response header carrying the generation that served the request.
GENERATION_HEADER = "X-CSP-Policy-Generation"

__all__ = [
    "GENERATION_HEADER",
    "PolicyGenerationRegistry",
    "SnapshotCSPMiddleware",
    "default_registry",
    "publish_stage",
    "compile_policy",
    "verify_policies",
    "PolicySnapshot",
    "VerificationReport",
    "MODE_ENFORCE",
    "MODE_REPORT_ONLY",
]


class PolicyGenerationRegistry:
    """Thread-safe store of immutable CSP policy generations.

    Each publish compiles a complete snapshot and assigns the next monotonic
    generation number. The current pointer and the generation table are
    guarded by a reentrant lock; snapshots themselves are frozen and safe to
    share across threads.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._current: PolicySnapshot | None = None
        self._generations: dict[int, PolicySnapshot] = {}
        self._next_generation = 1

    def publish(
        self,
        config: Mapping[str, Any] | str,
        *,
        mode: str = MODE_ENFORCE,
        stage: str | None = None,
    ) -> PolicySnapshot:
        """Compile and publish a new complete generation; return it."""
        with self._lock:
            generation = self._next_generation
            self._next_generation += 1
            snapshot = compile_policy(config, mode=mode, stage=stage, generation=generation)
            self._generations[generation] = snapshot
            self._current = snapshot
            return snapshot

    def current(self) -> PolicySnapshot | None:
        """Return the active generation, or None before the first publish."""
        with self._lock:
            return self._current

    def require_current(self) -> PolicySnapshot:
        snapshot = self.current()
        if snapshot is None:
            raise RuntimeError("No CSP policy generation has been published to the registry")
        return snapshot

    def get(self, generation: int) -> PolicySnapshot:
        """Return a retained generation by number (raises KeyError)."""
        with self._lock:
            return self._generations[generation]

    def generations(self) -> tuple[int, ...]:
        with self._lock:
            return tuple(sorted(self._generations))

    def reset(self) -> None:
        """Drop all generations (intended for tests and process resets)."""
        with self._lock:
            self._current = None
            self._generations.clear()
            self._next_generation = 1


#: Process-wide default registry used by SnapshotCSPMiddleware and the JSON
#: endpoints when no explicit registry is supplied.
default_registry = PolicyGenerationRegistry()


def publish_stage(
    config: Mapping[str, Any] | str,
    *,
    mode: str = MODE_ENFORCE,
    stage: str | None = None,
    registry: PolicyGenerationRegistry | None = None,
) -> PolicySnapshot:
    """Publish a stage to a registry (or the process-wide default)."""
    return (registry if registry is not None else default_registry).publish(config, mode=mode, stage=stage)


class SnapshotCSPMiddleware(MiddlewareMixin):
    """Serve CSP headers from the immutable snapshot bound to the request.

    The snapshot is captured once in process_request and stored as
    request.csp_snapshot (with request.csp_generation). process_response only
    uses that bound snapshot, so hot reloads during the view cannot change
    the policy of the response already in flight.
    """

    def __init__(
        self,
        get_response: Any = None,
        registry: PolicyGenerationRegistry | None = None,
    ) -> None:
        super().__init__(get_response)
        self.registry = registry if registry is not None else default_registry

    def process_request(self, request: HttpRequest) -> None:
        snapshot = self.registry.current()
        if snapshot is not None:
            request.csp_snapshot = snapshot  # type: ignore[attr-defined]
            request.csp_generation = snapshot.generation  # type: ignore[attr-defined]

    def process_response(self, request: HttpRequest, response: HttpResponseBase) -> HttpResponseBase:
        snapshot: PolicySnapshot | None = getattr(request, "csp_snapshot", None)
        if snapshot is None:
            # Defensive fallback for middleware used outside the normal chain.
            snapshot = self.registry.current()
        if snapshot is None or not snapshot.policy_header:
            return response

        if getattr(response, "_csp_snapshot_exempt", False):
            return response

        if snapshot.header_name not in response:
            response[snapshot.header_name] = snapshot.policy_header
        response[GENERATION_HEADER] = str(snapshot.generation)
        return response
