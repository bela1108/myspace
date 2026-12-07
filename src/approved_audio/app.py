"""WSGI application implementing approved-range audio delivery.

The protected target path is served through the normal Werkzeug file response
stack: :class:`~werkzeug.datastructures.Range` parses the request, the file is
wrapped with :meth:`werkzeug.wrappers.Request.wrap_file`, and the conditional
request entry points (:meth:`Response.apply_conditions` /
:meth:`Response.apply_range`, the supported replacement for the deprecated
``Response.make_conditional``) add validators, ``304`` handling and the
``206`` range framing.

The approval coverage policy runs *before* range framing: a requested span is
only handed to the Werkzeug range machinery when every byte is covered by an
approval for the current entity version. All other paths are delegated to a
fallback WSGI application (by default Werkzeug's ``send_from_directory``), so
non-target files keep their existing behavior.
"""

from __future__ import annotations

import collections.abc as cabc
import datetime as dt
import json
import os
import typing as t
import wsgiref.types as wt
from pathlib import Path

from werkzeug.datastructures import ETag
from werkzeug.exceptions import HTTPException
from werkzeug.exceptions import RequestedRangeNotSatisfiable
from werkzeug.utils import send_from_directory
from werkzeug.wrappers import Request
from werkzeug.wrappers import Response

from .ledger import ALLOW
from .ledger import DeliveryLedger
from .ledger import DeliveryTrackingIterable
from .ledger import DENY
from .model import ApprovalRegistry
from .model import compute_content_version
from .model import CoverageDecision

#: Default URL path of the reviewed audio entity inside the WSGI app.
DEFAULT_URL_PATH = "/audio/review.wav"

#: Opener seam so tests can observe/assert underlying file closure.
FileOpener = t.Callable[[Path], t.IO[bytes]]


def _open_binary(path: Path) -> t.IO[bytes]:
    return path.open("rb")


class StaticFilesApp:
    """Serve every non-target path with Werkzeug's existing static behavior.

    Uses :func:`werkzeug.utils.send_from_directory`, which already provides
    conditional responses, ETag/Last-Modified validation and ordinary range
    support for files that are not under the approved-range policy.
    """

    def __init__(self, root: str | os.PathLike[str]) -> None:
        self.root = os.fspath(root)

    def __call__(
        self, environ: wt.WSGIEnvironment, start_response: wt.StartResponse
    ) -> cabc.Iterable[bytes]:
        request = Request(environ)
        relative_path = request.path.lstrip("/")

        try:
            response = send_from_directory(self.root, relative_path, environ)
        except HTTPException as exc:
            return exc(environ, start_response)

        return response(environ, start_response)


class ApprovedRangeDelivery:
    """Deliver byte ranges of one reviewed audio file against approvals.

    :param audio_path: Path to the protected audio entity.
    :param registry: Approval store for the entity's versions.
    :param ledger: Delivery/audit ledger; a new one is created if omitted.
    :param entity_id: Stable entity identifier used in records.
    :param url_path: ``PATH_INFO`` that selects the protected target.
    :param mimetype: Media type for successful deliveries.
    :param fallback: WSGI app for all other paths (static files by default).
    :param chunk_size: Read chunk size used by the file wrapper.
    :param version_resolver: Computes the current entity version token.
    :param open_file: File opener seam (defaults to ``Path.open("rb")``).
    """

    def __init__(
        self,
        audio_path: str | os.PathLike[str],
        registry: ApprovalRegistry,
        ledger: DeliveryLedger | None = None,
        *,
        entity_id: str = "review-audio",
        url_path: str = DEFAULT_URL_PATH,
        mimetype: str = "audio/wav",
        fallback: wt.WSGIApplication | None = None,
        chunk_size: int = 128 * 1024,
        version_resolver: t.Callable[[Path], str] | None = None,
        open_file: FileOpener | None = None,
    ) -> None:
        self.audio_path = Path(audio_path)
        self.registry = registry
        self.ledger = ledger if ledger is not None else DeliveryLedger()
        self.entity_id = entity_id
        self.url_path = url_path
        self.mimetype = mimetype
        self.chunk_size = chunk_size
        self.version_resolver = version_resolver or compute_content_version
        self.open_file = open_file or _open_binary
        self.fallback: wt.WSGIApplication = fallback or StaticFilesApp(
            self.audio_path.parent
        )

    def __call__(
        self, environ: wt.WSGIEnvironment, start_response: wt.StartResponse
    ) -> cabc.Iterable[bytes]:
        if environ.get("PATH_INFO") != self.url_path:
            return self.fallback(environ, start_response)

        try:
            return self._serve_target(environ, start_response)
        except HTTPException as exc:
            # Standard Werkzeug error responses (e.g. 416/412) keep the
            # framework's existing behavior for protocol-level failures.
            return exc(environ, start_response)

    def _serve_target(
        self, environ: wt.WSGIEnvironment, start_response: wt.StartResponse
    ) -> cabc.Iterable[bytes]:
        request = Request(environ)
        stat_result = self.audio_path.stat()
        size = stat_result.st_size
        version = self.version_resolver(self.audio_path)
        last_modified = dt.datetime.fromtimestamp(stat_result.st_mtime, tz=dt.UTC)
        etag = ETag(version)

        start, stop = self._resolve_span(request, size, etag, last_modified)

        decision = self.registry.evaluate(self.entity_id, version, start, stop)

        if not decision.allowed:
            self.ledger.record_decision(
                decision=DENY,
                entity_id=self.entity_id,
                version=version,
                start=start,
                end=stop,
                status=403,
                approval_ids=[approval.approval_id for approval in decision.approvals],
                reason=decision.reason,
            )
            response = self._denied_response(decision)
            return response(environ, start_response)

        file_handle = self.open_file(self.audio_path)
        response = Response(
            request.wrap_file(file_handle, self.chunk_size),
            mimetype=self.mimetype,
            direct_passthrough=True,
        )
        response.content_length = size
        response.etag = etag
        response.last_modified = last_modified
        response.cache_control.no_cache = True

        try:
            # Conditional request entry: validators and 304/412 handling.
            response.apply_conditions(request)

            if response.status_code == 304:
                # apply_status() cleared the body and closed the file chain.
                return response(environ, start_response)

            # Range entry: advertises bytes support, honors If-Range and frames
            # the already-approved span as 206 with a Content-Range header.
            response.apply_range(request)
        except BaseException:
            response.close()
            raise

        record = self.ledger.record_decision(
            decision=ALLOW,
            entity_id=self.entity_id,
            version=version,
            start=start,
            end=stop,
            status=response.status_code,
            approval_ids=[approval.approval_id for approval in decision.approvals],
        )
        session = self.ledger.start_session(record)
        expected_bytes = response.content_length or (stop - start)

        # Observe transfer progress and mid-stream closure without changing
        # the bytes or headers produced by the Werkzeug range stack.
        range_iterable = t.cast(cabc.Iterable[bytes], response.response)
        response.response = DeliveryTrackingIterable(
            range_iterable,
            session,
            self.ledger,
            int(expected_bytes),
        )
        return response(environ, start_response)

    @staticmethod
    def _resolve_span(
        request: Request,
        size: int,
        etag: ETag,
        last_modified: dt.datetime,
    ) -> tuple[int, int]:
        """Resolve the requested byte span with Werkzeug's ``Range`` parser.

        Returns the half-open ``[start, stop)`` span that the response stack
        would actually deliver, including ``If-Range`` stale-validator
        semantics (a stale validator causes ``Range`` to be ignored).
        """
        range_header = request.range

        if range_header is None:
            return 0, size

        if range_header.units != "bytes":
            raise RequestedRangeNotSatisfiable(size)

        content_range = range_header.make_content_range(size)

        if content_range is None:
            raise RequestedRangeNotSatisfiable(size)

        # ``make_content_range`` with a known length always yields bounds.
        if content_range.start is None or content_range.stop is None:
            raise RequestedRangeNotSatisfiable(size)

        start: int = content_range.start
        stop: int = content_range.stop

        if request.if_range and not request.if_range.check(etag, last_modified):
            return 0, size

        return start, stop

    @staticmethod
    def _denied_response(decision: CoverageDecision) -> Response:
        payload = {
            "error": "approved_range_required",
            "entity_id": decision.entity_id,
            "version": decision.version,
            "range": [decision.start, decision.end],
            "reason": decision.reason,
            "missing_ranges": [[start, end] for start, end in decision.missing],
        }
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        response = Response(body, status=403, mimetype="application/json")
        response.headers["Cache-Control"] = "no-store"
        return response
