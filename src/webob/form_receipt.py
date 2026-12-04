"""Optional sanitized form validation receipts for WebOb.

This module is opt-in. Request.POST keeps its existing behavior; the receipt
parser enumerates wire fields independently so duplicate occurrences, uploaded
files, and strict decoding failures retain stable identity.

Receipt metadata never contains decoded values or raw request bodies. Field
bytes are stored through a ControlledArchive and the receipt keeps only the
archive reference, digest, size, and stable field identity.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import logging
import os
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple, Union
from urllib.parse import unquote_to_bytes

from webob.compat import parse_header
from webob.descriptors import CHARSET_RE
from webob.request import Request
from webob.response import Response

__all__ = [
    "ArchiveRecord",
    "ClauseConfirmation",
    "ControlledArchive",
    "FieldBinding",
    "FieldIdentity",
    "FieldReceipt",
    "FileSystemControlledArchive",
    "FormCatalog",
    "FormIssue",
    "FormReceipt",
    "FormReceiptError",
    "FormParseError",
    "FormReceiptMiddleware",
    "FormReceiptApplication",
    "InMemoryControlledArchive",
    "ReceiptRegistry",
    "build_form_receipt",
    "build_receipt_wsgi_app",
    "stable_field_id",
]

LOGGER = logging.getLogger("webob.form_receipt")

FORM_URLENCODED = "application/x-www-form-urlencoded"
FORM_MULTIPART = "multipart/form-data"
SUPPORTED_FORM_TYPES = (FORM_URLENCODED, FORM_MULTIPART)
DEFAULT_INTERNAL_PREFIX = "/_internal/form-receipts"

FieldOrEnviron = Union[Request, Mapping[str, Any]]
Authorizer = Callable[[Request, "FormReceipt"], bool]


class FormReceiptError(Exception):
    """Base class for safe form receipt failures."""

    code = "FORM_RECEIPT_ERROR"
    status_code = 400


class FormParseError(FormReceiptError):
    """The form wire structure cannot be enumerated safely."""

    code = "FORM_PARSE_ERROR"


class ClauseConfirmationError(FormReceiptError):
    """A clause confirmation does not refer to a known field or clause."""

    code = "CLAUSE_CONFIRMATION_ERROR"
    status_code = 400


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _strict_decode(
    data: bytes, encoding: str
) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
    try:
        return data.decode(encoding, errors="strict"), None
    except UnicodeDecodeError as exc:
        return None, {
            "encoding": encoding,
            "start": exc.start,
            "end": exc.end,
            "reason": exc.reason,
        }


def _percent_decode(data: bytes) -> bytes:
    result = bytearray()
    index = 0
    while index < len(data):
        byte = data[index]
        if byte == 43:
            result.append(32)
            index += 1
        elif byte == 37 and index + 2 < len(data):
            try:
                result.append(int(data[index + 1 : index + 3], 16))
                index += 3
            except ValueError:
                result.append(byte)
                index += 1
        else:
            result.append(byte)
            index += 1
    return bytes(result)


def stable_field_id(field_name: Optional[str], occurrence: int) -> str:
    """Return the readable stable locator for one wire occurrence."""
    if field_name is None:
        raise ValueError("Use build_field_identity() for undecodable names")
    return f"{field_name}#{occurrence}"


@dataclasses.dataclass(frozen=True)
class ArchiveRecord:
    """Metadata for one archived value; the value itself is not stored here."""

    ref: str
    digest: str
    size: int
    media_type: Optional[str] = None
    stored_at: str = dataclasses.field(default_factory=_utc_now)


class ControlledArchive:
    """Controlled storage boundary for raw form field values."""

    def put(
        self,
        *,
        receipt_id: str,
        field_id: str,
        sequence: int,
        data: bytes,
        media_type: Optional[str] = None,
        filename: Optional[str] = None,
    ) -> ArchiveRecord:
        raise NotImplementedError

    def get(self, ref: str) -> bytes:
        raise NotImplementedError


class InMemoryControlledArchive(ControlledArchive):
    """Process-local archive for tests and short-lived workers."""

    def __init__(self) -> None:
        self._blobs: Dict[str, bytes] = {}

    def put(
        self,
        *,
        receipt_id: str,
        field_id: str,
        sequence: int,
        data: bytes,
        media_type: Optional[str] = None,
        filename: Optional[str] = None,
    ) -> ArchiveRecord:
        ref = f"archive://memory/{uuid.uuid4().hex}"
        self._blobs[ref] = bytes(data)
        return ArchiveRecord(
            ref=ref,
            digest=_sha256_hex(data),
            size=len(data),
            media_type=media_type,
        )

    def get(self, ref: str) -> bytes:
        return self._blobs[ref]


def _safe_path_segment(value: str) -> str:
    if re.fullmatch(r"[A-Za-z0-9._-]{1,128}", value):
        return value
    return "segment-" + _sha256_hex(value.encode("utf-8", "surrogateescape"))[:24]


class FileSystemControlledArchive(ControlledArchive):
    """Store archived values in a 0700 directory with 0600 files."""

    def __init__(self, directory: Union[str, Path]) -> None:
        self.root = Path(directory).expanduser().resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        os.chmod(self.root, 0o700)

    def put(
        self,
        *,
        receipt_id: str,
        field_id: str,
        sequence: int,
        data: bytes,
        media_type: Optional[str] = None,
        filename: Optional[str] = None,
    ) -> ArchiveRecord:
        receipt_dir = self.root / _safe_path_segment(receipt_id)
        receipt_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(receipt_dir, 0o700)
        item_name = f"{sequence:04d}-{uuid.uuid4().hex}.bin"
        path = receipt_dir / item_name
        descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        digest = hashlib.sha256()
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(data)
            digest.update(data)
        except BaseException:
            try:
                path.unlink()
            except OSError:
                pass
            raise
        os.chmod(path, 0o600)
        ref = f"archive://filesystem/{_safe_path_segment(receipt_id)}/{item_name}"
        return ArchiveRecord(
            ref=ref,
            digest=digest.hexdigest(),
            size=len(data),
            media_type=media_type,
        )

    def get(self, ref: str) -> bytes:
        prefix = "archive://filesystem/"
        if not ref.startswith(prefix):
            raise KeyError(ref)
        path = (self.root / ref[len(prefix) :]).resolve()
        root = self.root.resolve()
        if path != root and root not in path.parents:
            raise KeyError(ref)
        return path.read_bytes()


@dataclasses.dataclass(frozen=True)
class FieldIdentity:
    field_id: str
    stable_key: str
    field_name: Optional[str]
    occurrence: int
    part_index: int
    kind: str
    name_digest: Optional[str] = None
    filename: Optional[str] = None
    filename_digest: Optional[str] = None


def build_field_identity(
    *,
    media_type: str,
    part_index: int,
    occurrence: int,
    field_name: Optional[str],
    name_bytes: bytes,
    kind: str,
    filename: Optional[str] = None,
    filename_bytes: Optional[bytes] = None,
) -> FieldIdentity:
    name_digest = _sha256_hex(name_bytes)
    filename_digest = (
        _sha256_hex(filename_bytes) if filename_bytes is not None else None
    )
    if field_name is None:
        field_id = f"raw-name-{name_digest[:16]}#part-{part_index}"
    else:
        field_id = stable_field_id(field_name, occurrence)
    canonical = json.dumps(
        {
            "media_type": media_type.lower(),
            "part_index": part_index,
            "occurrence": occurrence,
            "field_name": field_name,
            "name_digest": name_digest,
            "kind": kind,
            "filename_digest": filename_digest,
        },
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    stable_key = "fld_" + hashlib.sha256(canonical).hexdigest()[:16]
    return FieldIdentity(
        field_id=field_id,
        stable_key=stable_key,
        field_name=field_name,
        occurrence=occurrence,
        part_index=part_index,
        kind=kind,
        name_digest=name_digest,
        filename=filename,
        filename_digest=filename_digest,
    )


@dataclasses.dataclass
class FieldReceipt:
    identity: FieldIdentity
    display_name: Optional[str]
    clause_id: Optional[str]
    clause_title: Optional[str]
    status: str
    encoding: Optional[str] = None
    encoding_error: Optional[Dict[str, Any]] = None
    archive: Optional[ArchiveRecord] = None
    occurrence_count: int = 1
    confirmed_clause_id: Optional[str] = None

    @property
    def field_id(self) -> str:
        return self.identity.field_id

    def public_dict(self) -> Dict[str, Any]:
        return {
            "field_id": self.identity.field_id,
            "stable_key": self.identity.stable_key,
            "field_name": self.identity.field_name,
            "display_name": self.display_name,
            "clause_id": self.clause_id,
            "clause_title": self.clause_title,
            "confirmed_clause_id": self.confirmed_clause_id,
            "kind": self.identity.kind,
            "occurrence": self.identity.occurrence,
            "occurrence_count": self.occurrence_count,
            "part_index": self.identity.part_index,
            "filename": self.identity.filename,
            "status": self.status,
            "encoding": self.encoding,
            "duplicate": self.occurrence_count > 1,
            "archive_preserved": self.archive is not None,
        }

    def internal_dict(self) -> Dict[str, Any]:
        result = self.public_dict()
        result.update(
            {
                "name_digest": self.identity.name_digest,
                "filename_digest": self.identity.filename_digest,
                "encoding_error": self.encoding_error,
                "archive_ref": self.archive.ref if self.archive else None,
                "content_digest": self.archive.digest if self.archive else None,
                "size": self.archive.size if self.archive else None,
                "media_type": self.archive.media_type if self.archive else None,
                "stored_at": self.archive.stored_at if self.archive else None,
            }
        )
        return result


@dataclasses.dataclass(frozen=True)
class FormIssue:
    code: str
    severity: str
    message: str
    field_id: Optional[str] = None
    field_name: Optional[str] = None
    display_name: Optional[str] = None
    clause_id: Optional[str] = None
    clause_title: Optional[str] = None
    related_field_ids: Tuple[str, ...] = ()
    details: Mapping[str, Any] = dataclasses.field(default_factory=dict)

    def public_dict(self) -> Dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "message": self.message,
            "field_id": self.field_id,
            "field_name": self.field_name,
            "display_name": self.display_name,
            "clause_id": self.clause_id,
            "clause_title": self.clause_title,
            "related_field_ids": list(self.related_field_ids),
            "details": dict(self.details),
        }


@dataclasses.dataclass(frozen=True)
class ClauseConfirmation:
    field_id: str
    clause_id: str
    reviewer: str
    confirmed_at: str
    note: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass(frozen=True)
class DisclosureClause:
    clause_id: str
    title: str = ""


@dataclasses.dataclass(frozen=True)
class FieldBinding:
    field_name: str
    display_name: str
    clause: Union[str, DisclosureClause]
    required: bool = False
    unique: bool = False

    @property
    def clause_id(self) -> str:
        if isinstance(self.clause, DisclosureClause):
            return self.clause.clause_id
        return self.clause

    @property
    def clause_title(self) -> str:
        if isinstance(self.clause, DisclosureClause):
            return self.clause.title
        return ""


class FormCatalog:
    """Field display names and disclosure-clause routing for a form."""

    def __init__(
        self,
        bindings: Sequence[FieldBinding] = (),
        clauses: Sequence[DisclosureClause] = (),
        *,
        shared_display_severity: str = "review",
    ) -> None:
        if shared_display_severity not in ("review", "error", "info"):
            raise ValueError("shared_display_severity must be review, error, or info")
        self.bindings = {binding.field_name: binding for binding in bindings}
        self.clauses = {clause.clause_id: clause for clause in clauses}
        for binding in bindings:
            if isinstance(binding.clause, DisclosureClause):
                self.clauses.setdefault(binding.clause.clause_id, binding.clause)
        self.shared_display_severity = shared_display_severity

    def binding_for(self, field_name: Optional[str]) -> Optional[FieldBinding]:
        if field_name is None:
            return None
        return self.bindings.get(field_name)

    def has_clause(self, clause_id: str) -> bool:
        return clause_id in self.clauses or any(
            binding.clause_id == clause_id for binding in self.bindings.values()
        )


class ReceiptRegistry:
    """In-process index used by the internal WSGI view."""

    def __init__(self) -> None:
        self._receipts: Dict[str, FormReceipt] = {}

    def add(self, receipt: "FormReceipt") -> "FormReceipt":
        self._receipts[receipt.receipt_id] = receipt
        return receipt

    def get(self, receipt_id: str) -> Optional["FormReceipt"]:
        return self._receipts.get(receipt_id)


@dataclasses.dataclass
class FormReceipt:
    receipt_id: str
    created_at: str
    media_type: str
    charset: str
    fields: List[FieldReceipt] = dataclasses.field(default_factory=list)
    issues: List[FormIssue] = dataclasses.field(default_factory=list)
    confirmations: List[ClauseConfirmation] = dataclasses.field(default_factory=list)
    request_method: str = "POST"
    path_info: str = ""
    archive_backend: Optional[str] = None
    archive: Optional[ControlledArchive] = dataclasses.field(
        default=None, repr=False, compare=False
    )

    def field(self, field_id: str) -> FieldReceipt:
        for field in self.fields:
            if field.field_id == field_id:
                return field
        raise KeyError(field_id)

    @property
    def error_issues(self) -> List[FormIssue]:
        return [issue for issue in self.issues if issue.severity == "error"]

    @property
    def review_issues(self) -> List[FormIssue]:
        return [issue for issue in self.issues if issue.severity in ("review", "info")]

    @property
    def has_errors(self) -> bool:
        return bool(self.error_issues)

    @property
    def status(self) -> str:
        if self.has_errors:
            return "invalid"
        if any(issue.severity == "review" for issue in self.issues):
            return "needs_review"
        return "valid"

    def public_report(self) -> Dict[str, Any]:
        return {
            "receipt_id": self.receipt_id,
            "status": self.status,
            "created_at": self.created_at,
            "form": {"media_type": self.media_type, "charset": self.charset},
            "field_count": len(self.fields),
            "error_count": len(self.error_issues),
            "review_count": len(
                [issue for issue in self.issues if issue.severity == "review"]
            ),
            "errors": [issue.public_dict() for issue in self.error_issues],
            "review_items": [issue.public_dict() for issue in self.review_issues],
            "fields": [field.public_dict() for field in self.fields],
            "clause_confirmations": [item.to_dict() for item in self.confirmations],
        }

    def internal_report(self) -> Dict[str, Any]:
        report = self.public_report()
        report["internal"] = True
        report["issues"] = [issue.public_dict() for issue in self.issues]
        report["fields"] = [field.internal_dict() for field in self.fields]
        report["archive"] = {
            "backend": self.archive_backend,
            "policy": "raw values are stored separately; only references are exposed",
            "value_count": len(self.fields),
            "digest_algorithm": "sha256",
        }
        return report

    def public_response(self, status: int = 422) -> Response:
        response = Response(status=status, json=self.public_report())
        response.headers["X-Form-Receipt-Id"] = self.receipt_id
        response.headers["Cache-Control"] = "no-store"
        return response

    def internal_response(self, status: int = 200) -> Response:
        response = Response(status=status, json=self.internal_report())
        response.headers["X-Form-Receipt-Id"] = self.receipt_id
        response.headers["Cache-Control"] = "no-store"
        return response

    def confirm_clause(
        self,
        field_id: str,
        clause_id: str,
        reviewer: str,
        note: Optional[str] = None,
        catalog: Optional[FormCatalog] = None,
    ) -> ClauseConfirmation:
        field = self.field(field_id)
        clause_id = str(clause_id).strip()
        reviewer = str(reviewer or "anonymous").strip()[:128] or "anonymous"
        if not clause_id:
            raise ClauseConfirmationError("clause_id is required")
        if catalog is not None and not catalog.has_clause(clause_id):
            raise ClauseConfirmationError(f"Unknown disclosure clause: {clause_id}")
        confirmation = ClauseConfirmation(
            field_id=field_id,
            clause_id=clause_id,
            reviewer=reviewer,
            confirmed_at=_utc_now(),
            note=note,
        )
        self.confirmations.append(confirmation)
        field.confirmed_clause_id = clause_id
        for issue in self.issues:
            if issue.field_id == field_id and issue.clause_id is None:
                object.__setattr__(issue, "clause_id", clause_id)
        return confirmation


def _charset_from_content_type(raw_content_type: str, override: Optional[str]) -> str:
    if override:
        return override
    match = CHARSET_RE.search(raw_content_type or "")
    if match:
        return match.group(1).strip().strip('"').strip() or "utf-8"
    return "utf-8"


def _parse_header_block(header_block: bytes) -> Dict[str, bytes]:
    headers: Dict[str, bytes] = {}
    for line in re.split(rb"\r?\n", header_block):
        if not line.strip() or b":" not in line:
            continue
        name, value = line.split(b":", 1)
        headers[name.strip().lower().decode("ascii", "replace")] = value.strip()
    return headers


def _split_header_parameters(raw_value: bytes) -> List[bytes]:
    chunks: List[bytes] = []
    start = 0
    in_quotes = False
    escaped = False
    for index, byte in enumerate(raw_value):
        if in_quotes:
            if escaped:
                escaped = False
            elif byte == 92:
                escaped = True
            elif byte == 34:
                in_quotes = False
        elif byte == 34:
            in_quotes = True
        elif byte == 59:
            chunks.append(raw_value[start:index])
            start = index + 1
    chunks.append(raw_value[start:])
    return chunks


def _unescape_quoted_value(value: bytes) -> bytes:
    result = bytearray()
    escaped = False
    for byte in value:
        if escaped:
            result.append(byte)
            escaped = False
        elif byte == 92:
            escaped = True
        else:
            result.append(byte)
    return bytes(result)


def _content_disposition_parts(header_block: bytes, charset: str) -> Tuple[
    Optional[str],
    Optional[Dict[str, Any]],
    bytes,
    Optional[str],
    Optional[Dict[str, Any]],
    bytes,
]:
    headers = _parse_header_block(header_block)
    raw_disposition = headers.get("content-disposition", b"")
    parameters: Dict[str, bytes] = {}
    for chunk in _split_header_parameters(raw_disposition)[1:]:
        if b"=" not in chunk:
            continue
        key, value = chunk.split(b"=", 1)
        key_text = key.strip().lower().decode("ascii", "replace")
        value = value.strip()
        if len(value) >= 2 and value[0] == 34 and value[-1] == 34:
            value = _unescape_quoted_value(value[1:-1])
        parameters[key_text] = value

    name_bytes = parameters.get("name", b"")
    name_text, name_error = _strict_decode(name_bytes, charset)

    filename_bytes = parameters.get("filename")
    filename_error: Optional[Dict[str, Any]] = None
    filename_text: Optional[str] = None
    if filename_bytes is not None:
        filename_text, filename_error = _strict_decode(filename_bytes, charset)

    encoded_filename = parameters.get("filename*")
    if encoded_filename is not None:
        pieces = encoded_filename.split(b"'", 2)
        if len(pieces) == 3:
            param_charset = pieces[0].decode("ascii", "replace") or charset
            decoded_filename = unquote_to_bytes(pieces[2])
            filename_bytes = decoded_filename
            filename_text, filename_error = _strict_decode(
                decoded_filename, param_charset
            )

    return (
        name_text,
        name_error,
        name_bytes,
        filename_text,
        filename_error,
        filename_bytes if filename_bytes is not None else b"",
    )


def _split_multipart(body: bytes, boundary: str) -> List[Tuple[bytes, bytes]]:
    try:
        delimiter = b"--" + boundary.encode("ascii")
    except UnicodeEncodeError as exc:
        raise FormParseError("Multipart boundary is not ASCII") from exc

    positions: List[int] = []
    search_start = 0
    while True:
        position = body.find(delimiter, search_start)
        if position < 0:
            break
        positions.append(position)
        search_start = position + len(delimiter)

    if not positions:
        raise FormParseError("Multipart form boundary was not found")

    parts: List[Tuple[bytes, bytes]] = []
    for index, position in enumerate(positions):
        after_delimiter = position + len(delimiter)
        if body[after_delimiter : after_delimiter + 2] == b"--":
            break
        if body[after_delimiter : after_delimiter + 2] == b"\r\n":
            header_start = after_delimiter + 2
        elif body[after_delimiter : after_delimiter + 1] == b"\n":
            header_start = after_delimiter + 1
        else:
            header_start = after_delimiter

        if index + 1 >= len(positions):
            raise FormParseError("Multipart form is missing its closing boundary")
        next_position = positions[index + 1]
        block = body[header_start:next_position]

        separator = block.find(b"\r\n\r\n")
        separator_length = 4
        if separator < 0:
            separator = block.find(b"\n\n")
            separator_length = 2
        if separator < 0:
            raise FormParseError("Malformed multipart part headers")

        header_block = block[:separator]
        payload = block[separator + separator_length :]
        if payload.endswith(b"\r\n"):
            payload = payload[:-2]
        elif payload.endswith(b"\n"):
            payload = payload[:-1]
        parts.append((header_block, payload))

    return parts


def _catalog_for_field(
    catalog: Optional[FormCatalog], field_name: Optional[str]
) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    binding = catalog.binding_for(field_name) if catalog is not None else None
    if binding is None:
        return field_name, None, None
    return binding.display_name, binding.clause_id, binding.clause_title


def build_form_receipt(
    request: FieldOrEnviron,
    catalog: Optional[FormCatalog] = None,
    archive: Optional[ControlledArchive] = None,
    *,
    receipt_id: Optional[str] = None,
    charset: Optional[str] = None,
) -> FormReceipt:
    """Parse a form and build a sanitized receipt.

    Request.POST is not used here because it can replace decoding failures and
    collapse repeated keys through mapping access.  The body is rewound so
    normal Request.POST access remains available to the application.
    """
    if isinstance(request, Mapping):
        request = Request(dict(request))
    if not isinstance(request, Request):
        raise TypeError("build_form_receipt() requires a WebOb Request or WSGI environ")

    raw_content_type = request._content_type_raw or request.environ.get(
        "CONTENT_TYPE", ""
    )
    media_type = request.content_type or ""
    if media_type not in SUPPORTED_FORM_TYPES:
        raise FormReceiptError(
            f"Unsupported form content type: {media_type or '(empty)'}"
        )

    encoding = _charset_from_content_type(raw_content_type, charset)
    archive = archive or InMemoryControlledArchive()
    receipt = FormReceipt(
        receipt_id=receipt_id or uuid.uuid4().hex,
        created_at=_utc_now(),
        media_type=media_type,
        charset=encoding,
        request_method=request.method,
        path_info=request.path_info,
        archive_backend=type(archive).__name__,
        archive=archive,
    )

    request.make_body_seekable()
    body = request.body
    request.body_file_raw.seek(0)

    occurrence_counts: Dict[str, int] = {}

    def record_part(
        *,
        part_index: int,
        name_bytes: bytes,
        value_bytes: bytes,
        kind: str,
        filename_bytes: Optional[bytes] = None,
        filename_text: Optional[str] = None,
        name_text: Optional[str] = None,
        name_error: Optional[Dict[str, Any]] = None,
        value_error: Optional[Dict[str, Any]] = None,
        filename_error: Optional[Dict[str, Any]] = None,
        part_media_type: Optional[str] = None,
    ) -> FieldReceipt:
        name_key = name_text or f"raw:{_sha256_hex(name_bytes)}"
        occurrence = occurrence_counts.get(name_key, 0)
        occurrence_counts[name_key] = occurrence + 1
        identity = build_field_identity(
            media_type=media_type,
            part_index=part_index,
            occurrence=occurrence,
            field_name=name_text,
            name_bytes=name_bytes,
            kind=kind,
            filename=filename_text,
            filename_bytes=filename_bytes,
        )
        display_name, clause_id, clause_title = _catalog_for_field(catalog, name_text)
        archived = archive.put(
            receipt_id=receipt.receipt_id,
            field_id=identity.field_id,
            sequence=part_index,
            data=value_bytes,
            media_type=part_media_type,
            filename=filename_text,
        )
        status = "archived_file" if kind == "file" else "ok"
        field = FieldReceipt(
            identity=identity,
            display_name=display_name,
            clause_id=clause_id,
            clause_title=clause_title,
            status=status,
            encoding=encoding,
            encoding_error=value_error or name_error or filename_error,
            archive=archived,
        )
        receipt.fields.append(field)

        if name_error is not None:
            receipt.issues.append(
                FormIssue(
                    code="FIELD_NAME_ENCODING_ERROR",
                    severity="error",
                    message=(
                        f"Field name at part {part_index} is not valid {encoding}; "
                        "its raw identity digest was retained."
                    ),
                    field_id=identity.field_id,
                    display_name=display_name,
                    clause_id=clause_id,
                    clause_title=clause_title,
                    details=name_error,
                )
            )
        if filename_error is not None:
            receipt.issues.append(
                FormIssue(
                    code="FILENAME_ENCODING_ERROR",
                    severity="error",
                    message=(
                        f"Upload filename for {identity.field_id} is not valid "
                        f"{encoding}; the raw filename digest was retained."
                    ),
                    field_id=identity.field_id,
                    field_name=name_text,
                    display_name=display_name,
                    clause_id=clause_id,
                    clause_title=clause_title,
                    details=filename_error,
                )
            )
        if value_error is not None:
            receipt.issues.append(
                FormIssue(
                    code="ENCODING_ERROR",
                    severity="error",
                    message=(
                        f"Field {identity.field_id} is not valid {encoding}; "
                        "the raw value was archived without decoding."
                    ),
                    field_id=identity.field_id,
                    field_name=name_text,
                    display_name=display_name,
                    clause_id=clause_id,
                    clause_title=clause_title,
                    details=value_error,
                )
            )
        return field

    if media_type == FORM_URLENCODED:
        part_index = 0
        for segment in re.split(rb"[&;]", body):
            if not segment:
                continue
            raw_name, separator, raw_value = segment.partition(b"=")
            name_bytes = _percent_decode(raw_name)
            value_bytes = _percent_decode(raw_value) if separator else b""
            name_text, name_error = _strict_decode(name_bytes, encoding)
            _, value_error = _strict_decode(value_bytes, encoding)
            record_part(
                part_index=part_index,
                name_bytes=name_bytes,
                value_bytes=value_bytes,
                kind="text",
                name_text=name_text,
                name_error=name_error,
                value_error=value_error,
            )
            part_index += 1

    else:
        _, parameters = parse_header(raw_content_type)
        boundary = parameters.get("boundary")
        if not boundary:
            raise FormParseError("Multipart form is missing a boundary parameter")
        part_index = 0
        for header_block, payload in _split_multipart(body, boundary):
            (
                name_text,
                name_error,
                name_bytes,
                filename_text,
                filename_error,
                filename_bytes,
            ) = _content_disposition_parts(header_block, encoding)
            headers = _parse_header_block(header_block)
            raw_disposition = headers.get("content-disposition", b"").lower()
            is_file = (
                b"filename=" in raw_disposition or b"filename*=" in raw_disposition
            )
            part_content_type_raw = headers.get("content-type", b"").decode(
                "latin-1", "replace"
            )
            part_media_type = None
            if part_content_type_raw:
                part_media_type, _ = parse_header(part_content_type_raw)

            value_error = None
            if not is_file:
                _, value_error = _strict_decode(payload, encoding)
            record_part(
                part_index=part_index,
                name_bytes=name_bytes,
                value_bytes=payload,
                kind="file" if is_file else "text",
                filename_bytes=filename_bytes if is_file else None,
                filename_text=filename_text,
                name_text=name_text,
                name_error=name_error,
                value_error=value_error,
                filename_error=filename_error if is_file else None,
                part_media_type=part_media_type,
            )
            part_index += 1

    counts_by_name: Dict[str, int] = {}
    for field in receipt.fields:
        if field.identity.field_name is not None:
            counts_by_name[field.identity.field_name] = (
                counts_by_name.get(field.identity.field_name, 0) + 1
            )
    for field in receipt.fields:
        if field.identity.field_name is not None:
            field.occurrence_count = counts_by_name[field.identity.field_name]

    for field_name, count in sorted(counts_by_name.items()):
        if count < 2:
            continue
        matching = [
            field for field in receipt.fields if field.identity.field_name == field_name
        ]
        ids = tuple(field.field_id for field in matching)
        binding = catalog.binding_for(field_name) if catalog is not None else None
        if binding is not None and binding.unique:
            receipt.issues.append(
                FormIssue(
                    code="DUPLICATE_FIELD_VALUE",
                    severity="error",
                    message=(
                        f"Field {field_name} must occur once but was received "
                        f"{count} times."
                    ),
                    field_id=ids[0],
                    field_name=field_name,
                    display_name=binding.display_name,
                    clause_id=binding.clause_id,
                    clause_title=binding.clause_title,
                    related_field_ids=ids,
                    details={"occurrence_count": count},
                )
            )
        else:
            receipt.issues.append(
                FormIssue(
                    code="DUPLICATE_FIELD_OCCURRENCES",
                    severity="info",
                    message=(
                        f"Field {field_name} has {count} ordered occurrences; "
                        "each has a stable field_id."
                    ),
                    field_id=ids[0],
                    field_name=field_name,
                    display_name=binding.display_name if binding else field_name,
                    clause_id=binding.clause_id if binding else None,
                    clause_title=binding.clause_title if binding else None,
                    related_field_ids=ids,
                    details={"occurrence_count": count},
                )
            )

    if catalog is not None:
        present_names = {
            field.identity.field_name
            for field in receipt.fields
            if field.identity.field_name
        }
        for binding in catalog.bindings.values():
            if binding.required and binding.field_name not in present_names:
                receipt.issues.append(
                    FormIssue(
                        code="REQUIRED_FIELD_MISSING",
                        severity="error",
                        message=(
                            f"Required field {binding.field_name} was not present."
                        ),
                        field_name=binding.field_name,
                        display_name=binding.display_name,
                        clause_id=binding.clause_id,
                        clause_title=binding.clause_title,
                    )
                )

        display_groups: Dict[str, List[FieldReceipt]] = {}
        for field in receipt.fields:
            if field.display_name:
                display_groups.setdefault(field.display_name, []).append(field)
        for display_name, group in sorted(display_groups.items()):
            wire_names = {field.identity.field_name for field in group}
            if len(wire_names) < 2:
                continue
            clause_ids = sorted({field.clause_id for field in group if field.clause_id})
            receipt.issues.append(
                FormIssue(
                    code="DISPLAY_NAME_SHARED",
                    severity=catalog.shared_display_severity,
                    message=(
                        "Different wire fields share one display name; route the "
                        "review by stable field_id and disclosure clause."
                    ),
                    field_id=group[0].field_id,
                    display_name=display_name,
                    clause_id=clause_ids[0] if len(clause_ids) == 1 else None,
                    clause_title=(
                        group[0].clause_title if len(clause_ids) == 1 else None
                    ),
                    related_field_ids=tuple(field.field_id for field in group),
                    details={
                        "display_name": display_name,
                        "wire_field_names": sorted(name for name in wire_names if name),
                        "clause_ids": clause_ids,
                    },
                )
            )

    return receipt


class FormReceiptMiddleware:
    """WSGI middleware serving public errors and the internal receipt view."""

    def __init__(
        self,
        app: Callable[[Mapping[str, Any], Callable[..., None]], Any],
        *,
        catalog: Optional[FormCatalog] = None,
        archive: Optional[ControlledArchive] = None,
        registry: Optional[ReceiptRegistry] = None,
        prefix: str = DEFAULT_INTERNAL_PREFIX,
        authorizer: Optional[Authorizer] = None,
        error_status: int = 422,
        logger: Optional[logging.Logger] = None,
    ) -> None:
        self.app = app
        self.catalog = catalog
        self.archive = archive or InMemoryControlledArchive()
        self.registry = registry or ReceiptRegistry()
        self.prefix = prefix.rstrip("/")
        self.authorizer = authorizer
        self.error_status = error_status
        self.logger = logger or LOGGER

    def __call__(
        self, environ: Mapping[str, Any], start_response: Callable[..., None]
    ) -> Any:
        request = Request(environ)
        try:
            route = self._internal_route(request)
            if route is not None:
                return self._handle_internal_route(request, start_response, route)
            if request.content_type in SUPPORTED_FORM_TYPES and request.method in (
                "POST",
                "PUT",
                "PATCH",
            ):
                return self._handle_form(request, start_response)
        except FormReceiptError as exc:
            return self._handle_receipt_error(exc, environ, start_response)
        except Exception as exc:
            self.logger.error(
                "form receipt WSGI entry failed with %s",
                type(exc).__name__,
            )
            response = Response(
                status=500,
                json={
                    "status": "error",
                    "errors": [
                        {
                            "code": "FORM_RECEIPT_UNAVAILABLE",
                            "severity": "error",
                            "message": "The form receipt could not be processed.",
                        }
                    ],
                },
            )
            return response(environ, start_response)
        return self.app(environ, start_response)

    def _internal_route(self, request: Request) -> Optional[Tuple[str, str]]:
        path = request.path_info or ""
        route_bases = (self.prefix + "/receipts/", self.prefix + "/")
        for base in route_bases:
            if not path.startswith(base):
                continue
            remainder = path[len(base) :]
            parts = [part for part in remainder.split("/") if part]
            if len(parts) == 1:
                return ("receipt", parts[0])
            if len(parts) == 2 and parts[1] == "clause-confirmation":
                return ("confirmation", parts[0])
            return ("unknown", remainder)
        return None

    def _authorize(self, request: Request, receipt: FormReceipt) -> bool:
        if self.authorizer is None:
            return True
        try:
            return bool(self.authorizer(request, receipt))
        except Exception:
            self.logger.warning("form receipt internal authorizer failed")
            return False

    def _json_response(
        self,
        status: int,
        payload: Mapping[str, Any],
        *,
        receipt_id: Optional[str] = None,
    ) -> Response:
        response = Response(status=status, json=dict(payload))
        response.headers["Cache-Control"] = "no-store"
        if receipt_id:
            response.headers["X-Form-Receipt-Id"] = receipt_id
        return response

    def _handle_internal_route(
        self,
        request: Request,
        start_response: Callable[..., None],
        route: Tuple[str, str],
    ) -> Any:
        kind, receipt_id = route
        environ = request.environ
        if kind == "unknown":
            response = self._json_response(
                404,
                {
                    "errors": [
                        {
                            "code": "RECEIPT_ROUTE_NOT_FOUND",
                            "message": "Unknown receipt route.",
                        }
                    ]
                },
            )
            return response(environ, start_response)

        receipt = self.registry.get(receipt_id)
        if receipt is None:
            response = self._json_response(
                404,
                {
                    "errors": [
                        {
                            "code": "RECEIPT_NOT_FOUND",
                            "message": "No form receipt exists for this id.",
                        }
                    ]
                },
            )
            return response(environ, start_response)

        if not self._authorize(request, receipt):
            response = self._json_response(
                403,
                {
                    "errors": [
                        {
                            "code": "RECEIPT_FORBIDDEN",
                            "message": "Review access is required.",
                        }
                    ]
                },
                receipt_id=receipt_id,
            )
            return response(environ, start_response)

        if kind == "receipt":
            if request.method != "GET":
                response = self._json_response(
                    405,
                    {
                        "errors": [
                            {
                                "code": "METHOD_NOT_ALLOWED",
                                "message": "Use GET for the internal receipt view.",
                            }
                        ]
                    },
                    receipt_id=receipt_id,
                )
                return response(environ, start_response)
            return receipt.internal_response()(environ, start_response)

        if request.method != "POST":
            response = self._json_response(
                405,
                {
                    "errors": [
                        {
                            "code": "METHOD_NOT_ALLOWED",
                            "message": "Use POST to confirm a clause.",
                        }
                    ]
                },
                receipt_id=receipt_id,
            )
            return response(environ, start_response)

        try:
            payload = json.loads(request.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            response = self._json_response(
                400,
                {
                    "errors": [
                        {
                            "code": "INVALID_CONFIRMATION",
                            "message": "A UTF-8 JSON object is required.",
                        }
                    ]
                },
                receipt_id=receipt_id,
            )
            return response(environ, start_response)
        if not isinstance(payload, Mapping):
            response = self._json_response(
                400,
                {
                    "errors": [
                        {
                            "code": "INVALID_CONFIRMATION",
                            "message": "Confirmation payload must be an object.",
                        }
                    ]
                },
                receipt_id=receipt_id,
            )
            return response(environ, start_response)

        confirmation = receipt.confirm_clause(
            field_id=str(payload.get("field_id", "")),
            clause_id=str(payload.get("clause_id", "")),
            reviewer=str(payload.get("reviewer", "anonymous")),
            note=(
                payload.get("note") if isinstance(payload.get("note"), str) else None
            ),
            catalog=self.catalog,
        )
        self.logger.info(
            "form receipt clause confirmed receipt_id=%s field_id=%s clause_id=%s",
            receipt.receipt_id,
            confirmation.field_id,
            confirmation.clause_id,
        )
        response = self._json_response(
            200,
            {
                "receipt_id": receipt.receipt_id,
                "confirmation": confirmation.to_dict(),
            },
            receipt_id=receipt_id,
        )
        return response(environ, start_response)

    def _handle_form(
        self, request: Request, start_response: Callable[..., None]
    ) -> Any:
        receipt = build_form_receipt(
            request,
            catalog=self.catalog,
            archive=self.archive,
        )
        self.registry.add(receipt)
        request.environ["webob.form_receipt"] = receipt
        request.environ["webob.form_receipt_id"] = receipt.receipt_id

        if receipt.has_errors:
            self.logger.warning(
                "form receipt rejected receipt_id=%s error_codes=%s clause_ids=%s",
                receipt.receipt_id,
                ",".join(issue.code for issue in receipt.error_issues),
                ",".join(
                    sorted(
                        {
                            issue.clause_id
                            for issue in receipt.error_issues
                            if issue.clause_id
                        }
                    )
                ),
            )
            response = receipt.public_response(status=self.error_status)
            return response(request.environ, start_response)

        def start_with_receipt(
            status: str,
            headers: List[Tuple[str, str]],
            exc_info: Any = None,
        ) -> Any:
            headers.append(("X-Form-Receipt-Id", receipt.receipt_id))
            return start_response(status, headers, exc_info)

        return self.app(request.environ, start_with_receipt)

    def _handle_receipt_error(
        self,
        exc: FormReceiptError,
        environ: Mapping[str, Any],
        start_response: Callable[..., None],
    ) -> Any:
        self.logger.warning("form receipt entry rejected request code=%s", exc.code)
        response = self._json_response(
            exc.status_code,
            {
                "status": "invalid",
                "errors": [
                    {
                        "code": exc.code,
                        "severity": "error",
                        "message": str(exc),
                    }
                ],
            },
        )
        return response(environ, start_response)


class FormReceiptApplication:
    """Complete WSGI entry combining receipt processing and review views."""

    def __init__(
        self,
        *,
        catalog: Optional[FormCatalog] = None,
        archive: Optional[ControlledArchive] = None,
        registry: Optional[ReceiptRegistry] = None,
        prefix: str = DEFAULT_INTERNAL_PREFIX,
        authorizer: Optional[Authorizer] = None,
        error_status: int = 422,
        success_response: Optional[Callable[[FormReceipt], Mapping[str, Any]]] = None,
    ) -> None:
        self.catalog = catalog
        self.archive = archive or InMemoryControlledArchive()
        self.registry = registry or ReceiptRegistry()
        self.middleware = FormReceiptMiddleware(
            self._success_app,
            catalog=catalog,
            archive=self.archive,
            registry=self.registry,
            prefix=prefix,
            authorizer=authorizer,
            error_status=error_status,
        )
        self.success_response = success_response or self._default_success

    @staticmethod
    def _default_success(receipt: FormReceipt) -> Dict[str, Any]:
        return {
            "ok": True,
            "receipt_id": receipt.receipt_id,
            "status": receipt.status,
            "field_count": len(receipt.fields),
            "review_count": len(receipt.review_issues),
        }

    def _success_app(
        self, environ: Mapping[str, Any], start_response: Callable[..., None]
    ) -> Any:
        receipt = environ.get("webob.form_receipt")
        if receipt is None:
            response = Response(
                status=404,
                json={
                    "errors": [
                        {"code": "NOT_A_FORM_RECEIPT_REQUEST", "message": "Not found."}
                    ]
                },
            )
            return response(environ, start_response)
        payload = self.success_response(receipt)
        response = Response(status=200, json=dict(payload))
        response.headers["X-Form-Receipt-Id"] = receipt.receipt_id
        return response(environ, start_response)

    def __call__(
        self, environ: Mapping[str, Any], start_response: Callable[..., None]
    ) -> Any:
        return self.middleware(environ, start_response)


def build_receipt_wsgi_app(**kwargs: Any) -> FormReceiptApplication:
    """Factory alias for FormReceiptApplication."""
    return FormReceiptApplication(**kwargs)
