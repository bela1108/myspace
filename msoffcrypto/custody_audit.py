import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


AUTHORIZED_ACTIONS = frozenset(("authorized_open", "authorized_reseal"))
DIGEST_TYPES = frozenset(("sha256", "synthetic"))


@dataclass
class Receipt:
    version: str
    previous_version: str | None
    next_version: str | None
    action: str
    authorization: str
    document_path: str
    review_scope: list[str]
    digest: dict[str, str]
    password_reference: str | None = None


@dataclass
class ChainBreak:
    previous_version: str | None
    expected_next_version: str | None
    reason: str
    candidates: list[Receipt] = field(default_factory=list)


@dataclass
class CustodyAuditResult:
    ok: bool
    current_sample: str | None
    receipts: list[Receipt]
    chain: list[Receipt]
    breaks: list[ChainBreak]
    errors: list[str]

    def as_text(self) -> str:
        lines = ["Offline custody audit: {}".format("passed" if self.ok else "failed")]
        if self.current_sample is not None:
            lines.append("Current sample: {}".format(self.current_sample))
        lines.append("Receipts:")
        for receipt in self.receipts:
            lines.append(
                "- {}: previous={}, next={}, action={}, scope={}".format(
                    receipt.version,
                    receipt.previous_version or "<root>",
                    receipt.next_version or "<terminal>",
                    receipt.action,
                    ",".join(receipt.review_scope),
                )
            )
        lines.append("Connected chain: {}".format(" -> ".join(receipt.version for receipt in self.chain) or "<none>"))
        if self.breaks:
            lines.append("First break: {}".format(self.breaks[0].reason))
            for chain_break in self.breaks:
                lines.append(
                    "Break after {}: expected {}".format(
                        chain_break.previous_version or "<root>", chain_break.expected_next_version or "<terminal>"
                    )
                )
                if chain_break.candidates:
                    for candidate in chain_break.candidates:
                        lines.append("  Candidate successor: {}".format(candidate.version))
                else:
                    lines.append("  Candidate successors: <none>")
        for error in self.errors:
            lines.append("Error: {}".format(error))
        return "\n".join(lines)


def load_receipts(source: str | Path) -> list[Receipt]:
    with Path(source).open("r", encoding="utf-8") as handle:
        payload = json.load(handle)

    if isinstance(payload, dict):
        raw_receipts = payload.get("receipts")
    else:
        raw_receipts = payload
    if not isinstance(raw_receipts, list) or not raw_receipts:
        raise ValueError("receipt data must contain a non-empty receipts list")

    receipts = []
    for raw_receipt in raw_receipts:
        if not isinstance(raw_receipt, dict):
            raise ValueError("each receipt must be an object")
        receipts.append(
            Receipt(
                version=_required_text(raw_receipt, "version"),
                previous_version=_optional_text(raw_receipt, "previous_version"),
                next_version=_optional_text(raw_receipt, "next_version"),
                action=_required_text(raw_receipt, "action"),
                authorization=_required_text(raw_receipt, "authorization"),
                document_path=_required_text(raw_receipt, "document_path"),
                review_scope=_required_scope(raw_receipt),
                digest=_required_digest(raw_receipt),
                password_reference=_optional_text(raw_receipt, "password_reference"),
            )
        )
    return receipts


def audit_custody_chain(
    receipts: list[Receipt], library_root: str | Path, current_sample: str | Path
) -> CustodyAuditResult:
    root = Path(library_root).resolve()
    errors: list[str] = []
    breaks: list[ChainBreak] = []
    chain: list[Receipt] = []
    receipts = [_coerce_receipt(item) for item in receipts]
    try:
        root_exists = root.is_dir()
    except OSError as exc:
        root_exists = False
        errors.append("cannot access test library: {}".format(exc))
    if not root_exists and not any("test library" in error for error in errors):
        errors.append("test library does not exist: {}".format(library_root))

    by_version: dict[str, Receipt] = {}
    predecessors: dict[str, list[Receipt]] = {}
    for receipt in receipts:
        if receipt.version in by_version:
            errors.append("duplicate receipt version: {}".format(receipt.version))
        by_version[receipt.version] = receipt
        if receipt.previous_version is not None:
            predecessors.setdefault(receipt.previous_version, []).append(receipt)

    roots = [receipt for receipt in receipts if receipt.previous_version is None]
    if len(roots) != 1:
        errors.append("expected exactly one root receipt, found {}".format(len(roots)))

    for receipt in receipts:
        if receipt.action not in AUTHORIZED_ACTIONS:
            errors.append("{}: unsupported action {}".format(receipt.version, receipt.action))
        if not receipt.authorization.strip():
            errors.append("{}: authorization is required".format(receipt.version))
        try:
            document = _resolve_library_path(root, receipt.document_path)
        except ValueError as exc:
            errors.append("{}: {}".format(receipt.version, exc))
        else:
            try:
                document_exists = document.is_file()
            except OSError as exc:
                errors.append("{}: cannot access document: {}".format(receipt.version, exc))
            else:
                if not document_exists:
                    errors.append("{}: document is not an existing test-library file".format(receipt.version))
                else:
                    _verify_digest(receipt, document, errors)
        for scope_path in receipt.review_scope:
            try:
                resolved = _resolve_library_path(root, scope_path)
            except ValueError as exc:
                errors.append("{}: review scope is invalid: {}".format(receipt.version, exc))
            else:
                try:
                    scope_exists = resolved.exists()
                except OSError as exc:
                    errors.append("{}: cannot access review scope: {}".format(receipt.version, exc))
                else:
                    if not scope_exists:
                        errors.append("{}: review scope does not exist: {}".format(receipt.version, scope_path))

    if len(roots) == 1 and not errors:
        visited: set[str] = set()
        current = roots[0]
        while current is not None:
            if current.version in visited:
                breaks.append(
                    ChainBreak(current.previous_version, current.version, "cycle detected at {}".format(current.version))
                )
                break
            visited.add(current.version)
            chain.append(current)
            expected_next = current.next_version
            if expected_next is None:
                break
            candidates = sorted(predecessors.get(current.version, []), key=lambda item: item.version)
            expected_candidate = by_version.get(expected_next)
            if expected_candidate is None:
                breaks.append(ChainBreak(current.version, expected_next, "missing successor {}".format(expected_next), candidates))
                break
            if not candidates:
                breaks.append(
                    ChainBreak(
                        current.version,
                        expected_next,
                        "missing successor {}".format(expected_next),
                        [expected_candidate],
                    )
                )
                break
            if len(candidates) > 1:
                breaks.append(
                    ChainBreak(
                        current.version,
                        expected_next,
                        "ambiguous successor after {}: {} candidates".format(current.version, len(candidates)),
                        candidates,
                    )
                )
                break
            candidate = candidates[0]
            if candidate.version != expected_next or candidate.previous_version != current.version:
                breaks.append(ChainBreak(current.version, expected_next, "successor link mismatch", [candidate]))
                break
            current = candidate

        unlinked = [receipt.version for receipt in receipts if receipt.version not in visited]
        if unlinked and not breaks:
            breaks.append(ChainBreak(chain[-1].version if chain else None, None, "unlinked receipts: {}".format(", ".join(unlinked))))

    if root_exists:
        try:
            sample = _resolve_library_path(root, current_sample)
            try:
                sample_exists = sample.is_file()
            except OSError as exc:
                errors.append("cannot access current sample: {}".format(exc))
            else:
                if not sample_exists:
                    errors.append("current sample is not an existing test-library file")
                elif chain and not breaks:
                    terminal = chain[-1]
                    terminal_path = _resolve_library_path(root, terminal.document_path)
                    if sample != terminal_path:
                        errors.append("current sample does not match terminal receipt {}".format(terminal.version))
        except ValueError as exc:
            errors.append(str(exc))

    return CustodyAuditResult(not errors and not breaks, str(current_sample), receipts, chain, breaks, errors)


def _required_text(payload: dict[str, Any], key: str) -> str:
    value = payload.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError("{} must be a non-empty string".format(key))
    return value


def _coerce_receipt(value: Receipt | dict[str, Any]) -> Receipt:
    if isinstance(value, Receipt):
        return value
    return Receipt(
        version=_required_text(value, "version"),
        previous_version=_optional_text(value, "previous_version"),
        next_version=_optional_text(value, "next_version"),
        action=_required_text(value, "action"),
        authorization=_required_text(value, "authorization"),
        document_path=_required_text(value, "document_path"),
        review_scope=_required_scope(value),
        digest=_required_digest(value),
        password_reference=_optional_text(value, "password_reference"),
    )


def _optional_text(payload: dict[str, Any], key: str) -> str | None:
    value = payload.get(key)
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ValueError("{} must be a non-empty string when present".format(key))
    return value


def _required_scope(payload: dict[str, Any]) -> list[str]:
    scope = payload.get("review_scope")
    if not isinstance(scope, list) or not scope or any(not isinstance(item, str) or not item.strip() for item in scope):
        raise ValueError("review_scope must be a non-empty list of paths")
    return scope


def _required_digest(payload: dict[str, Any]) -> dict[str, str]:
    digest = payload.get("digest")
    if not isinstance(digest, dict):
        raise ValueError("digest must be an object")
    digest_type = digest.get("type")
    value = digest.get("value")
    if digest_type not in DIGEST_TYPES or not isinstance(value, str) or not value.strip():
        raise ValueError("digest requires a supported type and non-empty value")
    normalized = value.lower()
    is_invalid_sha256 = len(normalized) != 64 or any(char not in "0123456789abcdef" for char in normalized)
    if digest_type == "sha256" and is_invalid_sha256:
        raise ValueError("sha256 digest must be 64 hexadecimal characters")
    return {"type": digest_type, "value": normalized}


def _resolve_library_path(root: Path, value: str | Path) -> Path:
    path = Path(value)
    if path.is_absolute():
        raise ValueError("absolute paths are not allowed: {}".format(value))
    try:
        resolved = (root / path).resolve()
    except OSError as exc:
        raise ValueError("path escapes the test library: {}".format(value)) from exc
    if root != resolved and root not in resolved.parents:
        raise ValueError("path escapes the test library: {}".format(value))
    return resolved


def _verify_digest(receipt: Receipt, document: Path, errors: list[str]) -> None:
    digest = receipt.digest
    if digest["type"] == "synthetic":
        return
    try:
        actual = hashlib.sha256(document.read_bytes()).hexdigest()
    except OSError as exc:
        errors.append("{}: cannot read document for digest: {}".format(receipt.version, exc))
        return
    if actual != digest["value"]:
        errors.append("{}: sha256 digest mismatch".format(receipt.version))
