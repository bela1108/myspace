"""Pre-signing transaction preview for MySpace sharing-configuration revocation.

This module is a domain layer built on top of jsonpatch. An approver can ask,
before signing, whether a revocation plan (a JSON Patch, possibly derived from
an old grant approval or from its reverse patch) would accidentally restore a
sharing eligibility that is currently disabled or already revoked.

The preview is a non-mutating transaction simulation that combines the
post-apply state from jsonpatch.JsonPatch.apply, a reorganization of every
affected JSON Pointer path into domain categories, the revocation permission
decision under the currently effective policy, and a secret-safe revocation
source object that only cites retained fields.

Every verdict carries stable reason codes and Chinese explanations. A preview
can be re-evaluated after a cross-version configuration/policy update and the
evaluation differences are reported.

The hard invariant is monotonicity of a sharing revocation: once
/sharing/status is "revoked" (or sharing was switched off), an old approval
and any reverse/inverse operation can never move the configuration back to an
active, enabled sharing state.
"""

from __future__ import annotations

import copy
import json
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Mapping

import jsonpatch
from jsonpointer import JsonPointer

SHARING_PATH = "/sharing"
SHARING_ENABLED_PATH = "/sharing/enabled"
SHARING_STATUS_PATH = "/sharing/status"
SHARING_REVISION_PATH = "/sharing/revision"
SHARING_REVOKED_AT_PATH = "/sharing/revoked_at"
SHARING_REVOCATION_REASON_PATH = "/sharing/revocation_reason"

STATUS_ACTIVE = "active"
STATUS_DISABLED = "disabled"
STATUS_REVOKED = "revoked"
SHARING_STATUSES = (STATUS_ACTIVE, STATUS_DISABLED, STATUS_REVOKED)
SHARING_MODES = ("open", "link", "invite", "closed")

CAT_ROOT = "root"
CAT_SHARING_ELIGIBILITY = "sharing_eligibility"
CAT_SHARING_CONFIG = "sharing_config"
CAT_SECRET = "secret"
CAT_POLICY = "policy"
CAT_APPROVAL = "approval"
CAT_SPACE = "space"
CAT_OTHER = "other"

REDACTED = "[REDACTED]"
NL = chr(10)

_MISSING = object()

SECRET_KEY_RE = re.compile(
    r"(secret|secrets|token|password|passwd|api[_-]?key|apikey|"
    r"credential|private[_-]?key|access[_-]?key|webhook|auth)",
    re.IGNORECASE,
)
SECRET_VALUE_RE = re.compile(
    r"(?:tok|token|secret|whsec|sk|pk|api[_-]?key|password|passwd)"
    r"[-_]?[A-Za-z0-9]{6,}|-----BEGIN [A-Z ]*PRIVATE KEY-----",
    re.IGNORECASE,
)
SECRET_SECTIONS = frozenset(
    {"secrets", "credentials", "credential", "keys", "tokens", "auth"}
)

DEFAULT_POLICY: dict[str, Any] = {
    "policy_version": "myspace-revocation-policy-v1",
    "revocation_roles": ["owner", "admin", "security_officer", "approver"],
    "revocation_permissions": ["sharing:revoke", "config:revoke"],
    "require_valid_config": True,
    "block_stale_approval_authority": True,
}

DEFAULT_RETAINED_SOURCE_FIELDS = frozenset(
    {
        "kind",
        "source_kind",
        "source_id",
        "request_id",
        "ticket_id",
        "approval_id",
        "approval_ref",
        "actor_id",
        "approver_id",
        "revoker_id",
        "decision",
        "status",
        "outcome",
        "role",
        "issued_at",
        "approved_at",
        "created_at",
        "timestamp",
        "config_version",
        "schema_version",
        "policy_version",
        "reason",
        "revocation_reason",
        "summary",
        "space_id",
        "target_paths",
        "field_refs",
        "paths",
    }
)

DEFAULT_RETAINED_REFERENCE_PATHS = frozenset(
    {
        "/config_version",
        "/schema_version",
        "/policy/policy_version",
        "/space/id",
        "/space/owner_id",
        SHARING_PATH,
        SHARING_ENABLED_PATH,
        SHARING_STATUS_PATH,
        "/sharing/mode",
        SHARING_REVISION_PATH,
        SHARING_REVOKED_AT_PATH,
        SHARING_REVOCATION_REASON_PATH,
    }
)

_RETAINED_SHARING_LEAVES = frozenset(
    {
        "enabled",
        "status",
        "mode",
        "revision",
        "revoked_at",
        "revocation_reason",
    }
)


class Code:
    """Stable reason codes emitted by the preview engine."""

    CONFIG_NOT_OBJECT = "CONFIG_NOT_OBJECT"
    MISSING_CONFIG_VERSION = "MISSING_CONFIG_VERSION"
    INVALID_CONFIG_VERSION = "INVALID_CONFIG_VERSION"
    MISSING_SPACE_ID = "MISSING_SPACE_ID"
    MISSING_OWNER = "MISSING_OWNER"
    INVALID_SHARING_BLOCK = "INVALID_SHARING_BLOCK"
    INVALID_SHARING_STATUS = "INVALID_SHARING_STATUS"
    INVALID_SHARING_MODE = "INVALID_SHARING_MODE"
    INVALID_SHARING_ENABLED = "INVALID_SHARING_ENABLED"
    SHARING_STATE_INCONSISTENT = "SHARING_STATE_INCONSISTENT"
    REVOKED_MARKER_INCOMPLETE = "REVOKED_MARKER_INCOMPLETE"
    INVALID_POLICY = "INVALID_POLICY"

    CONFIG_VALID = "CONFIG_VALID"
    CONFIG_INVALID = "CONFIG_INVALID"
    CORRECTION_APPLIED = "CORRECTION_APPLIED"
    CORRECTION_PATCH_INVALID = "CORRECTION_PATCH_INVALID"
    CORRECTION_APPLY_FAILED = "CORRECTION_APPLY_FAILED"
    CORRECTION_NOT_LAWFUL = "CORRECTION_NOT_LAWFUL"
    CORRECTION_SCOPE_VIOLATION = "CORRECTION_SCOPE_VIOLATION"
    CORRECTION_TOUCHES_SECRET = "CORRECTION_TOUCHES_SECRET"

    ACTOR_REQUIRED = "ACTOR_REQUIRED"
    PERMISSION_GRANTED = "PERMISSION_GRANTED"
    PERMISSION_DENIED = "PERMISSION_DENIED"
    POLICY_VERSION_RECHECKED = "POLICY_VERSION_RECHECKED"

    PATCH_INVALID = "PATCH_INVALID"
    PATCH_APPLY_FAILED = "PATCH_APPLY_FAILED"
    STATE_CHANGED_MIDWAY = "STATE_CHANGED_MIDWAY"
    VERSION_CONFLICT = "VERSION_CONFLICT"

    PATH_ELIGIBILITY_MAPPED = "PATH_ELIGIBILITY_MAPPED"
    PATH_SECRET_TOUCHED = "PATH_SECRET_TOUCHED"
    PATH_PRIVILEGED_TOUCHED = "PATH_PRIVILEGED_TOUCHED"
    SHARING_BLOCK_REMOVED = "SHARING_BLOCK_REMOVED"

    SOURCE_SAFE = "SOURCE_SAFE"
    SOURCE_SECRETS_REDACTED = "SOURCE_SECRETS_REDACTED"
    SOURCE_FIELDS_NOT_RETAINED = "SOURCE_FIELDS_NOT_RETAINED"
    SOURCE_VERSION_STALE = "SOURCE_VERSION_STALE"
    SOURCE_UNSAFE = "SOURCE_UNSAFE"

    RESURRECTION_DETECTED = "RESURRECTION_DETECTED"
    REVOCATION_MARKER_REVERTED = "REVOCATION_MARKER_REVERTED"
    SHARING_ALREADY_REVOKED = "SHARING_ALREADY_REVOKED"
    REVOCATION_CONVERGES = "REVOCATION_CONVERGES"
    STALE_APPROVAL_BLOCKED = "STALE_APPROVAL_BLOCKED"

    EVALUATION_VERSION = "EVALUATION_VERSION"
    PREVIEW_ALLOWED = "PREVIEW_ALLOWED"
    PREVIEW_DENIED = "PREVIEW_DENIED"
    PREVIEW_BLOCKED = "PREVIEW_BLOCKED"


class Verdict:
    ALLOWED = "allowed"
    DENIED = "denied"
    BLOCKED = "blocked"


SEVERITY_INFO = "info"
SEVERITY_WARNING = "warning"
SEVERITY_ERROR = "error"


class RevocationPreviewError(Exception):
    """Base class for revocation-preview construction errors."""


class SecretRetentionError(RevocationPreviewError):
    """Raised when a revocation source would retain a secret value."""


@dataclass
class Reason:
    """A single explained finding attached to a preview result."""

    code: str
    message: str
    severity: str = SEVERITY_ERROR
    path: str | None = None
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "code": self.code,
            "message": self.message,
            "severity": self.severity,
        }
        if self.path is not None:
            data["path"] = self.path
        if self.details:
            data["details"] = copy.deepcopy(self.details)
        return data


def _pointer_get(doc: Any, path: str, default: Any = _MISSING) -> Any:
    try:
        return JsonPointer(path).get(doc, default=default)
    except Exception:
        return default


def _version_key(value: Any) -> tuple[Any, ...]:
    if isinstance(value, bool):
        return (0, int(value))
    if isinstance(value, int):
        return (1, value)
    if isinstance(value, str):
        digits = tuple(int(part) for part in re.findall(r"[0-9]+", value))
        return (2, digits or (0,))
    return (3, str(value))


def _coerce_patch(patch: Any) -> jsonpatch.JsonPatch:
    if isinstance(patch, jsonpatch.JsonPatch):
        return patch
    if isinstance(patch, (str, bytes)):
        return jsonpatch.JsonPatch.from_string(patch)
    if patch is None:
        raise jsonpatch.InvalidJsonPatch(
            "A JSON Patch (a sequence of operations) is required"
        )
    return jsonpatch.JsonPatch(patch)


def is_secret_key(key: Any) -> bool:
    return bool(SECRET_KEY_RE.search(str(key)))


def redact_document(doc: Any) -> tuple[Any, list[str]]:
    """Return a deep copy of doc with secret-bearing values redacted."""
    secret_paths: list[str] = []

    def walk(node: Any, parts: tuple[str, ...]) -> Any:
        if isinstance(node, Mapping):
            redacted: dict[str, Any] = {}
            for key, value in node.items():
                child_parts = parts + (str(key),)
                if is_secret_key(key):
                    secret_paths.append(jsonpatch.path_join(child_parts))
                    if isinstance(value, (Mapping, list)):
                        redacted[key] = walk(value, child_parts)
                    else:
                        redacted[key] = REDACTED
                else:
                    redacted[key] = walk(value, child_parts)
            return redacted
        if isinstance(node, list):
            return [walk(item, parts + (str(index),)) for index, item in enumerate(node)]
        if isinstance(node, str) and SECRET_VALUE_RE.search(node):
            secret_paths.append(jsonpatch.path_join(parts))
            return REDACTED
        return node

    return walk(copy.deepcopy(doc), ()), sorted(set(secret_paths))


def _report_value(category: str, value: Any) -> Any:
    if category == CAT_SECRET:
        return REDACTED if value is not None else None
    if isinstance(value, (Mapping, list)):
        redacted, _ = redact_document(value)
        return redacted
    if isinstance(value, str) and SECRET_VALUE_RE.search(value):
        return REDACTED
    return value


def _redact_ops(ops: list[Mapping[str, Any]]) -> list[dict[str, Any]]:
    redacted_ops = copy.deepcopy(list(ops))
    for op in redacted_ops:
        if not isinstance(op, Mapping) or "value" not in op:
            continue
        raw_path = op.get("path")
        parts: tuple[str, ...] = ()
        if isinstance(raw_path, str):
            try:
                parts = tuple(JsonPointer(raw_path).get_parts())
            except Exception:
                parts = ()
        op["value"] = _report_value(classify_path(parts), op["value"])
    return redacted_ops


# ---------------------------------------------------------------------------
# Sharing eligibility state
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SharingState:
    """Canonical view of the sharing-eligibility fields of a config."""

    exists: bool = False
    enabled: Any = None
    status: str | None = None
    revision: Any = None
    revoked_at: Any = None
    revocation_reason: Any = None

    @property
    def is_active(self) -> bool:
        """True only when sharing is explicitly enabled and active."""
        return self.exists and self.enabled is True and self.status == STATUS_ACTIVE

    @property
    def is_revoked(self) -> bool:
        return self.status == STATUS_REVOKED

    @property
    def is_disabled(self) -> bool:
        return self.status == STATUS_DISABLED

    def to_dict(self) -> dict[str, Any]:
        return {
            "exists": self.exists,
            "enabled": self.enabled,
            "status": self.status,
            "revision": self.revision,
            "revoked_at": self.revoked_at,
            "revocation_reason": self.revocation_reason,
            "active": self.is_active,
            "revoked": self.is_revoked,
            "disabled": self.is_disabled,
        }


def read_sharing_state(doc: Any) -> SharingState:
    """Read the sharing eligibility state from a JSON configuration document."""
    if not isinstance(doc, Mapping):
        return SharingState()
    sharing = _pointer_get(doc, SHARING_PATH)
    if not isinstance(sharing, Mapping):
        return SharingState(exists=False)
    status = sharing.get("status")
    return SharingState(
        exists=True,
        enabled=sharing.get("enabled"),
        status=status if isinstance(status, str) else None,
        revision=sharing.get("revision"),
        revoked_at=sharing.get("revoked_at"),
        revocation_reason=sharing.get("revocation_reason"),
    )


# ---------------------------------------------------------------------------
# Configuration validation and lawful correction
# ---------------------------------------------------------------------------

@dataclass
class ConfigIssue:
    code: str
    message: str
    path: str | None = None
    severity: str = SEVERITY_ERROR

    def to_dict(self) -> dict[str, Any]:
        data = {"code": self.code, "message": self.message, "severity": self.severity}
        if self.path is not None:
            data["path"] = self.path
        return data


def validate_config(doc: Any) -> list[ConfigIssue]:
    """Validate the local MySpace configuration shape and state consistency.

    The rules are domain-focused: version and space identity must be present,
    sharing status/mode must use known values, and enabled must be consistent
    with status. A correction patch that removes these errors is a lawful
    correction for the revocation flow.
    """
    issues: list[ConfigIssue] = []
    if not isinstance(doc, Mapping):
        return [ConfigIssue(Code.CONFIG_NOT_OBJECT, "配置根节点必须是 JSON 对象", path="/")]

    version = doc.get("config_version")
    if version is None:
        issues.append(ConfigIssue(
            Code.MISSING_CONFIG_VERSION,
            "缺少 config_version，无法判断跨版本状态",
            path="/config_version",
        ))
    elif isinstance(version, bool) or not isinstance(version, (int, str)):
        issues.append(ConfigIssue(
            Code.INVALID_CONFIG_VERSION,
            "config_version 必须是整数或版本字符串",
            path="/config_version",
        ))
    elif isinstance(version, int) and version < 1:
        issues.append(ConfigIssue(
            Code.INVALID_CONFIG_VERSION,
            "config_version 必须从 1 开始",
            path="/config_version",
        ))

    space = doc.get("space")
    if not isinstance(space, Mapping):
        issues.append(ConfigIssue(Code.MISSING_SPACE_ID, "缺少 space 对象，无法定位空间", path="/space"))
    else:
        if not space.get("id"):
            issues.append(ConfigIssue(Code.MISSING_SPACE_ID, "space.id 缺失", path="/space/id"))
        if not space.get("owner_id"):
            issues.append(ConfigIssue(
                Code.MISSING_OWNER,
                "space.owner_id 缺失，无法核对所有者撤销权",
                path="/space/owner_id",
            ))

    sharing = doc.get("sharing")
    if sharing is not None:
        if not isinstance(sharing, Mapping):
            issues.append(ConfigIssue(Code.INVALID_SHARING_BLOCK, "/sharing 必须是对象", path=SHARING_PATH))
        else:
            status = sharing.get("status")
            mode = sharing.get("mode")
            enabled = sharing.get("enabled")
            if status is not None and (not isinstance(status, str) or status not in SHARING_STATUSES):
                issues.append(ConfigIssue(
                    Code.INVALID_SHARING_STATUS,
                    f"sharing.status={status!r} 非法，允许值：{', '.join(SHARING_STATUSES)}",
                    path=SHARING_STATUS_PATH,
                ))
            if mode is not None and (not isinstance(mode, str) or mode not in SHARING_MODES):
                issues.append(ConfigIssue(
                    Code.INVALID_SHARING_MODE,
                    f"sharing.mode={mode!r} 非法，允许值：{', '.join(SHARING_MODES)}",
                    path="/sharing/mode",
                ))
            if enabled is not None and not isinstance(enabled, bool):
                issues.append(ConfigIssue(
                    Code.INVALID_SHARING_ENABLED,
                    "sharing.enabled 必须是布尔值",
                    path=SHARING_ENABLED_PATH,
                ))
            if isinstance(enabled, bool) and isinstance(status, str) and status in SHARING_STATUSES:
                if enabled and status != STATUS_ACTIVE:
                    issues.append(ConfigIssue(
                        Code.SHARING_STATE_INCONSISTENT,
                        f"sharing.enabled=true 与 status={status} 矛盾：启用共享必须为 active",
                        path=SHARING_ENABLED_PATH,
                    ))
                if (not enabled) and status == STATUS_ACTIVE:
                    issues.append(ConfigIssue(
                        Code.SHARING_STATE_INCONSISTENT,
                        "sharing.enabled=false 与 status=active 矛盾：关闭共享不应为 active",
                        path=SHARING_STATUS_PATH,
                    ))
            if status == STATUS_REVOKED and not sharing.get("revoked_at"):
                issues.append(ConfigIssue(
                    Code.REVOKED_MARKER_INCOMPLETE,
                    "status=revoked 但缺少 revoked_at 吊销时间标记",
                    path=SHARING_REVOKED_AT_PATH,
                    severity=SEVERITY_WARNING,
                ))

    policy = doc.get("policy")
    if policy is not None and not isinstance(policy, Mapping):
        issues.append(ConfigIssue(Code.INVALID_POLICY, "/policy 必须是对象", path="/policy"))

    return issues


# ---------------------------------------------------------------------------
# Path reorganization
# ---------------------------------------------------------------------------

def classify_path(parts: tuple[str, ...]) -> str:
    """Classify a JSON Pointer path into a domain category."""
    parts = tuple(parts)
    if not parts:
        return CAT_ROOT
    head = parts[0].lower()
    leaf = parts[-1].lower()
    if head in SECRET_SECTIONS or is_secret_key(leaf) or is_secret_key(head):
        return CAT_SECRET
    if head == "sharing":
        if len(parts) >= 2 and parts[1] in ("enabled", "status"):
            return CAT_SHARING_ELIGIBILITY
        return CAT_SHARING_CONFIG
    if head == "policy":
        return CAT_POLICY
    if head == "approvals":
        return CAT_APPROVAL
    if head == "space":
        return CAT_SPACE
    return CAT_OTHER


@dataclass
class PathOpInfo:
    index: int
    op: str
    path: str
    canonical_path: str
    parts: tuple[str, ...]
    section: str
    category: str
    source_path: str | None = None
    source_canonical_path: str | None = None
    source_parts: tuple[str, ...] = field(default_factory=tuple)
    source_category: str | None = None
    value: Any = None

    def to_dict(self, redact: bool = True) -> dict[str, Any]:
        data: dict[str, Any] = {
            "index": self.index,
            "op": self.op,
            "path": self.path,
            "canonical_path": self.canonical_path,
            "parts": list(self.parts),
            "section": self.section,
            "category": self.category,
        }
        if self.source_path is not None:
            data["from"] = self.source_path
            data["source_canonical_path"] = self.source_canonical_path
            data["source_parts"] = list(self.source_parts)
            data["source_category"] = self.source_category
        if self.op in ("add", "replace", "test"):
            data["value"] = _report_value(self.category, self.value) if redact else self.value
        return data


@dataclass
class PathTarget:
    path: str
    parts: tuple[str, ...]
    category: str
    op_indices: list[int] = field(default_factory=list)
    effects: list[str] = field(default_factory=list)
    net_effect: str = "test"

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "parts": list(self.parts),
            "category": self.category,
            "op_indices": list(self.op_indices),
            "effects": list(self.effects),
            "net_effect": self.net_effect,
        }


@dataclass
class PathReorganization:
    """Structured, reordered view of every path touched by a patch."""

    ops: list[PathOpInfo]
    targets: list[PathTarget]
    target_map: dict[str, PathTarget]
    sections: dict[str, int]

    @property
    def eligibility_paths(self) -> list[str]:
        return sorted(t.path for t in self.targets if t.category == CAT_SHARING_ELIGIBILITY)

    @property
    def secret_paths(self) -> list[str]:
        return sorted(t.path for t in self.targets if t.category == CAT_SECRET)

    @property
    def privileged_paths(self) -> list[str]:
        return sorted(
            t.path for t in self.targets if t.category in (CAT_POLICY, CAT_APPROVAL)
        )

    @property
    def enabling_writes(self) -> list[PathOpInfo]:
        return [
            op_info
            for op_info in self.ops
            if op_info.category == CAT_SHARING_ELIGIBILITY
            and op_info.op in ("add", "replace")
            and _is_enabling_value(op_info)
        ]

    def to_dict(self, redact: bool = True) -> dict[str, Any]:
        return {
            "operation_count": len(self.ops),
            "sections": dict(self.sections),
            "targets": [target.to_dict() for target in self.targets],
            "ops": [op_info.to_dict(redact=redact) for op_info in self.ops],
            "eligibility_paths": self.eligibility_paths,
            "secret_paths": self.secret_paths,
            "privileged_paths": self.privileged_paths,
            "enabling_write_indices": [op_info.index for op_info in self.enabling_writes],
        }


def _is_enabling_value(op_info: PathOpInfo) -> bool:
    leaf = op_info.parts[-1] if op_info.parts else ""
    if leaf == "enabled":
        return op_info.value is True
    if leaf == "status":
        return op_info.value == STATUS_ACTIVE
    return False


def _parse_pointer_parts(raw_path: Any) -> tuple[str, ...]:
    if not isinstance(raw_path, str):
        return ()
    try:
        return tuple(JsonPointer(raw_path).get_parts())
    except Exception:
        return ()


def reorganize_paths(patch: Any) -> PathReorganization:
    """Parse a JSON Patch and reorganize its operations by affected path.

    Operation order is preserved while every target path is grouped with the
    operations that touch it and the folded net effect. Paths are classified
    into domain categories so the preview can highlight eligibility, secret
    and governance-path effects.
    """
    patch_obj = _coerce_patch(patch)
    raw_ops = list(patch_obj)

    op_infos: list[PathOpInfo] = []
    target_map: dict[str, PathTarget] = {}
    target_order: list[str] = []
    section_counter: Counter[str] = Counter()

    def touch(
        path: str,
        parts: tuple[str, ...],
        category: str,
        index: int,
        effect: str,
    ) -> PathTarget:
        target = target_map.get(path)
        if target is None:
            target = PathTarget(path=path, parts=parts, category=category)
            target_map[path] = target
            target_order.append(path)
        target.op_indices.append(index)
        target.effects.append(effect)
        target.net_effect = effect
        return target

    for index, raw_op in enumerate(raw_ops):
        if not isinstance(raw_op, Mapping):
            continue
        op_name = str(raw_op.get("op", ""))
        raw_path = raw_op.get("path", "")
        parts = _parse_pointer_parts(raw_path)
        canonical_path = jsonpatch.path_join(parts) if parts else str(raw_path)
        category = classify_path(parts)
        section = parts[0] if parts else CAT_ROOT
        section_counter[section] += 1

        source_path = raw_op.get("from")
        source_parts = _parse_pointer_parts(source_path)
        source_canonical = jsonpatch.path_join(source_parts) if source_parts else None
        source_category = classify_path(source_parts) if source_parts else None

        op_info = PathOpInfo(
            index=index,
            op=op_name,
            path=str(raw_path),
            canonical_path=canonical_path,
            parts=parts,
            section=section,
            category=category,
            source_path=str(source_path) if source_path is not None else None,
            source_canonical_path=source_canonical,
            source_parts=source_parts,
            source_category=source_category,
            value=raw_op.get("value"),
        )
        op_infos.append(op_info)

        if op_name == "test":
            touch(canonical_path, parts, category, index, "test")
        elif op_name in ("add", "replace"):
            touch(canonical_path, parts, category, index, op_name)
        elif op_name == "remove":
            touch(canonical_path, parts, category, index, "remove")
        elif op_name == "move":
            touch(canonical_path, parts, category, index, "move-target")
            if source_canonical is not None:
                touch(
                    source_canonical,
                    source_parts,
                    source_category or CAT_OTHER,
                    index,
                    "remove-by-move",
                )
        elif op_name == "copy":
            touch(canonical_path, parts, category, index, "copy-target")
        else:
            touch(canonical_path, parts, category, index, op_name or "unknown")

    targets = [target_map[path] for path in target_order]
    return PathReorganization(
        ops=op_infos,
        targets=targets,
        target_map=target_map,
        sections=dict(section_counter),
    )


# ---------------------------------------------------------------------------
# Secret-safe revocation source object
# ---------------------------------------------------------------------------

@dataclass
class RevocationSource:
    """A retained-field-only, secret-free provenance object for a revocation."""

    kind: str
    payload: dict[str, Any]
    field_refs: list[str]
    redacted_fields: list[str]
    dropped_fields: list[str]
    allowed_fields: tuple[str, ...]

    def assert_safe(self) -> None:
        """Raise SecretRetentionError if any secret leaked into the object."""
        for key in self.payload:
            if is_secret_key(key):
                raise SecretRetentionError(f"撤销源对象保留了机密字段: {key}")
        for value in self.payload.values():
            if isinstance(value, str) and SECRET_VALUE_RE.search(value):
                raise SecretRetentionError("撤销源对象保留了疑似机密值")

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "kind": self.kind,
            "field_refs": list(self.field_refs),
            "redacted_fields": list(self.redacted_fields),
            "dropped_fields": list(self.dropped_fields),
            "retained_fields": list(self.allowed_fields),
        }
        data.update(copy.deepcopy(self.payload))
        return data


def _is_retained_reference(
    canonical_path: str, reference_paths: frozenset[str]
) -> bool:
    if canonical_path in reference_paths:
        return True
    parts = _parse_pointer_parts(canonical_path)
    return len(parts) == 2 and parts[0] == "sharing" and parts[1] in _RETAINED_SHARING_LEAVES


def build_revocation_source(
    source: Mapping[str, Any],
    *,
    retained_fields: frozenset[str] | tuple[str, ...] | set[str] = DEFAULT_RETAINED_SOURCE_FIELDS,
    reference_paths: frozenset[str] | tuple[str, ...] | set[str] = DEFAULT_RETAINED_REFERENCE_PATHS,
    kind: str | None = None,
) -> RevocationSource:
    """Project an approval/request object into a safe revocation source.

    Only whitelisted scalar metadata fields are retained. Secret-bearing keys
    and secret-shaped values are excluded and reported in redacted_fields;
    non-retained fields are reported in dropped_fields. Path references from
    target_paths/field_refs and from any embedded patch are kept only when
    they point at retained domain fields.
    """
    if isinstance(source, RevocationSource):
        return source
    if not isinstance(source, Mapping):
        raise RevocationPreviewError("撤销源对象必须是 JSON 对象（Mapping）")

    allowed = frozenset(retained_fields)
    allowed_refs = frozenset(reference_paths)
    redacted_fields: list[str] = []
    dropped_fields: list[str] = []
    payload: dict[str, Any] = {}

    for key, value in source.items():
        key_text = str(key)
        label = "/" + key_text
        if is_secret_key(key_text):
            redacted_fields.append(label)
            continue
        if key_text not in allowed:
            dropped_fields.append(label)
            continue
        if key_text in ("target_paths", "field_refs", "paths"):
            continue
        if isinstance(value, (Mapping, list)):
            dropped_fields.append(label)
            continue
        if isinstance(value, str) and SECRET_VALUE_RE.search(value):
            redacted_fields.append(label)
            continue
        payload[key_text] = value

    if not payload.get("actor_id") and not payload.get("approver_id") and not payload.get("revoker_id"):
        for identity_key in ("actor", "approver", "revoker"):
            identity = source.get(identity_key)
            if isinstance(identity, Mapping):
                identity_id = identity.get("id") or identity.get("user_id") or identity.get("actor_id")
                if identity_id:
                    payload["actor_id"] = identity_id
                    break

    if not payload.get("actor_id"):
        for identity_key in ("approver_id", "revoker_id"):
            if payload.get(identity_key):
                payload["actor_id"] = payload[identity_key]
                break

    raw_refs: list[str] = []
    for ref_key in ("target_paths", "field_refs", "paths"):
        ref_value = source.get(ref_key)
        if isinstance(ref_value, list):
            raw_refs.extend(str(item) for item in ref_value)
        elif isinstance(ref_value, str):
            raw_refs.append(ref_value)

    embedded_patch = source.get("patch")
    if isinstance(embedded_patch, (list, jsonpatch.JsonPatch)):
        try:
            for op_info in reorganize_paths(embedded_patch).ops:
                raw_refs.append(op_info.canonical_path)
        except jsonpatch.JsonPatchException:
            pass

    field_refs: list[str] = []
    for raw_ref in raw_refs:
        normalized = raw_ref if raw_ref.startswith("/") else "/" + raw_ref.lstrip("/")
        parts = _parse_pointer_parts(normalized)
        canonical = jsonpatch.path_join(parts) if parts else normalized
        ref_parts = _parse_pointer_parts(canonical)
        category = classify_path(ref_parts)
        if category == CAT_SECRET or any(is_secret_key(part) for part in ref_parts):
            redacted_fields.append(canonical)
            continue
        if not _is_retained_reference(canonical, allowed_refs):
            dropped_fields.append(canonical)
            continue
        if canonical not in field_refs:
            field_refs.append(canonical)

    source_kind = kind or payload.get("kind")
    if not isinstance(source_kind, str) or not source_kind:
        source_kind = "approval" if payload.get("approval_id") else "revocation_source"
    payload["kind"] = source_kind

    return RevocationSource(
        kind=source_kind,
        payload=payload,
        field_refs=sorted(field_refs),
        redacted_fields=sorted(set(redacted_fields)),
        dropped_fields=sorted(set(dropped_fields)),
        allowed_fields=tuple(sorted(allowed)),
    )


# ---------------------------------------------------------------------------
# Current-policy revocation permission check
# ---------------------------------------------------------------------------

@dataclass
class Actor:
    id: str | None = None
    roles: tuple[str, ...] = ()
    permissions: tuple[str, ...] = ()

    @classmethod
    def from_value(cls, value: Any) -> "Actor":
        if value is None:
            return cls()
        if isinstance(value, str):
            return cls(id=value)
        if isinstance(value, Mapping):
            actor_id = value.get("id") or value.get("actor_id") or value.get("user_id")
            roles = value.get("roles") or []
            permissions = value.get("permissions") or value.get("perms") or []
            return cls(
                id=str(actor_id) if actor_id is not None else None,
                roles=tuple(str(role) for role in roles),
                permissions=tuple(str(perm) for perm in permissions),
            )
        raise RevocationPreviewError("actor 必须是用户 ID 字符串或包含 id/roles 的对象")


@dataclass
class PolicyDecision:
    allowed: bool
    actor_id: str | None
    policy_version: str | None
    required_roles: list[str]
    matched_roles: list[str]
    matched_permissions: list[str]
    reasons: list[Reason]

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "actor_id": self.actor_id,
            "policy_version": self.policy_version,
            "required_roles": list(self.required_roles),
            "matched_roles": list(self.matched_roles),
            "matched_permissions": list(self.matched_permissions),
            "reasons": [reason.to_dict() for reason in self.reasons],
        }


def resolve_policy(
    document: Any, override: Mapping[str, Any] | None = None
) -> dict[str, Any]:
    """Resolve the current policy: defaults <- document policy <- override."""
    policy = copy.deepcopy(DEFAULT_POLICY)
    if isinstance(document, Mapping) and isinstance(document.get("policy"), Mapping):
        policy.update(copy.deepcopy(document["policy"]))
    if isinstance(override, Mapping):
        policy.update(copy.deepcopy(override))
    policy["revocation_roles"] = [str(role) for role in policy.get("revocation_roles", [])]
    policy["revocation_permissions"] = [
        str(perm) for perm in policy.get("revocation_permissions", [])
    ]
    policy["policy_version"] = str(policy.get("policy_version") or "unknown")
    return policy


def check_revocation_permission(
    document: Any,
    actor: Any,
    policy: Mapping[str, Any] | None = None,
) -> PolicyDecision:
    """Check revocation authority against the policy effective in document.

    The policy embedded in an old approval/source is never used here; the check
    always runs against the current document policy (or an explicit current
    policy override).
    """
    resolved = resolve_policy(document, policy)
    actor_obj = Actor.from_value(actor)
    reasons: list[Reason] = []

    if not actor_obj.id:
        reasons.append(Reason(
            Code.ACTOR_REQUIRED,
            "缺少撤销操作人身份（actor.id），无法执行现行撤销权限检查。",
            severity=SEVERITY_ERROR,
            path="/actor",
        ))
        return PolicyDecision(
            allowed=False,
            actor_id=None,
            policy_version=resolved["policy_version"],
            required_roles=list(resolved["revocation_roles"]),
            matched_roles=[],
            matched_permissions=[],
            reasons=reasons,
        )

    role_set = set(actor_obj.roles)
    permission_set = set(actor_obj.permissions)
    matched_roles = sorted(role_set & set(resolved["revocation_roles"]))
    matched_permissions = sorted(permission_set & set(resolved["revocation_permissions"]))

    owner_id = None
    if isinstance(document, Mapping):
        space = document.get("space")
        if isinstance(space, Mapping):
            owner_id = space.get("owner_id")
    if (
        owner_id is not None
        and str(owner_id) == actor_obj.id
        and "owner" in resolved["revocation_roles"]
        and "owner" not in matched_roles
    ):
        matched_roles.append("owner")
        matched_roles.sort()

    allowed = bool(matched_roles or matched_permissions)
    if allowed:
        authority = []
        if matched_roles:
            authority.append("角色 " + "、".join(matched_roles))
        if matched_permissions:
            authority.append("权限 " + "、".join(matched_permissions))
        reasons.append(Reason(
            Code.PERMISSION_GRANTED,
            f"操作人 {actor_obj.id} 凭 {'、'.join(authority)} "
            f"通过现行策略 {resolved['policy_version']} 的撤销权限检查。",
            severity=SEVERITY_INFO,
        ))
    else:
        reasons.append(Reason(
            Code.PERMISSION_DENIED,
            f"操作人 {actor_obj.id} 的角色 {sorted(role_set) or '（无）'}、"
            f"权限 {sorted(permission_set) or '（无）'} 均不满足现行策略 "
            f"{resolved['policy_version']} 要求的撤销角色 "
            f"{resolved['revocation_roles']} 或撤销权限 "
            f"{resolved['revocation_permissions']}。",
            severity=SEVERITY_ERROR,
            path="/actor",
        ))

    return PolicyDecision(
        allowed=allowed,
        actor_id=actor_obj.id,
        policy_version=resolved["policy_version"],
        required_roles=list(resolved["revocation_roles"]),
        matched_roles=matched_roles,
        matched_permissions=matched_permissions,
        reasons=reasons,
    )


# ---------------------------------------------------------------------------
# Safety analysis
# ---------------------------------------------------------------------------

def analyze_eligibility_safety(
    before: SharingState,
    after: SharingState,
) -> list[Reason]:
    """Detect whether a planned patch resurrects or reverses a revocation."""
    findings: list[Reason] = []

    if not before.is_active and after.is_active:
        findings.append(Reason(
            Code.RESURRECTION_DETECTED,
            f"apply 后共享资格被意外恢复：变更前 status={before.status or '缺失'}、"
            f"enabled={before.enabled}（非 active），变更后 status=active、enabled=true。"
            "撤销计划不得重新启用已禁用或已吊销的共享资格。",
            severity=SEVERITY_ERROR,
            path=SHARING_ENABLED_PATH,
            details={"before": before.to_dict(), "after": after.to_dict()},
        ))

    if before.is_revoked and not after.is_revoked:
        findings.append(Reason(
            Code.REVOCATION_MARKER_REVERTED,
            f"共享权已于 revision={before.revision} 被吊销（{SHARING_STATUS_PATH}=revoked），"
            f"补丁却将吊销终态改为 {after.status or '缺失'}；吊销是单向终态，"
            "旧批准与反向操作无法把共享权放回。",
            severity=SEVERITY_ERROR,
            path=SHARING_STATUS_PATH,
            details={"before": before.to_dict(), "after": after.to_dict()},
        ))

    if before.exists and not after.exists:
        findings.append(Reason(
            Code.SHARING_BLOCK_REMOVED,
            "补丁移除了整个 /sharing 配置块：共享资格虽未被重新启用，"
            "但吊销标记与审计字段一并消失，请确认这是否为预期的撤销方式。",
            severity=SEVERITY_WARNING,
            path=SHARING_PATH,
        ))

    return findings


def _correction_scope_reasons(reorganization: PathReorganization) -> list[Reason]:
    reasons: list[Reason] = []
    for target in reorganization.targets:
        if target.category in (CAT_POLICY, CAT_APPROVAL):
            reasons.append(Reason(
                Code.CORRECTION_SCOPE_VIOLATION,
                f"合法更正只能修复本地配置字段，不能改写 {target.category} 路径 "
                f"{target.path}（现行策略与批准记录须由独立授权流程变更）；"
                "该补丁不构成合法更正。",
                severity=SEVERITY_ERROR,
                path=target.path,
                details={"category": target.category},
            ))
        elif target.category == CAT_SECRET:
            reasons.append(Reason(
                Code.CORRECTION_TOUCHES_SECRET,
                f"更正补丁触及机密路径 {target.path}，预览报告将脱敏展示。",
                severity=SEVERITY_WARNING,
                path=target.path,
            ))
    return reasons


# ---------------------------------------------------------------------------
# Preview result and report
# ---------------------------------------------------------------------------

_VERDICT_LABELS = {
    Verdict.ALLOWED: "允许撤销（ALLOWED）",
    Verdict.DENIED: "不予撤销（DENIED）",
    Verdict.BLOCKED: "阻断签字（BLOCKED）",
}

_SEVERITY_LABELS = {
    SEVERITY_ERROR: "[阻断]",
    SEVERITY_WARNING: "[警告]",
    SEVERITY_INFO: "[信息]",
}


@dataclass
class PreviewResult:
    """The full JSON-serializable outcome of a revocation transaction preview."""

    verdict: str
    reasons: list[Reason]
    document_version: Any
    policy_version: str | None
    actor_id: str | None
    patch_operations: list[dict[str, Any]] | None
    correction: dict[str, Any]
    path_report: dict[str, Any]
    permission: dict[str, Any]
    safety: dict[str, Any]
    source: dict[str, Any] | None
    before_state: dict[str, Any]
    after_state: dict[str, Any] | None
    corrected_document: Any = None
    post_document: Any = None
    apply_error: str | None = None

    @property
    def ok(self) -> bool:
        return self.verdict == Verdict.ALLOWED

    @property
    def reason_codes(self) -> list[str]:
        return [reason.code for reason in self.reasons]

    def has_code(self, code: str) -> bool:
        return code in self.reason_codes

    def to_dict(self, redact: bool = True) -> dict[str, Any]:
        post_document = self.post_document
        corrected_document = self.corrected_document
        patch_operations = self.patch_operations
        if redact:
            if post_document is not None:
                post_document, _ = redact_document(post_document)
            if corrected_document is not None:
                corrected_document, _ = redact_document(corrected_document)
            if patch_operations is not None:
                patch_operations = _redact_ops(patch_operations)
        return {
            "verdict": self.verdict,
            "ok": self.ok,
            "document_version": self.document_version,
            "policy_version": self.policy_version,
            "actor_id": self.actor_id,
            "reasons": [reason.to_dict() for reason in self.reasons],
            "correction": self.correction,
            "path_report": self.path_report,
            "permission": self.permission,
            "safety": self.safety,
            "source": self.source,
            "before_state": self.before_state,
            "after_state": self.after_state,
            "corrected_document": corrected_document,
            "post_document": post_document,
            "patch": patch_operations,
            "apply_error": self.apply_error,
        }

    def to_json(self, indent: int = 2, redact: bool = True) -> str:
        return json.dumps(
            self.to_dict(redact=redact),
            ensure_ascii=False,
            indent=indent,
            default=str,
        )

    def report_text(self) -> str:
        return render_preview_report(self)


def render_preview_report(result: PreviewResult) -> str:
    """Render the approver-facing Chinese sign-off report."""
    lines: list[str] = []
    lines.append("===== MySpace 撤销配置事务预览（签字前核对）=====")
    lines.append("结论：" + _VERDICT_LABELS.get(result.verdict, result.verdict))
    lines.append(
        f"配置版本 config_version={result.document_version}；"
        f"现行策略 policy_version={result.policy_version}；"
        f"操作人={result.actor_id or '（未提供）'}"
    )
    lines.append("")
    lines.append("--- 原因说明（跨版本重评时以最新一次为准）---")
    for reason in result.reasons:
        tag = _SEVERITY_LABELS.get(reason.severity, "[信息]")
        location = f" @ {reason.path}" if reason.path else ""
        lines.append(f"{tag} {reason.code}{location}: {reason.message}")

    permission = result.permission or {}
    lines.append("")
    lines.append("--- 现行撤销权限检查 ---")
    lines.append(
        f"allowed={permission.get('allowed')}；"
        f"匹配角色={permission.get('matched_roles')}；"
        f"匹配权限={permission.get('matched_permissions')}；"
        f"策略要求角色={permission.get('required_roles')}"
    )

    path_report = result.path_report or {}
    lines.append("")
    lines.append("--- 重组路径 ---")
    lines.append(
        f"操作数={path_report.get('operation_count')}；"
        f"分区={path_report.get('sections')}"
    )
    lines.append(f"共享资格路径={path_report.get('eligibility_paths')}")
    lines.append(f"机密路径（已脱敏）={path_report.get('secret_paths')}")
    lines.append(f"治理路径={path_report.get('privileged_paths')}")

    lines.append("")
    lines.append("--- apply 后共享资格状态 ---")
    before = result.before_state or {}
    after = result.after_state or {}
    lines.append(
        f"变更前: status={before.get('status')} enabled={before.get('enabled')} "
        f"revision={before.get('revision')} active={before.get('active')}"
    )
    if after:
        lines.append(
            f"变更后: status={after.get('status')} enabled={after.get('enabled')} "
            f"revision={after.get('revision')} active={after.get('active')} "
            f"revoked={after.get('revoked')}"
        )
    else:
        lines.append(f"变更后: 补丁 apply 失败，无后状态（{result.apply_error}）")

    source = result.source
    if source:
        lines.append("")
        lines.append("--- 撤销源对象（仅援引受保留字段，不含机密值）---")
        lines.append(
            f"kind={source.get('kind')} approval_id={source.get('approval_id')} "
            f"actor_id={source.get('actor_id')} config_version={source.get('config_version')} "
            f"policy_version={source.get('policy_version')}"
        )
        lines.append(f"引用字段路径={source.get('field_refs')}")
        lines.append(f"已脱敏/剔除机密字段={source.get('redacted_fields')}")
        lines.append(f"未保留字段={source.get('dropped_fields')}")

    correction = result.correction or {}
    if correction.get("attempted"):
        lines.append("")
        lines.append("--- 本地配置合法更正阶段 ---")
        lines.append(
            f"更正已应用={correction.get('applied')}；"
            f"更正前问题数={len(correction.get('issues_before', []))}；"
            f"更正后问题数={len(correction.get('issues_after', []))}；"
            f"范围问题数={len(correction.get('scope_reasons', []))}"
        )

    lines.append("")
    lines.append(
        "提示：配置或策略跨版本更新后，可对同一撤销计划重新 evaluate 重评，"
        "并通过 compare_evaluations 查看结论与原因变化。"
    )
    return NL.join(lines)


def compare_evaluations(
    previous: PreviewResult,
    current: PreviewResult,
) -> list[dict[str, Any]]:
    """Compare two re-evaluations of the same plan across document versions."""
    changes: list[dict[str, Any]] = []
    if previous.verdict != current.verdict:
        changes.append({
            "code": "VERDICT_CHANGED",
            "message": f"预览结论由 {previous.verdict} 变为 {current.verdict}",
            "from": previous.verdict,
            "to": current.verdict,
        })
    if previous.document_version != current.document_version:
        changes.append({
            "code": "CONFIG_VERSION_ADVANCED",
            "message": f"配置版本由 {previous.document_version} 更新为 {current.document_version}",
            "from": previous.document_version,
            "to": current.document_version,
        })
    if previous.policy_version != current.policy_version:
        changes.append({
            "code": "POLICY_VERSION_CHANGED",
            "message": f"现行策略版本由 {previous.policy_version} 更新为 {current.policy_version}",
            "from": previous.policy_version,
            "to": current.policy_version,
        })
    prev_before = previous.before_state or {}
    cur_before = current.before_state or {}
    if (
        prev_before.get("status") != cur_before.get("status")
        or prev_before.get("enabled") != cur_before.get("enabled")
    ):
        changes.append({
            "code": "SHARING_STATE_CHANGED",
            "message": "重评时当前共享资格状态已变化"
            f"（status {prev_before.get('status')} -> {cur_before.get('status')}，"
            f"enabled {prev_before.get('enabled')} -> {cur_before.get('enabled')}）",
            "from": {"status": prev_before.get("status"), "enabled": prev_before.get("enabled")},
            "to": {"status": cur_before.get("status"), "enabled": cur_before.get("enabled")},
        })
    prev_codes = {reason.code for reason in previous.reasons}
    cur_codes = {reason.code for reason in current.reasons}
    added = sorted(cur_codes - prev_codes)
    removed = sorted(prev_codes - cur_codes)
    if added:
        changes.append({
            "code": "REASONS_ADDED",
            "message": f"重评新增原因码：{added}",
            "codes": added,
        })
    if removed:
        changes.append({
            "code": "REASONS_REMOVED",
            "message": f"重评不再出现的原因码：{removed}",
            "codes": removed,
        })
    return changes


# ---------------------------------------------------------------------------
# Preview engine
# ---------------------------------------------------------------------------

_VERDICT_HEADLINE = {
    Verdict.ALLOWED: "事务预览通过：撤销计划在现行策略与当前状态下不会恢复已禁用/已吊销的共享资格，审批员可签字执行。",
    Verdict.DENIED: "事务预览不予通过：存在策略/权限/配置/补丁层面的阻断项，请按原因更正后重新预览。",
    Verdict.BLOCKED: (
        "事务预览阻断：撤销计划会意外恢复共享资格或回退吊销终态，禁止签字；"
        "旧批准与反向操作不能将已吊销的共享权放回。"
    ),
}


class RevocationPreview:
    """Reusable transaction preview for one revocation plan.

    Build the plan once (patch, actor, optional safe source and correction
    patch), then call evaluate against successive document versions to
    re-evaluate after cross-version updates.
    """

    def __init__(
        self,
        patch: Any,
        *,
        actor: Any = None,
        source: Any = None,
        correction_patch: Any = None,
        policy: Mapping[str, Any] | None = None,
        expected_config_version: Any = None,
        retained_fields: frozenset[str] | tuple[str, ...] | set[str] = DEFAULT_RETAINED_SOURCE_FIELDS,
        reference_paths: frozenset[str] | tuple[str, ...] | set[str] = DEFAULT_RETAINED_REFERENCE_PATHS,
    ) -> None:
        self.patch = patch
        self.actor = actor
        self.source = source
        self.correction_patch = correction_patch
        self.policy = policy
        self.expected_config_version = expected_config_version
        self.retained_fields = tuple(retained_fields)
        self.reference_paths = frozenset(reference_paths)

    def evaluate(
        self,
        document: Mapping[str, Any],
        *,
        actor: Any = None,
        policy: Mapping[str, Any] | None = None,
    ) -> PreviewResult:
        """Evaluate this plan against document without mutating it."""
        return _evaluate_preview(
            self,
            document,
            actor if actor is not None else self.actor,
            policy if policy is not None else self.policy,
        )


def preview_revocation(
    document: Mapping[str, Any],
    patch: Any,
    *,
    actor: Any = None,
    source: Any = None,
    correction_patch: Any = None,
    policy: Mapping[str, Any] | None = None,
    expected_config_version: Any = None,
    retained_fields: frozenset[str] | tuple[str, ...] | set[str] = DEFAULT_RETAINED_SOURCE_FIELDS,
    reference_paths: frozenset[str] | tuple[str, ...] | set[str] = DEFAULT_RETAINED_REFERENCE_PATHS,
) -> PreviewResult:
    """Run a one-shot revocation transaction preview."""
    plan = RevocationPreview(
        patch,
        actor=actor,
        source=source,
        correction_patch=correction_patch,
        policy=policy,
        expected_config_version=expected_config_version,
        retained_fields=retained_fields,
        reference_paths=reference_paths,
    )
    return plan.evaluate(document)


def _empty_path_report() -> dict[str, Any]:
    return PathReorganization(ops=[], targets=[], target_map={}, sections={}).to_dict()


def _evaluate_preview(
    plan: RevocationPreview,
    document: Any,
    actor: Any,
    policy_override: Mapping[str, Any] | None,
) -> PreviewResult:
    reasons: list[Reason] = []

    if not isinstance(document, Mapping):
        reasons.append(Reason(
            Code.CONFIG_NOT_OBJECT,
            "待预览的本地配置必须是 JSON 对象。",
            severity=SEVERITY_ERROR,
            path="/",
        ))
        return PreviewResult(
            verdict=Verdict.DENIED,
            reasons=reasons,
            document_version=None,
            policy_version=None,
            actor_id=None,
            patch_operations=None,
            correction={"attempted": plan.correction_patch is not None, "applied": False},
            path_report=_empty_path_report(),
            permission={"allowed": False, "reasons": [r.to_dict() for r in reasons]},
            safety={"findings": [], "transition": None},
            source=None,
            before_state=SharingState().to_dict(),
            after_state=None,
        )

    doc = copy.deepcopy(document)
    document_version = doc.get("config_version")

    if plan.expected_config_version is not None and document_version != plan.expected_config_version:
        reasons.append(Reason(
            Code.VERSION_CONFLICT,
            f"预览基准配置版本为 {plan.expected_config_version}，当前文档版本为 "
            f"{document_version}；文档可能已在预览与签字之间更新（例如共享权中途被吊销）。"
            "请基于最新版本重新预览。",
            severity=SEVERITY_ERROR,
            path="/config_version",
            details={
                "expected": plan.expected_config_version,
                "current": document_version,
            },
        ))

    # Stage 1: build the secret-safe revocation source object.
    source_dict: dict[str, Any] | None = None
    source_obj: RevocationSource | None = None
    if plan.source is not None:
        try:
            if isinstance(plan.source, RevocationSource):
                source_obj = plan.source
            else:
                source_obj = build_revocation_source(
                    plan.source,
                    retained_fields=plan.retained_fields,
                    reference_paths=plan.reference_paths,
                )
            source_obj.assert_safe()
            source_dict = source_obj.to_dict()
            if source_obj.redacted_fields:
                shown = "、".join(source_obj.redacted_fields[:8])
                suffix = " 等" if len(source_obj.redacted_fields) > 8 else ""
                reasons.append(Reason(
                    Code.SOURCE_SECRETS_REDACTED,
                    "撤销源对象只援引受保留字段；以下机密/非保留内容未进入源对象或已脱敏："
                    f"{shown}{suffix}",
                    severity=SEVERITY_INFO,
                    details={"fields": list(source_obj.redacted_fields)},
                ))
            if source_obj.dropped_fields:
                shown = "、".join(source_obj.dropped_fields[:8])
                suffix = " 等" if len(source_obj.dropped_fields) > 8 else ""
                reasons.append(Reason(
                    Code.SOURCE_FIELDS_NOT_RETAINED,
                    "撤销源对象仅保留受保留字段引用，已排除：" + shown + suffix,
                    severity=SEVERITY_INFO,
                    details={"fields": list(source_obj.dropped_fields)},
                ))
            reasons.append(Reason(
                Code.SOURCE_SAFE,
                f"撤销源对象构造完成，引用 {len(source_obj.field_refs)} 个受保留路径，"
                "且不保留任何机密值。",
                severity=SEVERITY_INFO,
            ))
            source_version = source_obj.payload.get("config_version")
            if (
                source_version is not None
                and document_version is not None
                and _version_key(source_version) < _version_key(document_version)
            ):
                reasons.append(Reason(
                    Code.SOURCE_VERSION_STALE,
                    f"撤销源/旧批准对应配置版本 v{source_version}，当前为 v{document_version}；"
                    "旧批准仅作来源援引，不能覆盖现行状态或重新授权共享。",
                    severity=SEVERITY_WARNING,
                    path="/config_version",
                    details={
                        "source_config_version": source_version,
                        "current_config_version": document_version,
                    },
                ))
        except RevocationPreviewError as exc:
            reasons.append(Reason(
                Code.SOURCE_UNSAFE,
                f"撤销源对象安全校验失败：{exc}",
                severity=SEVERITY_ERROR,
                path="/source",
            ))

    # Stage 2: current-policy revocation permission check.
    try:
        decision = check_revocation_permission(doc, actor, policy_override)
    except RevocationPreviewError as exc:
        reasons.append(Reason(
            Code.ACTOR_REQUIRED,
            f"操作人信息无效，无法执行权限检查：{exc}",
            severity=SEVERITY_ERROR,
            path="/actor",
        ))
        decision = PolicyDecision(
            allowed=False,
            actor_id=(actor if isinstance(actor, str) else None),
            policy_version=resolve_policy(doc, policy_override)["policy_version"],
            required_roles=list(DEFAULT_POLICY["revocation_roles"]),
            matched_roles=[],
            matched_permissions=[],
            reasons=[],
        )
    reasons.extend(decision.reasons)
    permission_dict = decision.to_dict()
    if source_dict is not None:
        source_policy_version = source_dict.get("policy_version")
        if (
            source_policy_version is not None
            and decision.policy_version
            and str(source_policy_version) != str(decision.policy_version)
        ):
            reasons.append(Reason(
                Code.POLICY_VERSION_RECHECKED,
                f"来源批准引用策略 {source_policy_version}，现行策略为 "
                f"{decision.policy_version}；撤销权限已按现行策略重新检查。",
                severity=SEVERITY_INFO,
                path="/policy/policy_version",
            ))

    # Stage 3: validate the local config and simulate the lawful correction.
    correction_report: dict[str, Any] = {
        "attempted": plan.correction_patch is not None,
        "applied": False,
        "patch": None,
        "issues_before": [],
        "issues_after": [],
        "scope_reasons": [],
    }
    issues_before = validate_config(doc)
    correction_report["issues_before"] = [issue.to_dict() for issue in issues_before]
    base_valid = not any(issue.severity == SEVERITY_ERROR for issue in issues_before)
    working: Any = doc
    corrected_doc: Any = None
    correction_patch_obj: jsonpatch.JsonPatch | None = None

    if plan.correction_patch is not None:
        try:
            correction_patch_obj = _coerce_patch(plan.correction_patch)
            correction_report["patch"] = _redact_ops(list(correction_patch_obj))
        except jsonpatch.JsonPatchException as exc:
            reasons.append(Reason(
                Code.CORRECTION_PATCH_INVALID,
                f"合法更正补丁不是有效 JSON Patch：{exc}",
                severity=SEVERITY_ERROR,
            ))
        if correction_patch_obj is not None:
            correction_reorg = reorganize_paths(correction_patch_obj)
            scope_reasons = _correction_scope_reasons(correction_reorg)
            correction_report["scope_reasons"] = [reason.to_dict() for reason in scope_reasons]
            reasons.extend(scope_reasons)
            scope_error = any(reason.severity == SEVERITY_ERROR for reason in scope_reasons)
            if not scope_error:
                try:
                    corrected = correction_patch_obj.apply(doc)
                    corrected_doc = corrected
                    working = corrected
                    correction_report["applied"] = True
                    issues_after = validate_config(working)
                    correction_report["issues_after"] = [
                        issue.to_dict() for issue in issues_after
                    ]
                    remaining = [
                        issue for issue in issues_after if issue.severity == SEVERITY_ERROR
                    ]
                    if remaining:
                        reasons.append(Reason(
                            Code.CORRECTION_NOT_LAWFUL,
                            "更正补丁已应用，但本地配置仍未通过合法性校验："
                            + "；".join(issue.message for issue in remaining),
                            severity=SEVERITY_ERROR,
                        ))
                    else:
                        reasons.append(Reason(
                            Code.CORRECTION_APPLIED,
                            "本地配置已通过合法 JSON Patch 更正并通过校验；"
                            "按现行策略，撤销流程具备进入条件。",
                            severity=SEVERITY_INFO,
                        ))
                except jsonpatch.JsonPatchException as exc:
                    reasons.append(Reason(
                        Code.CORRECTION_APPLY_FAILED,
                        f"更正补丁 apply 失败，事务在更正阶段终止（预览不修改输入）：{exc}",
                        severity=SEVERITY_ERROR,
                    ))
    elif not base_valid and resolve_policy(doc, policy_override).get("require_valid_config", True):
        errors = [issue for issue in issues_before if issue.severity == SEVERITY_ERROR]
        reasons.append(Reason(
            Code.CONFIG_INVALID,
            "当前本地配置未通过合法性校验，现行策略要求先完成合法更正："
            + "；".join(issue.message for issue in errors),
            severity=SEVERITY_ERROR,
            path="/",
        ))
    elif base_valid:
        reasons.append(Reason(
            Code.CONFIG_VALID,
            "本地配置通过合法性校验。",
            severity=SEVERITY_INFO,
        ))

    # Stage 4: reorganize the revocation patch and simulate its apply.
    rev_patch_obj: jsonpatch.JsonPatch | None = None
    patch_ops: list[dict[str, Any]] | None = None
    reorg = PathReorganization(ops=[], targets=[], target_map={}, sections={})
    apply_error: str | None = None
    post_doc: Any = None

    try:
        rev_patch_obj = _coerce_patch(plan.patch)
        patch_ops = list(rev_patch_obj)
        reorg = reorganize_paths(rev_patch_obj)
    except jsonpatch.JsonPatchException as exc:
        reasons.append(Reason(
            Code.PATCH_INVALID,
            f"撤销补丁不是有效 JSON Patch：{exc}",
            severity=SEVERITY_ERROR,
        ))

    path_report = reorg.to_dict(redact=True)
    section_summary = "、".join(
        f"{section}×{count}" for section, count in reorg.sections.items()
    )
    mapped_message = f"已重组补丁路径，影响分区：{section_summary or '无'}。"
    if reorg.eligibility_paths:
        mapped_message += f" 共享资格路径：{reorg.eligibility_paths}。"
    else:
        mapped_message += " 未直接写入共享资格字段。"
    reasons.append(Reason(
        Code.PATH_ELIGIBILITY_MAPPED,
        mapped_message,
        severity=SEVERITY_INFO,
        details={
            "eligibility_paths": reorg.eligibility_paths,
            "secret_paths": reorg.secret_paths,
            "privileged_paths": reorg.privileged_paths,
        },
    ))
    if reorg.secret_paths:
        reasons.append(Reason(
            Code.PATH_SECRET_TOUCHED,
            "补丁路径涉及机密字段 " + "、".join(reorg.secret_paths)
            + "；预览报告与撤销源对象均不保留机密值。",
            severity=SEVERITY_WARNING,
            details={"paths": reorg.secret_paths},
        ))
    if reorg.privileged_paths:
        reasons.append(Reason(
            Code.PATH_PRIVILEGED_TOUCHED,
            "补丁触及治理路径 " + "、".join(reorg.privileged_paths)
            + "（policy/approvals），请审批员在签字前重点核对。",
            severity=SEVERITY_WARNING,
            details={"paths": reorg.privileged_paths},
        ))

    before_state = read_sharing_state(working)
    safety_findings: list[Reason] = []
    after_state_dict: dict[str, Any] | None = None
    safety_transition: dict[str, Any] | None = None

    if rev_patch_obj is not None:
        try:
            post_doc = rev_patch_obj.apply(working)
        except jsonpatch.JsonPatchException as exc:
            apply_error = f"{type(exc).__name__}: {exc}"
            reasons.append(Reason(
                Code.PATCH_APPLY_FAILED,
                f"撤销补丁在事务预览中 apply 失败，输入配置保持不变：{apply_error}",
                severity=SEVERITY_ERROR,
            ))
            if isinstance(exc, jsonpatch.JsonPatchTestFailed):
                reasons.append(Reason(
                    Code.STATE_CHANGED_MIDWAY,
                    "补丁的 test 前置断言未通过：目标状态可能已在预览后变化"
                    "（如共享权中途被吊销或配置跨版本更新）；"
                    "请基于最新状态重新生成计划并再次预览。",
                    severity=SEVERITY_WARNING,
                ))

        if post_doc is not None:
            after_state = read_sharing_state(post_doc)
            after_state_dict = after_state.to_dict()
            safety_findings = analyze_eligibility_safety(before_state, after_state)
            safety_transition = {
                "before": before_state.to_dict(),
                "after": after_state.to_dict(),
                "resurrected": (not before_state.is_active and after_state.is_active),
                "revocation_reverted": (
                    before_state.is_revoked and not after_state.is_revoked
                ),
            }
            reasons.extend(safety_findings)
            if not safety_findings:
                if before_state.is_revoked and after_state.is_revoked:
                    reasons.append(Reason(
                        Code.SHARING_ALREADY_REVOKED,
                        f"共享资格在当前版本已是 revoked 终态（revision={before_state.revision}）；"
                        "本计划 apply 后仍为 revoked，属于幂等确认，不会恢复共享；"
                        "旧批准与反向操作无法把它放回。",
                        severity=SEVERITY_INFO,
                        path=SHARING_STATUS_PATH,
                    ))
                elif after_state.is_revoked:
                    previous = before_state.status or f"enabled={before_state.enabled}"
                    reasons.append(Reason(
                        Code.REVOCATION_CONVERGES,
                        f"补丁将共享资格从 {previous} 收敛为 revoked，符合撤销预期。",
                        severity=SEVERITY_INFO,
                        path=SHARING_STATUS_PATH,
                    ))

    hard_findings = [
        finding for finding in safety_findings if finding.severity == SEVERITY_ERROR
    ]
    if (
        hard_findings
        and source_dict is not None
        and source_dict.get("config_version") is not None
        and document_version is not None
        and _version_key(source_dict["config_version"]) < _version_key(document_version)
    ):
        reasons.append(Reason(
            Code.STALE_APPROVAL_BLOCKED,
            "危险变更与跨版本旧批准/反向补丁同源：现行吊销终态优先，"
            "旧批准不能重新授权，反向操作已被事务预览拦截，无法恢复共享资格。",
            severity=SEVERITY_ERROR,
        ))

    reasons.append(Reason(
        Code.EVALUATION_VERSION,
        f"本次预览基于 config_version={document_version}、"
        f"policy_version={decision.policy_version}；配置或策略跨版本更新后，"
        "可对同一计划重新 evaluate 重评并获得新的原因与结论。",
        severity=SEVERITY_INFO,
    ))

    if hard_findings:
        verdict = Verdict.BLOCKED
    elif any(reason.severity == SEVERITY_ERROR for reason in reasons):
        verdict = Verdict.DENIED
    else:
        verdict = Verdict.ALLOWED

    verdict_code = {
        Verdict.ALLOWED: Code.PREVIEW_ALLOWED,
        Verdict.DENIED: Code.PREVIEW_DENIED,
        Verdict.BLOCKED: Code.PREVIEW_BLOCKED,
    }[verdict]
    reasons.insert(0, Reason(
        verdict_code,
        _VERDICT_HEADLINE[verdict],
        severity=SEVERITY_INFO if verdict == Verdict.ALLOWED else SEVERITY_ERROR,
    ))

    return PreviewResult(
        verdict=verdict,
        reasons=reasons,
        document_version=document_version,
        policy_version=decision.policy_version,
        actor_id=decision.actor_id,
        patch_operations=patch_ops,
        correction=correction_report,
        path_report=path_report,
        permission=permission_dict,
        safety={
            "findings": [finding.to_dict() for finding in safety_findings],
            "transition": safety_transition,
        },
        source=source_dict,
        before_state=before_state.to_dict(),
        after_state=after_state_dict,
        corrected_document=corrected_doc,
        post_document=post_doc,
        apply_error=apply_error,
    )


# ---------------------------------------------------------------------------
# Safe revocation patch construction and reverse helpers
# ---------------------------------------------------------------------------

def _set_path_op(document: Mapping[str, Any], path: str, value: Any) -> dict[str, Any]:
    existing = _pointer_get(document, path, default=_MISSING)
    operation = "replace" if existing is not _MISSING else "add"
    return {"op": operation, "path": path, "value": value}


def build_revocation_patch(
    document: Mapping[str, Any],
    *,
    reason: str = "revoked_by_current_policy",
    revoked_at: str | None = None,
    bump_revision: bool = True,
) -> list[dict[str, Any]]:
    """Build the canonical state-targeting revocation patch.

    Unlike a reverse patch derived from an old approval snapshot, this patch
    never carries an old enabled/active value: it converges the current
    sharing state to revoked fields.
    """
    if not isinstance(document, Mapping):
        raise RevocationPreviewError("document 必须是 JSON 对象")
    sharing = document.get("sharing")
    if not isinstance(sharing, Mapping):
        return [
            {
                "op": "add",
                "path": SHARING_PATH,
                "value": {
                    "enabled": False,
                    "status": STATUS_REVOKED,
                    "mode": "closed",
                    "revision": 1,
                    "revoked_at": revoked_at,
                    "revocation_reason": reason,
                },
            }
        ]

    operations = [
        _set_path_op(document, SHARING_ENABLED_PATH, False),
        _set_path_op(document, SHARING_STATUS_PATH, STATUS_REVOKED),
        _set_path_op(document, SHARING_REVOCATION_REASON_PATH, reason),
    ]
    if revoked_at is not None:
        operations.append(_set_path_op(document, SHARING_REVOKED_AT_PATH, revoked_at))
    if bump_revision:
        revision = sharing.get("revision")
        if isinstance(revision, int) and not isinstance(revision, bool):
            operations.append(_set_path_op(document, SHARING_REVISION_PATH, revision + 1))
    return operations


def build_guarded_revocation_patch(
    document: Mapping[str, Any],
    *,
    reason: str = "revoked_by_current_policy",
    revoked_at: str | None = None,
) -> list[dict[str, Any]]:
    """Build a revocation patch prefixed with optimistic-concurrency tests."""
    guards: list[dict[str, Any]] = []
    config_version = document.get("config_version") if isinstance(document, Mapping) else None
    if config_version is not None:
        guards.append({"op": "test", "path": "/config_version", "value": config_version})
    sharing = document.get("sharing") if isinstance(document, Mapping) else None
    if (
        isinstance(sharing, Mapping)
        and isinstance(sharing.get("revision"), int)
        and not isinstance(sharing.get("revision"), bool)
    ):
        guards.append({
            "op": "test",
            "path": SHARING_REVISION_PATH,
            "value": sharing["revision"],
        })
    return guards + build_revocation_patch(
        document, reason=reason, revoked_at=revoked_at
    )


def combine_patches(*patches: Any) -> list[dict[str, Any]]:
    """Concatenate several patches into one ordered transaction operation list."""
    combined: list[dict[str, Any]] = []
    for patch in patches:
        if patch is None:
            continue
        combined.extend(list(_coerce_patch(patch)))
    return combined


def apply_transaction(document: Any, *patches: Any) -> Any:
    """Apply correction plus revocation patches as one ordered JSON Patch."""
    return jsonpatch.apply_patch(document, combine_patches(*patches))


def reverse_patch(document: Any, patch: Any) -> list[dict[str, Any]]:
    """Compute the diff that reverses patch when applied to document.

    The returned patch transforms the patched state back to document. It is a
    diff-based inverse, useful to demonstrate why reverse operations derived
    from stale snapshots must still pass the safety preview.
    """
    patched = jsonpatch.apply_patch(copy.deepcopy(document), patch)
    return [dict(op) for op in jsonpatch.make_patch(patched, document)]
