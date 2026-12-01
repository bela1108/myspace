"""
Compile staged Content-Security-Policy configurations into immutable policy
snapshots and verify whether a stage is a semantic relaxation of another.

The compiler understands three provenance classes for every effective
directive:

* 'explicit' -- the directive was declared in the stage configuration;
* 'fallback' -- the directive was resolved through a CSP fallback chain
  (for example script-src-elem -> script-src -> default-src);
* and the delivery mode 'enforce' vs 'report-only' is carried on the
  snapshot itself (Content-Security-Policy-Report-Only never blocks).

Verification compares effective source sets (after fallback resolution) with
CSP source-expression coverage semantics, so a configuration that textually
deletes a source or an explicit directive can still be reported as a
semantic relaxation.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any

from csp.constants import HEADER, HEADER_REPORT_ONLY, NONCE

MODE_ENFORCE = "enforce"
MODE_REPORT_ONLY = "report-only"
MODES = (MODE_ENFORCE, MODE_REPORT_ONLY)

PROVENANCE_EXPLICIT = "explicit"
PROVENANCE_FALLBACK = "fallback"

RELATION_RELAXED = "relaxed"
RELATION_TIGHTENED = "tightened"
RELATION_SAME = "same"
RELATION_CHANGED = "changed"
RELATION_ADDED = "added"
RELATION_REMOVED = "removed"

VERDICT_RELAXED = "relaxed"
VERDICT_TIGHTENED = "tightened"
VERDICT_MIXED = "mixed"
VERDICT_EQUIVALENT = "equivalent"

SEVERITY_INFO = "info"
SEVERITY_WARNING = "warning"
SEVERITY_CRITICAL = "critical"

#: Fallback chains for directives that inherit from default-src. The chain
#: is ordered from the closest ancestor to the ultimate default-src.
FALLBACK_CHAINS: Mapping[str, tuple[str, ...]] = {
    "child-src": ("default-src",),
    "frame-src": ("child-src", "default-src"),
    "worker-src": ("child-src", "default-src"),
    "connect-src": ("default-src",),
    "default-src": (),
    "font-src": ("default-src",),
    "img-src": ("default-src",),
    "manifest-src": ("default-src",),
    "media-src": ("default-src",),
    "object-src": ("default-src",),
    "prefetch-src": ("default-src",),
    "script-src": ("default-src",),
    "script-src-attr": ("script-src", "default-src"),
    "script-src-elem": ("script-src", "default-src"),
    "style-src": ("default-src",),
    "style-src-attr": ("style-src", "default-src"),
    "style-src-elem": ("style-src", "default-src"),
}

_HASH_ALGORITHMS = ("sha256", "sha384", "sha512")

_SCHEME_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*):(.*)$")


def _dedupe(items: Sequence[str]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(items))


def parse_policy_string(policy: str) -> tuple[dict[str, list[str]], set[str]]:
    """Parse a raw Content-Security-Policy header value.

    Returns (sources_by_directive, boolean_directives). Duplicate directive
    names are merged in declaration order.
    """
    sources_by_directive: dict[str, list[str]] = {}
    boolean_directives: set[str] = set()
    for part in policy.split(";"):
        part = part.strip()
        if not part:
            continue
        tokens = part.split()
        name = tokens[0].strip().lower()
        sources = tokens[1:]
        bucket = sources_by_directive.setdefault(name, [])
        if sources:
            bucket.extend(sources)
        else:
            boolean_directives.add(name)
    return sources_by_directive, boolean_directives


def _coerce_config(
    config: Mapping[str, Any] | str,
) -> tuple[dict[str, tuple[str, ...]], set[str]]:
    if isinstance(config, str):
        raw_sources, boolean_names = parse_policy_string(config)
        return {name: _dedupe(sources) for name, sources in raw_sources.items()}, boolean_names
    if not isinstance(config, Mapping):
        raise TypeError("CSP config must be a mapping of directives or a raw policy string")

    sources_by_directive: dict[str, tuple[str, ...]] = {}
    boolean_directives: set[str] = set()
    for raw_name, value in config.items():
        name = str(raw_name).strip().lower()
        if value is None:
            continue
        if isinstance(value, bool):
            if value:
                boolean_directives.add(name)
            continue
        if isinstance(value, str):
            items: Sequence[Any] = value.split()
        elif isinstance(value, (list, tuple, set, frozenset)):
            items = list(value)
        else:
            items = (value,)

        sources: list[str] = []
        for item in items:
            if item is None or item is NONCE:
                # A per-request nonce cannot live in a static stage generation;
                # mirror build_policy and drop the sentinel without a nonce.
                continue
            if isinstance(item, bool):
                if item:
                    boolean_directives.add(name)
                continue
            token = str(item).strip()
            if token:
                sources.append(token)
        if sources:
            sources_by_directive[name] = _dedupe(sources)
        elif name in boolean_directives:
            sources_by_directive.setdefault(name, ())
    return sources_by_directive, boolean_directives


@dataclass(frozen=True)
class SourcePattern:
    """A parsed CSP source expression with fields for coverage checks."""

    raw: str
    kind: str  # one of: keyword, nonce, hash, host
    keyword: str = ""
    digest: str = ""
    scheme: str | None = None
    host: str | None = None
    wildcard_subdomain: bool = False
    port: int | None = None
    path: str | None = None

    @property
    def canonical(self) -> str:
        if self.kind == "keyword":
            return f"'{self.keyword}'"
        if self.kind == "nonce":
            return f"'nonce-{self.digest}'"
        if self.kind == "hash":
            return f"'{self.keyword}-{self.digest}'"
        parts = []
        if self.scheme:
            parts.append(f"{self.scheme}://")
        if self.host is not None:
            parts.append(self.host)
        if self.port is not None:
            parts.append(f":{self.port}")
        if self.path is not None:
            parts.append(self.path)
        return "".join(parts) if parts else self.raw


def parse_source(token: str) -> SourcePattern:
    token = token.strip()
    if len(token) >= 2 and token.startswith("'") and token.endswith("'"):
        inner = token[1:-1]
        head, separator, payload = inner.partition("-")
        head_lower = head.lower()
        if separator and head_lower in _HASH_ALGORITHMS and payload:
            return SourcePattern(raw=token, kind="hash", keyword=head_lower, digest=payload)
        if separator and head_lower == "nonce" and payload:
            return SourcePattern(raw=token, kind="nonce", keyword="nonce", digest=payload)
        return SourcePattern(raw=token, kind="keyword", keyword=inner.lower())

    scheme_match = _SCHEME_RE.match(token)
    if "://" in token:
        scheme, host_part = token.split("://", 1)
        pattern = _parse_host_part(host_part)
        return SourcePattern(raw=token, kind="host", scheme=scheme.lower(), **pattern)
    if scheme_match and not scheme_match.group(2)[:1].isdigit():
        scheme = scheme_match.group(1).lower()
        remainder = scheme_match.group(2)
        if remainder and "/" in remainder:
            host_part, _, path_value = remainder.partition("/")
            pattern = _parse_host_part(host_part)
            return SourcePattern(
                raw=token,
                kind="host",
                scheme=scheme,
                path=f"/{path_value}" if path_value else None,
                host=pattern["host"],
                wildcard_subdomain=pattern["wildcard_subdomain"],
                port=pattern["port"],
            )
        return SourcePattern(raw=token, kind="host", scheme=scheme)
    return SourcePattern(raw=token, kind="host", **_parse_host_part(token))


def _parse_host_part(host_part: str) -> dict[str, Any]:
    path = None
    if "/" in host_part:
        host_part, _, path_value = host_part.partition("/")
        path = f"/{path_value}"
    port = None
    if host_part.count(":") == 1 and not host_part.startswith("["):
        host_value, _, port_value = host_part.rpartition(":")
        if port_value.isdigit():
            port = int(port_value)
            host_part = host_value
    host = host_part.lower() if host_part else None
    wildcard_subdomain = host.startswith("*.") if host else False
    return {"host": host, "wildcard_subdomain": wildcard_subdomain, "port": port, "path": path}


def canonical_token(token: str) -> str:
    return parse_source(token).canonical


def _path_covers(allow_path: str, required_path: str) -> bool:
    if required_path.startswith(allow_path):
        return True
    if allow_path.endswith("/") and required_path.startswith(allow_path.rstrip("/")):
        return True
    return False


def pattern_covers(allow: SourcePattern, required: SourcePattern) -> bool:
    """Return whether one allowed source expression permits the required one."""
    if allow.kind == "keyword" and allow.keyword == "none":
        return False
    if required.kind == "keyword" and required.keyword == "none":
        return True
    if allow.kind != required.kind:
        return False

    if allow.kind == "keyword":
        return allow.keyword == required.keyword
    if allow.kind in ("nonce", "hash"):
        return allow.keyword == required.keyword and allow.digest == required.digest

    if allow.scheme is not None and required.scheme is not None and allow.scheme != required.scheme:
        return False

    if allow.host is not None:
        if allow.host == "*":
            pass
        elif allow.wildcard_subdomain:
            if required.host is None:
                return False
            registrable_suffix = allow.host[1:]  # '.example.com'
            apex = allow.host[2:]  # 'example.com'
            if required.host != apex and not required.host.endswith(registrable_suffix):
                return False
        elif allow.host != required.host:
            return False

    if allow.port is not None and required.port is not None and allow.port != required.port:
        return False

    if allow.path is not None and required.path is not None and not _path_covers(allow.path, required.path):
        return False

    return True


def _active_patterns(sources: Sequence[str]) -> list[SourcePattern]:
    return [pattern for token in sources if not ((pattern := parse_source(token)).kind == "keyword" and pattern.keyword == "none")]


def source_set_relation(baseline_sources: Sequence[str], candidate_sources: Sequence[str]) -> str:
    """Semantic relation between two effective source lists.

    'relaxed' means every baseline source is still covered by the candidate
    (the candidate allows a superset); 'tightened' is the reverse; 'changed'
    means sources were both added and removed without coverage inclusion.
    """
    baseline = _active_patterns(baseline_sources)
    candidate = _active_patterns(candidate_sources)
    if not baseline:
        return RELATION_SAME if not candidate else RELATION_RELAXED
    if not candidate:
        return RELATION_TIGHTENED

    candidate_covers_baseline = all(
        any(pattern_covers(candidate_pattern, baseline_pattern) for candidate_pattern in candidate) for baseline_pattern in baseline
    )
    baseline_covers_candidate = all(
        any(pattern_covers(baseline_pattern, candidate_pattern) for baseline_pattern in baseline) for candidate_pattern in candidate
    )
    if candidate_covers_baseline and baseline_covers_candidate:
        return RELATION_SAME
    if candidate_covers_baseline:
        return RELATION_RELAXED
    if baseline_covers_candidate:
        return RELATION_TIGHTENED
    return RELATION_CHANGED


def _token_set(sources: Sequence[str]) -> set[str]:
    return {canonical_token(token) for token in sources}


def render_policy_header(
    explicit: Mapping[str, Sequence[str]],
    boolean_directives: frozenset[str] | set[str],
) -> str:
    parts: list[str] = []
    for name, sources in explicit.items():
        if name in boolean_directives or (not sources and name in boolean_directives):
            parts.append(name)
        elif sources:
            parts.append(f"{name} {' '.join(sources)}".strip())
        else:
            parts.append(name)
    return "; ".join(parts)


def _fingerprint(
    mode: str,
    explicit: Mapping[str, Sequence[str]],
    boolean_directives: set[str] | frozenset[str],
) -> str:
    payload = json.dumps(
        {
            "mode": mode,
            "explicit": {name: list(sources) for name, sources in explicit.items()},
            "boolean": sorted(boolean_directives),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:12]


@dataclass(frozen=True)
class CompiledDirective:
    """One effective directive in a compiled snapshot."""

    name: str
    sources: tuple[str, ...]
    provenance: str
    fallback_chain: tuple[str, ...] = ()
    boolean: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "sources": list(self.sources),
            "provenance": self.provenance,
            "fallback_chain": list(self.fallback_chain),
            "boolean": self.boolean,
        }


@dataclass(frozen=True)
class PolicySnapshot:
    """An immutable, fully compiled CSP generation.

    A snapshot is the unit that a request is bound to. Hot reloads publish a new
    snapshot (a new generation) and never mutate an existing one, so in-flight
    requests always observe one complete, internally consistent policy.
    """

    generation: int | None
    stage: str | None
    mode: str
    explicit: Mapping[str, tuple[str, ...]]
    boolean_directives: frozenset[str]
    effective: Mapping[str, CompiledDirective]
    policy_header: str
    header_name: str
    fingerprint: str

    @property
    def is_report_only(self) -> bool:
        return self.mode == MODE_REPORT_ONLY

    def directive(self, name: str) -> CompiledDirective | None:
        return self.effective.get(name)

    def to_dict(self) -> dict[str, Any]:
        return {
            "generation": self.generation,
            "stage": self.stage,
            "mode": self.mode,
            "header_name": self.header_name,
            "header": self.policy_header,
            "fingerprint": self.fingerprint,
            "explicit": {name: list(sources) for name, sources in self.explicit.items()},
            "boolean_directives": sorted(self.boolean_directives),
            "effective": {name: directive.to_dict() for name, directive in self.effective.items()},
        }


def compile_policy(
    config: Mapping[str, Any] | str,
    *,
    mode: str = MODE_ENFORCE,
    stage: str | None = None,
    generation: int | None = None,
) -> PolicySnapshot:
    """Compile a stage config (mapping or raw header string) into a frozen
    PolicySnapshot with explicit/fallback provenance resolved.
    """
    if mode not in MODES:
        raise ValueError(f"mode must be one of {MODES!r}, got {mode!r}")

    raw_sources, boolean_names = _coerce_config(config)
    explicit = {name: _dedupe(tuple(canonical_token(token) for token in sources)) for name, sources in raw_sources.items()}
    booleans = frozenset(boolean_names)

    effective: dict[str, CompiledDirective] = {}
    for name, sources in explicit.items():
        effective[name] = CompiledDirective(
            name=name,
            sources=sources,
            provenance=PROVENANCE_EXPLICIT,
            boolean=name in booleans,
        )

    for name, chain in FALLBACK_CHAINS.items():
        if name in effective or not chain:
            continue
        for ancestor in chain:
            if ancestor in explicit:
                effective[name] = CompiledDirective(
                    name=name,
                    sources=explicit[ancestor],
                    provenance=PROVENANCE_FALLBACK,
                    fallback_chain=tuple(chain),
                )
                break

    header = render_policy_header(explicit, booleans)
    fingerprint = _fingerprint(mode, explicit, boolean_names)
    return PolicySnapshot(
        generation=generation,
        stage=stage,
        mode=mode,
        explicit=MappingProxyType(dict(explicit)),
        boolean_directives=booleans,
        effective=MappingProxyType(effective),
        policy_header=header,
        header_name=HEADER_REPORT_ONLY if mode == MODE_REPORT_ONLY else HEADER,
        fingerprint=fingerprint,
    )


@dataclass(frozen=True)
class Finding:
    """A single human-readable verification observation."""

    code: str
    severity: str
    message: str
    directive: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "message": self.message,
            "directive": self.directive,
        }


@dataclass(frozen=True)
class DirectiveDiff:
    directive: str
    relation: str
    baseline_provenance: str | None
    candidate_provenance: str | None
    baseline_sources: tuple[str, ...]
    candidate_sources: tuple[str, ...]
    removed_tokens: tuple[str, ...]
    added_tokens: tuple[str, ...]
    reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "directive": self.directive,
            "relation": self.relation,
            "baseline_provenance": self.baseline_provenance,
            "candidate_provenance": self.candidate_provenance,
            "baseline_sources": list(self.baseline_sources),
            "candidate_sources": list(self.candidate_sources),
            "removed_tokens": list(self.removed_tokens),
            "added_tokens": list(self.added_tokens),
            "reasons": list(self.reasons),
        }


@dataclass(frozen=True)
class VerificationReport:
    baseline_generation: int | None
    candidate_generation: int | None
    baseline_stage: str | None
    candidate_stage: str | None
    baseline_mode: str
    candidate_mode: str
    verdict: str
    is_relaxed: bool
    is_tightened: bool
    is_equivalent: bool
    enforcement_mode_change: str | None
    directive_diffs: tuple[DirectiveDiff, ...]
    findings: tuple[Finding, ...]
    summary: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "baseline": {
                "generation": self.baseline_generation,
                "stage": self.baseline_stage,
                "mode": self.baseline_mode,
            },
            "candidate": {
                "generation": self.candidate_generation,
                "stage": self.candidate_stage,
                "mode": self.candidate_mode,
            },
            "verdict": self.verdict,
            "is_relaxed": self.is_relaxed,
            "is_tightened": self.is_tightened,
            "is_equivalent": self.is_equivalent,
            "enforcement_mode_change": self.enforcement_mode_change,
            "directive_diffs": [diff.to_dict() for diff in self.directive_diffs],
            "findings": [finding.to_dict() for finding in self.findings],
            "summary": self.summary,
        }


def verify_policies(baseline: PolicySnapshot, candidate: PolicySnapshot) -> VerificationReport:
    """Compare two compiled generations and decide whether the candidate
    relaxes mandatory CSP rules.

    The comparison runs on effective directives (fallback resolved) and CSP
    source coverage, and treats an enforce -> report-only switch as an
    enforcement relaxation even when the candidate text drops sources.
    """
    findings: list[Finding] = []
    diffs: list[DirectiveDiff] = []
    relaxed = False
    tightened = False

    directive_names = list(dict.fromkeys([*baseline.effective.keys(), *candidate.effective.keys()]))

    for name in directive_names:
        baseline_directive = baseline.effective.get(name)
        candidate_directive = candidate.effective.get(name)

        if baseline_directive is None and candidate_directive is None:
            continue

        if baseline_directive is None:
            tightened = True
            diffs.append(
                DirectiveDiff(
                    directive=name,
                    relation=RELATION_ADDED,
                    baseline_provenance=None,
                    candidate_provenance=candidate_directive.provenance,
                    baseline_sources=(),
                    candidate_sources=candidate_directive.sources,
                    removed_tokens=(),
                    added_tokens=_dedupe(candidate_directive.sources),
                    reasons=("directive_added",),
                )
            )
            continue

        if candidate_directive is None:
            relaxed = True
            diffs.append(
                DirectiveDiff(
                    directive=name,
                    relation=RELATION_REMOVED,
                    baseline_provenance=baseline_directive.provenance,
                    candidate_provenance=None,
                    baseline_sources=baseline_directive.sources,
                    candidate_sources=(),
                    removed_tokens=_dedupe(baseline_directive.sources),
                    added_tokens=(),
                    reasons=("directive_removed_without_fallback",),
                )
            )
            findings.append(
                Finding(
                    code="DIRECTIVE_NO_LONGER_EFFECTIVE",
                    severity=SEVERITY_WARNING,
                    message=f"指令 {name} 在候选策略中完全消失且没有回退来源，该约束不再生效。",
                    directive=name,
                )
            )
            continue

        relation = source_set_relation(baseline_directive.sources, candidate_directive.sources)
        baseline_tokens = _token_set(baseline_directive.sources)
        candidate_tokens = _token_set(candidate_directive.sources)
        removed_tokens = tuple(sorted(baseline_tokens - candidate_tokens))
        added_tokens = tuple(sorted(candidate_tokens - baseline_tokens))
        reasons: list[str] = []

        if baseline_directive.provenance != candidate_directive.provenance:
            reasons.append(f"provenance_{baseline_directive.provenance}_to_{candidate_directive.provenance}")
        if candidate_directive.provenance == PROVENANCE_FALLBACK and (baseline_directive.provenance == PROVENANCE_EXPLICIT):
            reasons.append("fallback_resolution")
            chain = " -> ".join(candidate_directive.fallback_chain) or "default-src"
            if relation == RELATION_RELAXED:
                findings.append(
                    Finding(
                        code="SEMANTIC_RELAXATION_VIA_FALLBACK",
                        severity=SEVERITY_WARNING,
                        message=(
                            f"指令 {name} 在候选配置中不再显式声明，经回退链 {chain} 解析后，"
                            f"有效来源 {list(candidate_directive.sources)} 覆盖了基线来源 "
                            f"{list(baseline_directive.sources)}，属于语义放宽而非文本删除。"
                        ),
                        directive=name,
                    )
                )

        if relation == RELATION_RELAXED:
            relaxed = True
            reasons.append("effective_source_superset")
            findings.append(
                Finding(
                    code="SOURCE_SET_EXPANDED",
                    severity=SEVERITY_INFO,
                    message=f"指令 {name} 的有效允许来源是基线的语义超集。",
                    directive=name,
                )
            )
        elif relation == RELATION_TIGHTENED:
            tightened = True
            reasons.append("effective_source_subset")
        elif relation == RELATION_CHANGED:
            reasons.append("sources_added_and_removed")

        diffs.append(
            DirectiveDiff(
                directive=name,
                relation=relation,
                baseline_provenance=baseline_directive.provenance,
                candidate_provenance=candidate_directive.provenance,
                baseline_sources=baseline_directive.sources,
                candidate_sources=candidate_directive.sources,
                removed_tokens=removed_tokens,
                added_tokens=added_tokens,
                reasons=tuple(reasons),
            )
        )

    # Surface-level deletion of an explicit directive that still applies via a
    # fallback chain is the classic 'looks like a removal, is a widening' trap.
    for name in baseline.explicit.keys() - candidate.explicit.keys():
        candidate_directive = candidate.effective.get(name)
        if candidate_directive is None or candidate_directive.provenance != PROVENANCE_FALLBACK:
            continue
        chain = " -> ".join(candidate_directive.fallback_chain) or "default-src"
        findings.append(
            Finding(
                code="EXPLICIT_DIRECTIVE_REMOVED_BUT_FALLBACK_APPLIES",
                severity=SEVERITY_WARNING,
                message=(
                    f"候选配置表面删除了显式指令 {name}，但编译后它经 {chain} 回退生效，"
                    f"实际来源为 {list(candidate_directive.sources)}；请以有效策略核对，不能只看文本 diff。"
                ),
                directive=name,
            )
        )

    enforcement_mode_change: str | None = None
    if baseline.mode == MODE_ENFORCE and candidate.mode == MODE_REPORT_ONLY:
        enforcement_mode_change = f"{MODE_ENFORCE}->{MODE_REPORT_ONLY}"
        relaxed = True
        findings.append(
            Finding(
                code="ENFORCEMENT_DISABLED_REPORT_ONLY",
                severity=SEVERITY_CRITICAL,
                message=(
                    "候选阶段以 Content-Security-Policy-Report-Only 交付：浏览器只上报违规、"
                    "不阻断资源，强制规则在该阶段被临时放宽；即使策略文本删除了来源也仍是放宽。"
                ),
            )
        )
    elif baseline.mode == MODE_REPORT_ONLY and candidate.mode == MODE_ENFORCE:
        enforcement_mode_change = f"{MODE_REPORT_ONLY}->{MODE_ENFORCE}"
        tightened = True
        findings.append(
            Finding(
                code="ENFORCEMENT_ENABLED",
                severity=SEVERITY_INFO,
                message="候选阶段从 report-only 切换回强制拦截。",
            )
        )
    elif candidate.mode == MODE_REPORT_ONLY:
        findings.append(
            Finding(
                code="REPORT_ONLY_DELIVERY",
                severity=SEVERITY_INFO,
                message="候选策略以 report-only 交付，违规仅上报不拦截。",
            )
        )

    if relaxed and tightened:
        verdict = VERDICT_MIXED
    elif relaxed:
        verdict = VERDICT_RELAXED
    elif tightened:
        verdict = VERDICT_TIGHTENED
    else:
        verdict = VERDICT_EQUIVALENT

    if verdict == VERDICT_RELAXED:
        summary = "候选阶段相对基线构成语义放宽：有效来源集合扩大，或强制拦截被关闭。"
    elif verdict == VERDICT_TIGHTENED:
        summary = "候选阶段相对基线收紧了有效 CSP 规则。"
    elif verdict == VERDICT_MIXED:
        summary = "候选阶段同时存在放宽与收紧变化；只要存在语义超集或 enforce->report-only 切换，发布中间阶段就临时放宽了部分强制规则。"
    else:
        summary = "两个世代的有效 CSP 语义等价。"

    return VerificationReport(
        baseline_generation=baseline.generation,
        candidate_generation=candidate.generation,
        baseline_stage=baseline.stage,
        candidate_stage=candidate.stage,
        baseline_mode=baseline.mode,
        candidate_mode=candidate.mode,
        verdict=verdict,
        is_relaxed=relaxed,
        is_tightened=tightened,
        is_equivalent=verdict == VERDICT_EQUIVALENT,
        enforcement_mode_change=enforcement_mode_change,
        directive_diffs=tuple(diffs),
        findings=tuple(findings),
        summary=summary,
    )
