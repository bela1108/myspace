"""Local, offline compatibility reports for URI normalization changes.

This module is intended for security reviews of normalization upgrades.  It
compares the normalization rules shipped by :mod:`rfc3986` (the legacy rules)
with a stricter candidate implementation, while retaining the original input
for every interpretation.  It never resolves or fetches a URI.
"""

import argparse
import json
import re
import typing as t
from dataclasses import dataclass
from string import ascii_letters
from string import digits

from . import exceptions
from . import normalizers
from .api import normalize_uri
from .api import uri_reference
from .parseresult import split_authority
from .uri import URIReference

__all__ = (
    "Interpretation",
    "MissingOriginalValueError",
    "NormalizationCase",
    "NormalizationEntry",
    "NormalizationReport",
    "build_report",
    "load_manifest",
    "main",
    "strict_normalize_uri",
)


_UNRESERVED = frozenset(ascii_letters + digits + ".-_~")
_DEFAULT_PORTS = {
    "ftp": "21",
    "http": "80",
    "https": "443",
    "ws": "80",
    "wss": "443",
}
_EMPTY_PATH_EQUIVALENT = frozenset(_DEFAULT_PORTS)
_AUTHORITY_PREFIX = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://")


class MissingOriginalValueError(ValueError):
    """Raised when a case list no longer carries its original inputs."""

    def __init__(self, names: t.Iterable[str]) -> None:
        """Record which cases need more information from the caller."""
        self.names = tuple(names)
        joined = ", ".join(self.names)
        super().__init__(
            "Missing original URI for case(s): "
            f"{joined}. Supply the original value(s) before building the "
            "report."
        )


@dataclass(frozen=True)
class NormalizationCase:
    """One URI to audit.

    ``original`` is required: without it a compatibility report cannot map a
    normalized value back to the input that produced it.
    """

    name: str
    original: t.Optional[str]
    group: t.Optional[str] = None


@dataclass(frozen=True)
class Interpretation:
    """The result of applying one set of normalization rules."""

    rule: str
    original: str
    normalized: t.Optional[str]
    scheme: t.Optional[str] = None
    host: t.Optional[str] = None
    port: t.Optional[str] = None
    path: t.Optional[str] = None
    query: t.Optional[str] = None
    fragment: t.Optional[str] = None
    error: t.Optional[str] = None

    def to_dict(self) -> t.Dict[str, t.Optional[str]]:
        """Return a JSON-serializable representation."""
        return {
            "rule": self.rule,
            "original": self.original,
            "normalized": self.normalized,
            "scheme": self.scheme,
            "host": self.host,
            "port": self.port,
            "path": self.path,
            "query": self.query,
            "fragment": self.fragment,
            "error": self.error,
        }


@dataclass(frozen=True)
class NormalizationEntry:
    """Legacy and candidate interpretations for a single input."""

    name: str
    original: str
    group: t.Optional[str]
    legacy: Interpretation
    candidate: Interpretation
    approved: t.Optional[bool] = None
    approval_reason: str = ""

    @property
    def changed(self) -> bool:
        """Whether the candidate rules change the normalized value."""
        return self.legacy.normalized != self.candidate.normalized

    def to_dict(self) -> t.Dict[str, t.Any]:
        """Return a JSON-serializable representation."""
        return {
            "name": self.name,
            "original": self.original,
            "group": self.group,
            "changed": self.changed,
            "approved": self.approved,
            "approval_reason": self.approval_reason,
            "legacy": self.legacy.to_dict(),
            "candidate": self.candidate.to_dict(),
        }


@dataclass(frozen=True)
class NormalizationReport:
    """A deterministic, offline normalization compatibility report."""

    entries: t.Tuple[NormalizationEntry, ...]
    approved_hosts: t.Tuple[str, ...] = ()
    problems: t.Tuple[str, ...] = ()

    @property
    def ok(self) -> bool:
        """Whether the report found no security or compatibility problem."""
        return not self.problems

    def entry_for(self, original: str) -> NormalizationEntry:
        """Return the entry that was built from ``original``."""
        for entry in self.entries:
            if entry.original == original:
                return entry
        raise KeyError(original)

    def originals_for(
        self,
        normalized: str,
        rule: str = "candidate",
    ) -> t.Tuple[str, ...]:
        """Recover every original input that maps to ``normalized``."""
        if rule not in ("candidate", "legacy"):
            raise ValueError(f"Unknown rule: {rule}")
        return tuple(
            entry.original
            for entry in self.entries
            if getattr(entry, rule).normalized == normalized
        )

    def _lookup(self, rule: str) -> t.Dict[str, t.List[str]]:
        """Build a normalized-value to original-input index for one rule."""
        lookup: dict[str, list[str]] = {}
        for entry in self.entries:
            normalized = getattr(entry, rule).normalized
            if normalized is not None:
                lookup.setdefault(normalized, []).append(entry.original)
        return {value: lookup[value] for value in sorted(lookup)}

    def to_dict(self) -> t.Dict[str, t.Any]:
        """Return a JSON-serializable representation."""
        return {
            "ok": self.ok,
            "approved_hosts": list(self.approved_hosts),
            "problems": list(self.problems),
            "lookup": {
                "candidate": self._lookup("candidate"),
                "legacy": self._lookup("legacy"),
            },
            "entries": [entry.to_dict() for entry in self.entries],
        }

    def to_json(self, *, indent: t.Optional[int] = 2) -> str:
        """Serialize the report as JSON."""
        return json.dumps(self.to_dict(), indent=indent, sort_keys=True)

    def to_text(self) -> str:
        """Render a compact human-readable report."""
        lines = [
            "Normalization compatibility report",
            f"Cases: {len(self.entries)}",
            "Approved hosts: "
            + (", ".join(self.approved_hosts) or "(not configured)"),
        ]
        for entry in self.entries:
            status = "CHANGED" if entry.changed else "unchanged"
            approval = "n/a"
            if entry.approved is not None:
                approval = "approved" if entry.approved else "not approved"
            lines.append(f"- {entry.name}: {status}, {approval}")
            lines.append(f"  original:  {entry.original}")
            lines.append(f"  legacy:    {_render(entry.legacy)}")
            lines.append(f"  candidate: {_render(entry.candidate)}")
            if entry.approval_reason:
                lines.append(f"  approval:  {entry.approval_reason}")
        if self.problems:
            lines.append("Problems:")
            lines.extend(f"- {problem}" for problem in self.problems)
        else:
            lines.append("Problems: none")
        return "\n".join(lines)


def _render(interpretation: Interpretation) -> str:
    """Render one interpretation for the text report."""
    if interpretation.error is not None:
        return f"ERROR ({interpretation.error})"
    return t.cast(str, interpretation.normalized)


def _percent_normalize(value: str, *, context: str) -> str:
    """Decode unreserved octets and uppercase all other escapes."""
    if re.search(r"%(?![0-9A-Fa-f]{2})", value):
        raise ValueError(f"invalid percent escape in {context}")

    def replace(match: t.Match[str]) -> str:
        """Decode one percent-encoded octet."""
        character = chr(int(match.group(0)[1:], 16))
        if character in _UNRESERVED:
            return character
        return match.group(0).upper()

    return normalizers.PERCENT_MATCHER.sub(replace, value)


def _decode_host_escapes(host: str) -> str:
    """Decode only unreserved octets in a reg-name host."""
    if re.search(r"%(?![0-9A-Fa-f]{2})", host):
        raise ValueError("invalid percent escape in host")

    def replace(match: t.Match[str]) -> str:
        """Decode one host octet or reject a reserved encoding."""
        character = chr(int(match.group(0)[1:], 16))
        if character not in _UNRESERVED:
            raise ValueError(
                "host contains a percent-encoded reserved character"
            )
        return character

    return normalizers.PERCENT_MATCHER.sub(replace, host)


def _normalize_candidate_host(host: str) -> str:  # noqa: C901
    """Normalize a reg-name or IP-literal host safely."""
    if host.startswith("[") and host.endswith("]"):
        return normalizers.normalize_host(host)

    host = _decode_host_escapes(host)
    if any(ord(character) > 127 for character in host):
        try:
            import idna
        except ImportError as exc:  # pragma: no cover - dependency is optional
            raise ValueError(
                "Unicode host requires the optional 'idna' dependency"
            ) from exc
        try:
            host = idna.encode(
                host.lower(), strict=True, std3_rules=True
            ).decode("ascii")
        except idna.IDNAError as exc:
            raise ValueError(f"invalid internationalized host: {exc}") from exc

    host = host.lower()
    if host.endswith("."):
        host = host[:-1]
    if not host:
        raise ValueError("empty host")
    return host


def _candidate_authority(  # noqa: C901
    reference: URIReference,
    scheme: str,
    has_authority: bool,
) -> t.Optional[str]:
    """Normalize an authority while rejecting ambiguous input."""
    authority = reference.authority
    if authority is None:
        if not has_authority:
            if scheme in _EMPTY_PATH_EQUIVALENT:
                raise ValueError("scheme requires a host")
            return None
        authority = ""
    if authority == "":
        if scheme in _EMPTY_PATH_EQUIVALENT:
            raise ValueError("scheme requires a host")
        return ""

    info: t.Dict[str, t.Optional[str]]
    try:
        info = dict(reference.authority_info())
    except exceptions.InvalidAuthority as exc:
        if not any(ord(character) > 127 for character in authority):
            raise ValueError("authority cannot be split safely") from exc
        userinfo, host, port = split_authority(authority)
        info = {"userinfo": userinfo, "host": host, "port": port}

    host = info["host"]
    if host is None:  # pragma: no cover - the matcher yields an empty host
        raise ValueError("authority has no host")
    host = _normalize_candidate_host(host)

    result = ""
    userinfo = info["userinfo"]
    if userinfo is not None:
        result += _percent_normalize(userinfo, context="userinfo") + "@"
    result += host

    port = info["port"]
    if port is not None:
        if not port.isdigit():
            raise ValueError("port is not numeric")
        port_number = int(port, 10)
        if not 0 <= port_number <= 65535:
            raise ValueError("port is outside the valid range")
        normalized_port = str(port_number)
        if normalized_port != _DEFAULT_PORTS.get(scheme):
            result += ":" + normalized_port

    return result


def strict_normalize_uri(uri: str) -> str:  # noqa: C901
    """Normalize ``uri`` with a fail-closed candidate rule set.

    The candidate applies case normalization, decodes percent-encoded
    unreserved characters before removing dot segments, normalizes default
    ports, and uses an empty root path for schemes that define one.  Inputs
    that cannot be interpreted unambiguously raise :class:`ValueError` rather
    than being silently rewritten.
    """
    reference = uri_reference(uri)
    if reference.scheme is None:
        raise ValueError("an absolute URI with a scheme is required")
    scheme = normalizers.normalize_scheme(reference.scheme)
    authority = _candidate_authority(
        reference,
        scheme,
        has_authority=bool(_AUTHORITY_PREFIX.match(uri)),
    )

    path = reference.path or ""
    path = _percent_normalize(path, context="path")
    path = normalizers.remove_dot_segments(path)
    if authority is not None and not path and scheme in _EMPTY_PATH_EQUIVALENT:
        path = "/"

    query = reference.query
    if query is not None:
        query = _percent_normalize(query, context="query")
    fragment = reference.fragment
    if fragment is not None:
        fragment = _percent_normalize(fragment, context="fragment")

    parts = [scheme, ":"]
    if authority is not None:
        parts.extend(["//", authority])
    if path:
        parts.append(path)
    if query is not None:
        parts.extend(["?", query])
    if fragment is not None:
        parts.extend(["#", fragment])
    return "".join(parts)


def _interpret(
    rule: str,
    original: str,
    normalizer: t.Callable[[str], str],
) -> Interpretation:
    try:
        normalized = normalizer(original)
    except Exception as exc:  # noqa: BLE001 - failures are report data
        return Interpretation(
            rule=rule,
            original=original,
            normalized=None,
            error=f"{type(exc).__name__}: {exc}",
        )

    reference = uri_reference(normalized)
    return Interpretation(
        rule=rule,
        original=original,
        normalized=normalized,
        scheme=reference.scheme,
        host=reference.host,
        port=reference.port,
        path=reference.path,
        query=reference.query,
        fragment=reference.fragment,
    )


def _host_matches(host: str, pattern: str) -> bool:
    host = host.lower().rstrip(".")
    pattern = pattern.lower().rstrip(".")
    if pattern.startswith("*."):
        suffix = pattern[1:]
        return host.endswith(suffix) and host != suffix[1:]
    return host == pattern


def _approval(
    entry: NormalizationEntry,
    approved_hosts: t.Tuple[str, ...],
) -> t.Tuple[t.Optional[bool], str]:
    if not approved_hosts:
        return None, "no approved-host policy supplied"
    host = entry.candidate.host
    if entry.candidate.error is not None:
        return False, "candidate normalization failed"
    if host is None:
        return False, "candidate URI has no host"
    if any(_host_matches(host, pattern) for pattern in approved_hosts):
        return True, f"host {host!r} is approved"
    return False, f"host {host!r} is not approved"


def build_report(  # noqa: C901
    cases: t.Iterable[NormalizationCase],
    approved_hosts: t.Iterable[str] = (),
    *,
    legacy_normalizer: t.Callable[[str], str] = normalize_uri,
    candidate_normalizer: t.Callable[[str], str] = strict_normalize_uri,
) -> NormalizationReport:
    """Build an offline legacy-vs-candidate normalization report.

    Every case must carry its original input.  Missing originals raise
    :class:`MissingOriginalValueError` before any normalization happens so the
    caller can supply the data instead of receiving a lossy report.
    """
    case_list = tuple(cases)
    missing = [
        case.name or f"case {index}"
        for index, case in enumerate(case_list, start=1)
        if case.original is None or not case.original.strip()
    ]
    if missing:
        raise MissingOriginalValueError(missing)

    names = [case.name for case in case_list]
    if len(names) != len(set(names)):
        raise ValueError("case names must be unique")

    approved = tuple(approved_hosts)
    entries: list[NormalizationEntry] = []
    problems: list[str] = []
    for case in case_list:
        original = t.cast(str, case.original)
        entry = NormalizationEntry(
            name=case.name,
            original=original,
            group=case.group,
            legacy=_interpret("legacy", original, legacy_normalizer),
            candidate=_interpret("candidate", original, candidate_normalizer),
        )
        approved_status, reason = _approval(entry, approved)
        entry = NormalizationEntry(
            name=entry.name,
            original=entry.original,
            group=entry.group,
            legacy=entry.legacy,
            candidate=entry.candidate,
            approved=approved_status,
            approval_reason=reason,
        )
        entries.append(entry)

        if entry.legacy.error is not None:
            problems.append(f"{entry.name}: legacy {entry.legacy.error}")
        if entry.candidate.error is not None:
            problems.append(f"{entry.name}: {entry.candidate.error}")
        elif approved_status is False:
            problems.append(f"{entry.name}: {reason}")

    groups: dict[str, list[NormalizationEntry]] = {}
    for entry in entries:
        if entry.group is not None:
            groups.setdefault(entry.group, []).append(entry)
    for group, members in groups.items():
        normalized = {
            member.candidate.normalized
            for member in members
            if member.candidate.normalized is not None
        }
        if len(normalized) > 1:
            problems.append(
                f"equivalence group {group!r} does not converge: "
                + ", ".join(sorted(t.cast(str, value) for value in normalized))
            )

    return NormalizationReport(
        entries=tuple(entries),
        approved_hosts=approved,
        problems=tuple(problems),
    )


def load_manifest(  # noqa: C901
    path: str,
) -> t.Tuple[t.Tuple[NormalizationCase, ...], t.Tuple[str, ...]]:
    """Load cases and approved hosts from a JSON manifest."""
    with open(path, encoding="utf-8") as manifest_file:
        data = json.load(manifest_file)
    if not isinstance(data, dict):
        raise ValueError("manifest must be a JSON object")
    raw_cases = data.get("cases")
    if not isinstance(raw_cases, list):
        raise ValueError("manifest must contain a 'cases' list")

    cases: list[NormalizationCase] = []
    for index, raw_case in enumerate(raw_cases, start=1):
        if not isinstance(raw_case, dict):
            raise ValueError(f"case {index} must be a JSON object")
        name = raw_case.get("name") or f"case-{index}"
        if not isinstance(name, str):
            raise ValueError(f"case {index} has a non-string name")
        original = raw_case.get("original")
        if original is not None and not isinstance(original, str):
            raise ValueError(f"case {index} has a non-string original")
        group = raw_case.get("group")
        if group is not None and not isinstance(group, str):
            raise ValueError(f"case {index} has a non-string group")
        cases.append(
            NormalizationCase(name=name, original=original, group=group)
        )

    raw_hosts = data.get("approved_hosts", [])
    if not isinstance(raw_hosts, list) or not all(
        isinstance(host, str) for host in raw_hosts
    ):
        raise ValueError("approved_hosts must be a list of strings")
    return tuple(cases), tuple(raw_hosts)


def main(argv: t.Optional[t.Sequence[str]] = None) -> int:
    """Run the compatibility report from a JSON manifest."""
    parser = argparse.ArgumentParser(
        description="Build an offline URI normalization compatibility report."
    )
    parser.add_argument("manifest", help="Path to the JSON manifest")
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="Output format (default: text)",
    )
    parser.add_argument(
        "--output",
        help="Write the report to this path instead of standard output",
    )
    parser.add_argument(
        "--fail-on-change",
        action="store_true",
        help="Exit non-zero when legacy and candidate values differ",
    )
    args = parser.parse_args(argv)

    try:
        cases, approved_hosts = load_manifest(args.manifest)
        report = build_report(cases, approved_hosts)
    except (OSError, ValueError) as exc:
        print(f"Unable to build normalization report: {exc}")
        return 2

    rendered = report.to_json() if args.format == "json" else report.to_text()
    if args.output:
        with open(args.output, "w", encoding="utf-8") as output_file:
            output_file.write(rendered + "\n")
    else:
        print(rendered)

    if not report.ok:
        return 1
    if args.fail_on_change and any(entry.changed for entry in report.entries):
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
