from __future__ import annotations

import base64
import hashlib
import html
import re
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import TYPE_CHECKING, Any, Callable, Union
from urllib.parse import urlsplit

from csp.constants import HEADER

if TYPE_CHECKING:
    from django.http import HttpResponseBase


SRI_ALGORITHMS = ("sha256", "sha384", "sha512")

DigestInput = Union[str, bytes, Mapping[str, Union[str, bytes]], Sequence[Union[str, bytes]]]
PolicyInput = Union[str, Mapping[str, Any], None]


class ScriptIntegrityError(Exception):
    """Raised when a report contains one or more integrity problems."""

    def __init__(self, report: IntegrityReport) -> None:
        self.report = report
        super().__init__(report.summary())


@dataclass(frozen=True)
class TemplateRegistration:
    """A template source registered for build-time script checking."""

    source: str
    policy: PolicyInput = None


TemplateRegistry = Mapping[str, Union[str, TemplateRegistration]]


@dataclass(frozen=True)
class ScriptProblem:
    phase: str
    code: str
    message: str
    template: str | None = None
    position: int = 0
    line: int = 0
    column: int = 0
    src: str | None = None

    @property
    def location(self) -> str:
        if self.template is None:
            return f"response:{self.line}:{self.column}"
        return f"{self.template}:{self.line}:{self.column}"

    def __str__(self) -> str:
        return f"[{self.phase}] {self.location}: {self.message}"


@dataclass(frozen=True)
class IntegrityReport:
    problems: tuple[ScriptProblem, ...] = field(default_factory=tuple)

    @property
    def ok(self) -> bool:
        return not self.problems

    def __iter__(self) -> Iterator[ScriptProblem]:
        return iter(self.problems)

    def __len__(self) -> int:
        return len(self.problems)

    def merge(self, other: IntegrityReport) -> IntegrityReport:
        return IntegrityReport(self.problems + other.problems)

    def summary(self) -> str:
        if self.ok:
            return "script integrity checks passed"
        return "\n".join(str(problem) for problem in self.problems)

    def raise_for_errors(self) -> None:
        if self.problems:
            raise ScriptIntegrityError(self)


@dataclass(frozen=True)
class _ScriptPolicy:
    sources: frozenset[str] | None
    require_sri: bool


@dataclass(frozen=True)
class _ScriptTag:
    src: str | None
    integrity: str | None
    offset: int
    line: int
    column: int
    dynamic_src: bool = False
    dynamic_integrity: bool = False


_RAW_SCRIPT_RE = re.compile(r"<script\b[^>]*>", re.IGNORECASE | re.DOTALL)
_TEMPLATE_SCRIPT_RE = re.compile(r"{%-?\s*script\b(.*?)-?%}", re.DOTALL)
_TEMPLATE_SCRIPT_BLOCK_RE = re.compile(
    r"({%-?\s*script\b.*?-?%})(.*?)({%-?\s*endscript\s*-?%})",
    re.DOTALL,
)
_RAW_SCRIPT_BLOCK_RE = re.compile(r"(<script\b[^>]*>)(.*?)(</script\s*>)", re.IGNORECASE | re.DOTALL)
_TEMPLATE_KWARG_RE = re.compile(
    r"([A-Za-z_][\w-]*)\s*=\s*(?:\"([^\"]*)\"|'([^']*)'|([^\s]+))",
    re.DOTALL,
)
_INCLUDE_RE = re.compile(
    r"{%-?\s*include\s+(?:\"([^\"]+)\"|'([^']+)'|([^\s%]+))",
    re.DOTALL,
)
_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
_DJANGO_COMMENT_RE = re.compile(r"{#.*?#}", re.DOTALL)
_SRI_TOKEN_RE = re.compile(r"^(sha256|sha384|sha512)-([A-Za-z0-9+/=_-]+)$")
_TEMPLATE_EXPRESSION_RE = re.compile(r"({{|{%|{#)")


class _StartTagParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.attrs: dict[str, str] | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() == "script":
            self.attrs = {key.lower(): value if value is not None else "" for key, value in attrs}


def sri_digest(data: bytes, algorithm: str = "sha384") -> str:
    """Return an SRI token for *data* without fetching a resource."""

    if algorithm not in SRI_ALGORITHMS:
        raise ValueError(f"unsupported SRI algorithm: {algorithm}")
    digest = hashlib.new(algorithm, data).digest()
    return f"{algorithm}-{base64.b64encode(digest).decode('ascii')}"


def integrity_matches(integrity: str | None, expected: DigestInput) -> bool:
    """Return whether the strongest digest in *integrity* matches *expected*.

    Browsers validate the strongest algorithm present in an ``integrity``
    attribute. This mirror of that rule prevents a valid SHA-256 token from
    masking a bad SHA-384 token in the same attribute.
    """

    if not integrity:
        return False
    observed = _parse_integrity_tokens(integrity)
    if not observed:
        return False
    expected_tokens = _expected_tokens(expected)
    strongest = max(observed, key=lambda token: SRI_ALGORITHMS.index(token[0]))[0]
    return any(algorithm == strongest and token in expected_tokens for algorithm, token in observed)


def parse_policy(policy: PolicyInput) -> Mapping[str, tuple[str, ...]]:
    """Normalize a CSP string or Django-style directives mapping."""

    if policy is None:
        return {}
    if isinstance(policy, str):
        directives: dict[str, tuple[str, ...]] = {}
        for part in policy.split(";"):
            words = part.strip().split()
            if not words:
                continue
            directives[words[0].lower()] = tuple(words[1:])
        return directives
    if not isinstance(policy, Mapping):
        raise TypeError("policy must be a CSP string, a directives mapping, or None")

    raw = policy.get("DIRECTIVES", policy)
    if not isinstance(raw, Mapping):
        raise TypeError("DIRECTIVES policy value must be a mapping")
    directives = {}
    for key, value in raw.items():
        if value is None:
            continue
        directives[str(key).lower()] = _coerce_directive_values(value)
    return directives


def build_check(
    template_registry: TemplateRegistry,
    resource_digests: Mapping[str, DigestInput],
    policy: PolicyInput = None,
    *,
    self_origin: str | None = None,
    renderer: Callable[[str, str], str | bytes] | None = None,
) -> IntegrityReport:
    """Check registered template sources before a response is assembled.

    The registry maps template names to source text. Every external script in
    every registered fragment must be registered in *resource_digests*, allowed
    by the policy, and carry the expected SRI token. Includes are checked for
    registered fragment names so replacing an included fragment cannot silently
    escape review.
    """

    problems: list[ScriptProblem] = []
    for name, registration in template_registry.items():
        if isinstance(registration, TemplateRegistration):
            source = registration.source
            fragment_policy = registration.policy if registration.policy is not None else policy
        else:
            source = registration
            fragment_policy = policy

        if not isinstance(source, str):
            raise TypeError(f"template {name!r} must be a string or TemplateRegistration")

        rendered = renderer(name, source) if renderer is not None else source
        text = _to_text(rendered)
        text = _blank_comments(text)

        text = _mask_template_script_bodies(text)
        text = _mask_raw_script_bodies(text)
        if renderer is None:
            problems.extend(_check_includes(name, text, template_registry))

        for position, tag in enumerate(_iter_script_tags(text), start=1):
            problems.extend(
                _check_tag(
                    tag,
                    phase="build",
                    template=name,
                    position=position,
                    resource_digests=resource_digests,
                    policy=parse_policy(fragment_policy),
                    self_origin=self_origin,
                )
            )

    return IntegrityReport(tuple(problems))


def response_check(
    response: HttpResponseBase | str | bytes,
    resource_digests: Mapping[str, DigestInput],
    policy: PolicyInput = None,
    *,
    fragments: Sequence[tuple[str, str | bytes]] | Mapping[str, str | bytes] | None = None,
    self_origin: str | None = None,
    require_policy_header: bool = False,
) -> IntegrityReport:
    """Check the scripts that were actually rendered into a response.

    ``fragments`` may be supplied as ``(name, rendered_content)`` pairs in load
    order. Their offsets in the response are used to attribute a problem to the
    fragment that produced it, which makes replaced fragments and reordered
    includes report the failing position rather than only the final HTML.

    If *policy* is omitted, the response's Content-Security-Policy header is
    used. If both are supplied, the script-relevant directives must agree.
    """

    text = _response_text(response)
    header_policy = _response_header(response, HEADER)
    effective_policy = policy if policy is not None else header_policy
    problems: list[ScriptProblem] = []

    if require_policy_header and not header_policy:
        problems.append(
            ScriptProblem(
                phase="response",
                code="policy-missing",
                message="response has no Content-Security-Policy header",
            )
        )
    elif policy is not None and header_policy:
        expected = _script_policy(parse_policy(policy))
        delivered = _script_policy(parse_policy(header_policy))
        if expected != delivered:
            problems.append(
                ScriptProblem(
                    phase="response",
                    code="policy-mismatch",
                    message="response CSP script directives do not match the expected policy",
                )
            )

    ranges = _fragment_ranges(text, fragments)
    parsed_policy = parse_policy(effective_policy)
    for position, tag in enumerate(_iter_script_tags(text), start=1):
        template = _fragment_for_offset(ranges, tag.offset)
        problems.extend(
            _check_tag(
                tag,
                phase="response",
                template=template,
                position=position,
                resource_digests=resource_digests,
                policy=parsed_policy,
                self_origin=self_origin,
            )
        )

    return IntegrityReport(tuple(problems))


def check(
    response: HttpResponseBase | str | bytes,
    template_registry: TemplateRegistry,
    resource_digests: Mapping[str, DigestInput],
    policy: PolicyInput = None,
    *,
    fragments: Sequence[tuple[str, str | bytes]] | Mapping[str, str | bytes] | None = None,
    self_origin: str | None = None,
    require_policy_header: bool = False,
) -> IntegrityReport:
    """Run the build check and then the rendered-response check."""

    return build_check(
        template_registry,
        resource_digests,
        policy,
        self_origin=self_origin,
    ).merge(
        response_check(
            response,
            resource_digests,
            policy,
            fragments=fragments,
            self_origin=self_origin,
            require_policy_header=require_policy_header,
        )
    )


class ScriptIntegrityChecker:
    """Reusable build-time and response-time SRI checker."""

    def __init__(
        self,
        template_registry: TemplateRegistry,
        resource_digests: Mapping[str, DigestInput],
        policy: PolicyInput = None,
        *,
        self_origin: str | None = None,
    ) -> None:
        self.template_registry = template_registry
        self.resource_digests = resource_digests
        self.policy = policy
        self.self_origin = self_origin

    def build_check(self, *, renderer: Callable[[str, str], str | bytes] | None = None) -> IntegrityReport:
        return build_check(
            self.template_registry,
            self.resource_digests,
            self.policy,
            self_origin=self.self_origin,
            renderer=renderer,
        )

    def response_check(
        self,
        response: HttpResponseBase | str | bytes,
        *,
        fragments: Sequence[tuple[str, str | bytes]] | Mapping[str, str | bytes] | None = None,
        require_policy_header: bool = False,
    ) -> IntegrityReport:
        return response_check(
            response,
            self.resource_digests,
            self.policy,
            fragments=fragments,
            self_origin=self.self_origin,
            require_policy_header=require_policy_header,
        )

    def check(
        self,
        response: HttpResponseBase | str | bytes,
        *,
        fragments: Sequence[tuple[str, str | bytes]] | Mapping[str, str | bytes] | None = None,
        require_policy_header: bool = False,
    ) -> IntegrityReport:
        return check(
            response,
            self.template_registry,
            self.resource_digests,
            self.policy,
            fragments=fragments,
            self_origin=self.self_origin,
            require_policy_header=require_policy_header,
        )


def _check_tag(
    tag: _ScriptTag,
    *,
    phase: str,
    template: str | None,
    position: int,
    resource_digests: Mapping[str, DigestInput],
    policy: Mapping[str, tuple[str, ...]],
    self_origin: str | None,
) -> list[ScriptProblem]:
    problems: list[ScriptProblem] = []

    def add(code: str, message: str) -> None:
        problems.append(
            ScriptProblem(
                phase=phase,
                code=code,
                message=message,
                template=template,
                position=position,
                line=tag.line,
                column=tag.column,
                src=tag.src,
            )
        )

    if tag.dynamic_src:
        add("unresolved-source", "script source is a template expression and cannot be checked")
        return problems
    if not tag.src:
        return problems

    script_policy = _script_policy(policy)
    allowed = script_policy.sources is None or any(_source_allows(source, tag.src, self_origin) for source in script_policy.sources)
    if not allowed:
        add("policy-denied", f"script source {tag.src!r} is not allowed by the response CSP")

    expected = resource_digests.get(tag.src)
    if expected is None:
        add("unregistered-source", f"script source {tag.src!r} has no reviewed resource digest")
        return problems

    if tag.dynamic_integrity:
        add("unresolved-integrity", "script integrity is a template expression and cannot be checked")
        return problems
    if not tag.integrity:
        add("missing-integrity", f"reviewed script {tag.src!r} has no integrity attribute")
        return problems

    observed = _parse_integrity_tokens(tag.integrity)
    if not observed:
        add("invalid-integrity", f"script {tag.src!r} has a malformed integrity attribute")
        return problems

    try:
        matches = integrity_matches(tag.integrity, expected)
    except ValueError as exc:
        add("invalid-expected-digest", f"invalid digest for {tag.src!r}: {exc}")
        return problems
    if not matches:
        add("integrity-mismatch", f"script {tag.src!r} integrity does not match the reviewed digest")

    return problems


def _script_policy(policy: Mapping[str, tuple[str, ...]]) -> _ScriptPolicy:
    sources: tuple[str, ...] | None = None
    for directive in ("script-src-elem", "script-src", "default-src"):
        if directive in policy:
            sources = policy[directive]
            break
    require_sri = "script" in {value.lower() for value in policy.get("require-sri-for", ())}
    return _ScriptPolicy(frozenset(sources) if sources is not None else None, require_sri)


def _coerce_directive_values(value: Any) -> tuple[str, ...]:
    if isinstance(value, bool):
        return ("script",) if value else ()
    if isinstance(value, str):
        return (value,)
    if isinstance(value, (list, tuple, set, frozenset)):
        return tuple(str(item) for item in value)
    return (str(value),)


def _parse_integrity_tokens(integrity: str) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    for raw_token in integrity.split():
        match = _SRI_TOKEN_RE.match(raw_token)
        if match:
            tokens.append((match.group(1), match.group(0)))
    return tokens


def _expected_tokens(expected: DigestInput) -> set[str]:
    if isinstance(expected, str):
        tokens = {token for token in expected.split() if token}
        for token in tokens:
            if not _SRI_TOKEN_RE.match(token):
                raise ValueError(f"not an SRI token: {token!r}")
        return tokens
    if isinstance(expected, bytes):
        algorithm = {32: "sha256", 48: "sha384", 64: "sha512"}.get(len(expected))
        if algorithm is None:
            raise ValueError("raw digest bytes must be 32, 48, or 64 bytes")
        return {f"{algorithm}-{base64.b64encode(expected).decode('ascii')}"}
    if isinstance(expected, Mapping):
        tokens: set[str] = set()
        for algorithm, value in expected.items():
            algorithm = str(algorithm).lower()
            if algorithm not in SRI_ALGORITHMS:
                raise ValueError(f"unsupported SRI algorithm: {algorithm}")
            if isinstance(value, bytes):
                value = base64.b64encode(value).decode("ascii")
            tokens.add(f"{algorithm}-{value}")
        return tokens
    if isinstance(expected, Sequence):
        tokens = set()
        for item in expected:
            tokens.update(_expected_tokens(item))
        return tokens
    raise ValueError(f"unsupported digest value: {expected!r}")


def _source_allows(source: str, url: str, self_origin: str | None) -> bool:
    source = source.strip()
    if not source:
        return False
    lowered = source.lower()
    if lowered in ("'none'", "none"):
        return False
    if lowered in ("'self'", "self"):
        return _is_same_origin(url, self_origin)
    if lowered == "*":
        return urlsplit(url).scheme.lower() in ("http", "https", "ws", "wss")
    if source.startswith("'"):
        return False
    if source.endswith(":") and ":" not in source[:-1]:
        return urlsplit(url).scheme.lower() == source[:-1].lower()

    try:
        parsed_url = urlsplit(url)
        parsed_source = urlsplit(source if "://" in source else f"//{source}")
        source_port = parsed_source.port
        url_port = parsed_url.port
    except ValueError:
        return False
    if not parsed_url.scheme:
        return False
    if not parsed_source.hostname:
        return False
    if parsed_source.scheme and parsed_url.scheme.lower() != parsed_source.scheme.lower():
        return False
    if parsed_url.hostname is None:
        return False

    source_host = parsed_source.hostname.lower()
    url_host = parsed_url.hostname.lower()
    if source_host.startswith("*."):
        suffix = source_host[2:]
        if not url_host.endswith(f".{suffix}"):
            return False
    elif source_host.startswith("*"):
        if not url_host.endswith(source_host[1:]):
            return False
    elif source_host != url_host:
        return False

    if source_port is not None and source_port != url_port:
        return False

    source_path = parsed_source.path or ""
    if source_path and source_path != "/":
        if source_path.endswith("/"):
            if not parsed_url.path.startswith(source_path):
                return False
        elif parsed_url.path != source_path:
            return False
    return True


def _is_same_origin(url: str, self_origin: str | None) -> bool:
    parsed_url = urlsplit(url)
    if not parsed_url.scheme and not parsed_url.netloc:
        return True
    if not self_origin:
        return False
    parsed_self = urlsplit(self_origin)
    return (
        parsed_url.scheme.lower() == parsed_self.scheme.lower()
        and (parsed_url.hostname or "").lower() == (parsed_self.hostname or "").lower()
        and _effective_port(parsed_url) == _effective_port(parsed_self)
    )


def _effective_port(parsed: Any) -> int | None:
    try:
        port = parsed.port
    except ValueError:
        return None
    if port is not None:
        return port
    return {"http": 80, "https": 443, "ws": 80, "wss": 443}.get(parsed.scheme.lower())


def _check_includes(name: str, text: str, registry: TemplateRegistry) -> list[ScriptProblem]:
    problems: list[ScriptProblem] = []
    for match in _INCLUDE_RE.finditer(text):
        include_name = next(group for group in match.groups() if group is not None)
        if include_name in registry:
            continue
        line, column = _line_col(text, match.start())
        problems.append(
            ScriptProblem(
                phase="build",
                code="unregistered-include",
                message=f"included fragment {include_name!r} is not in the template registry",
                template=name,
                line=line,
                column=column,
            )
        )
    return problems


def _iter_script_tags(text: str) -> Iterator[_ScriptTag]:
    text = _mask_raw_script_bodies(text)
    candidates: list[tuple[int, _ScriptTag]] = []
    for match in _RAW_SCRIPT_RE.finditer(text):
        attrs = _parse_html_attrs(match.group(0))
        src = attrs.get("src")
        integrity = attrs.get("integrity")
        line, column = _line_col(text, match.start())
        candidates.append(
            (
                match.start(),
                _ScriptTag(
                    src=src,
                    integrity=integrity,
                    offset=match.start(),
                    line=line,
                    column=column,
                    dynamic_src=_is_template_expression(src),
                    dynamic_integrity=_is_template_expression(integrity),
                ),
            )
        )

    for match in _TEMPLATE_SCRIPT_RE.finditer(text):
        attrs, unquoted = _parse_template_kwargs(match.group(1))
        src = attrs.get("src")
        integrity = attrs.get("integrity")
        line, column = _line_col(text, match.start())
        candidates.append(
            (
                match.start(),
                _ScriptTag(
                    src=src,
                    integrity=integrity,
                    offset=match.start(),
                    line=line,
                    column=column,
                    dynamic_src="src" in unquoted or _is_template_expression(src),
                    dynamic_integrity="integrity" in unquoted or _is_template_expression(integrity),
                ),
            )
        )

    for _, tag in sorted(candidates, key=lambda item: item[0]):
        yield tag


def _parse_html_attrs(tag: str) -> dict[str, str]:
    parser = _StartTagParser()
    try:
        parser.feed(tag)
        parser.close()
    except Exception:
        return {}
    return parser.attrs or {}


def _parse_template_kwargs(text: str) -> tuple[dict[str, str], set[str]]:
    attrs: dict[str, str] = {}
    unquoted: set[str] = set()
    for match in _TEMPLATE_KWARG_RE.finditer(text):
        key = match.group(1).lower()
        quoted_value = match.group(2) if match.group(2) is not None else match.group(3)
        if quoted_value is None:
            attrs[key] = html.unescape(match.group(4))
            unquoted.add(key)
        else:
            attrs[key] = html.unescape(quoted_value)
    return attrs, unquoted


def _is_template_expression(value: str | None) -> bool:
    return bool(value and _TEMPLATE_EXPRESSION_RE.search(value))


def _mask_template_script_bodies(text: str) -> str:
    def mask(match: re.Match[str]) -> str:
        body = match.group(2)
        return match.group(1) + _blank(body) + match.group(3)

    return _TEMPLATE_SCRIPT_BLOCK_RE.sub(mask, text)


def _mask_raw_script_bodies(text: str) -> str:
    def mask(match: re.Match[str]) -> str:
        return match.group(1) + _blank(match.group(2)) + match.group(3)

    return _RAW_SCRIPT_BLOCK_RE.sub(mask, text)


def _blank_comments(text: str) -> str:
    text = _HTML_COMMENT_RE.sub(lambda match: _blank(match.group(0)), text)
    return _DJANGO_COMMENT_RE.sub(lambda match: _blank(match.group(0)), text)


def _blank(text: str) -> str:
    return "".join("\n" if char == "\n" else " " for char in text)


def _line_col(text: str, offset: int) -> tuple[int, int]:
    line = text.count("\n", 0, offset) + 1
    last_newline = text.rfind("\n", 0, offset)
    return line, offset - last_newline


def _response_text(response: HttpResponseBase | str | bytes) -> str:
    if isinstance(response, str):
        return response
    if isinstance(response, bytes):
        return response.decode("utf-8", errors="replace")
    content = getattr(response, "content", None)
    if content is None:
        raise TypeError("response must be a Django response, str, or bytes")
    if isinstance(content, str):
        return content
    charset = getattr(response, "charset", "utf-8") or "utf-8"
    return content.decode(charset, errors="replace")


def _to_text(value: str | bytes) -> str:
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value


def _response_header(response: HttpResponseBase | str | bytes, name: str) -> str | None:
    if isinstance(response, (str, bytes)):
        return None
    getter = getattr(response, "get", None)
    if getter is None:
        return None
    value = getter(name)
    return str(value) if value is not None else None


def _fragment_ranges(
    text: str,
    fragments: Sequence[tuple[str, str | bytes]] | Mapping[str, str | bytes] | None,
) -> list[tuple[int, int, str]]:
    if fragments is None:
        return []
    items: Iterable[tuple[str, str | bytes]]
    items = fragments.items() if isinstance(fragments, Mapping) else fragments
    ranges: list[tuple[int, int, str]] = []
    cursor = 0
    for name, content in items:
        fragment = _to_text(content)
        start = text.find(fragment, cursor)
        if start < 0:
            start = text.find(fragment.strip(), cursor)
        if start < 0:
            continue
        end = start + len(fragment)
        ranges.append((start, end, name))
        cursor = end
    return ranges


def _fragment_for_offset(ranges: Sequence[tuple[int, int, str]], offset: int) -> str | None:
    for start, end, name in ranges:
        if start <= offset < end:
            return name
    return None
