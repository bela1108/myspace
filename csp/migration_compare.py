"""Compare django-csp pre-4.0 ``CSP_*`` settings with the 4.0 dict format.

This is a pre-deployment workbench for the settings migration documented in
``docs/migration-guide.rst``. Both configurations are driven through the real
``csp.middleware.CSPMiddleware`` and decorator pipeline using the existing Django
test settings (``csp.tests.settings``) and ``django.test.RequestFactory``. No
browser and no external service is involved.

Three migration semantics are kept explicitly distinct:

* explicit directives folded one-to-one from the old ``CSP_*`` settings;
* explicit empty policies (``CSP_X = []`` -> ``"x-src": []``), which render as a
  bare directive with an empty source list and do NOT inherit ``default-src``;
* inheritance, both the CSP ``default-src`` fallback for absent fetch directives
  and the append/merge performed by ``@csp_update`` and stacked decorators.

The worked example ships one deliberately bad translation in
:data:`NAIVE_NEW_POLICY`: the ``script-src`` sources are copied verbatim from
``CSP_SCRIPT_SRC`` (so the entry looks identical), but the old
``CSP_INCLUDE_NONCE_IN`` coupling is not folded into the ``NONCE`` sentinel. The
comparator reports the resulting header drift on a view that generates a
nonce. :data:`CORRECTED_NEW_POLICY` is the faithful fold produced by
:func:`fold_legacy_to_new` and matches the legacy behaviour in every scenario.
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import re
import sys
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field
from functools import wraps
from typing import TYPE_CHECKING, Any, Callable

from django.http import HttpResponse
from django.test import RequestFactory
from django.test.utils import override_settings

from csp.checks import OUTDATED_SETTINGS
from csp.constants import HEADER, HEADER_REPORT_ONLY, NONCE, SELF, UNSAFE_INLINE
from csp.decorators import csp, csp_exempt, csp_replace, csp_update
from csp.middleware import CSPMiddleware
from csp.utils import DEFAULT_DIRECTIVES

if TYPE_CHECKING:
    from django.http import HttpRequest

ViewFn = Callable[..., HttpResponse]

KIND_ENFORCED = "enforced"
KIND_REPORT_ONLY = "report-only"
KIND_ABSENT = "absent"

STATUS_MATCH = "match"
STATUS_DRIFT = "drift"

CATEGORY_EXPLICIT = "explicit"
CATEGORY_EXPLICIT_EMPTY = "explicit_empty"
CATEGORY_BOOL = "boolean"
CATEGORY_DEFAULTED = "defaulted"
CATEGORY_INHERIT_DEFAULT = "inherit_default"

CATEGORY_LABELS_ZH: dict[str, str] = {
    CATEGORY_EXPLICIT: "显式配置",
    CATEGORY_EXPLICIT_EMPTY: "显式空策略",
    CATEGORY_BOOL: "布尔指令",
    CATEGORY_DEFAULTED: "缺省项",
    CATEGORY_INHERIT_DEFAULT: "继承 default-src",
    STATUS_MATCH: "一致",
    STATUS_DRIFT: "效果漂移",
}

# Fetch directives that fall back to ``default-src`` when they are absent from
# the header. ``base-uri`` and ``frame-ancestors`` are intentionally excluded
# because the CSP specification does not give them a ``default-src`` fallback.
DEFAULT_SRC_FALLBACK_DIRECTIVES = frozenset(
    {
        "child-src",
        "connect-src",
        "font-src",
        "frame-src",
        "img-src",
        "manifest-src",
        "media-src",
        "object-src",
        "prefetch-src",
        "script-src",
        "style-src",
        "worker-src",
        "script-src-attr",
        "script-src-elem",
        "style-src-attr",
        "style-src-elem",
    }
)

NONCE_TOKEN_RE = re.compile(r"'nonce-[^']*'")
NONCE_PLACEHOLDER = "'nonce-<nonce>'"

# ---------------------------------------------------------------------------
# Worked example: a historical project still using the django-csp < 4 settings.
# ---------------------------------------------------------------------------

LEGACY_CSP_SETTINGS: dict[str, Any] = {
    "CSP_DEFAULT_SRC": ["'self'", "https://cdn.example.net"],
    "CSP_SCRIPT_SRC": ["'self'", "https://js.example.net"],
    "CSP_STYLE_SRC": ["'self'", "https://css.example.net", "'unsafe-inline'"],
    "CSP_IMG_SRC": ["'self'", "data:", "https://img.example.net"],
    # Explicitly configured without 'self': the directive wins over default-src.
    "CSP_FONT_SRC": ["https://fonts.example.net"],
    # Explicit empty policy: renders a bare ``connect-src`` directive.
    "CSP_CONNECT_SRC": [],
    "CSP_FRAME_ANCESTORS": ["'self'"],
    "CSP_BASE_URI": ["'self'"],
    "CSP_UPGRADE_INSECURE_REQUESTS": True,
    "CSP_REPORT_URI": ["/csp-report/"],
    # Old format used a 0..1 fraction; the new format uses 0.0..100.0.
    "CSP_REPORT_PERCENTAGE": 0.25,
    "CSP_EXCLUDE_URL_PREFIXES": ["/admin/", "/internal/"],
    # Removed in 4.0: the nonce must become a NONCE sentinel in script-src.
    "CSP_INCLUDE_NONCE_IN": ["script-src"],
    "CSP_REPORT_ONLY": False,
}

# First-pass translation a team might deploy. The script-src entry is
# textually identical to CSP_SCRIPT_SRC (SELF is exactly "'self'"), but the
# CSP_INCLUDE_NONCE_IN coupling was left as an unrecognised top-level key, so
# the nonce is no longer folded into the directive. This is the planted
# look-alike translation that the comparison is designed to catch.
NAIVE_NEW_POLICY: dict[str, Any] = {
    "EXCLUDE_URL_PREFIXES": ["/admin/", "/internal/"],
    "REPORT_PERCENTAGE": 25.0,
    "INCLUDE_NONCE_IN": ["script-src"],
    "DIRECTIVES": {
        "default-src": [SELF, "https://cdn.example.net"],
        "script-src": [SELF, "https://js.example.net"],
        "style-src": [SELF, "https://css.example.net", UNSAFE_INLINE],
        "img-src": [SELF, "data:", "https://img.example.net"],
        "font-src": ["https://fonts.example.net"],
        "connect-src": [],
        "frame-ancestors": [SELF],
        "base-uri": [SELF],
        "upgrade-insecure-requests": True,
        "report-uri": ["/csp-report/"],
    },
}


@dataclass
class FoldedConfig:
    policy: dict[str, Any]
    report_only: bool


@dataclass
class DirectiveDiff:
    directive: str
    legacy_tokens: list[str]
    candidate_tokens: list[str]
    status: str
    note: str = ""


@dataclass
class ScenarioReport:
    key: str
    title_zh: str
    header_kind: str
    legacy_header: str | None
    candidate_header: str | None
    legacy_directives: dict[str, list[str]]
    candidate_directives: dict[str, list[str]]
    diffs: list[DirectiveDiff] = field(default_factory=list)

    @property
    def drifts(self) -> list[DirectiveDiff]:
        return [diff for diff in self.diffs if diff.status == STATUS_DRIFT]


@dataclass
class ProvenanceItem:
    setting: str
    directive: str
    category: str
    legacy_value: str
    folded_value: str
    note_zh: str


@dataclass
class ComparisonReport:
    candidate_name: str
    scenarios: list[ScenarioReport]
    provenance: list[ProvenanceItem]

    @property
    def drift_count(self) -> int:
        return sum(len(scenario.drifts) for scenario in self.scenarios)

    @property
    def all_match(self) -> bool:
        return self.drift_count == 0

    def scenario(self, key: str) -> ScenarioReport:
        for scenario in self.scenarios:
            if scenario.key == key:
                return scenario
        raise KeyError(f"Unknown scenario: {key}")

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["drift_count"] = self.drift_count
        data["all_match"] = self.all_match
        return data


@dataclass
class SideResult:
    header_kind: str
    header: str | None
    directives: dict[str, list[str]]


@dataclass(frozen=True)
class ScenarioSpec:
    key: str
    title_zh: str
    new_decorators: tuple[ViewFn, ...] = ()
    legacy_decorators: tuple[ViewFn, ...] = ()
    generate_nonce: bool = False
    report_only: bool = False


def legacy_kwarg_to_directive(key: str) -> str:
    """Map an old decorator kwarg such as ``IMG_SRC`` to ``img-src``."""
    return key.lower().replace("_", "-")


def legacy_setting_to_directive(setting_name: str) -> str:
    """Map an old ``CSP_IMG_SRC`` setting name to ``img-src``."""
    return legacy_kwarg_to_directive(setting_name.removeprefix("CSP_"))


def legacy_csp_update(**kwargs: Any) -> ViewFn:
    """Recreate the django-csp <4 ``@csp_update(IMG_SRC=[...])`` call shape."""
    config = {legacy_kwarg_to_directive(key): value for key, value in kwargs.items()}

    def decorator(view: ViewFn) -> ViewFn:
        @wraps(view)
        def wrapped(request: HttpRequest, *args: Any, **kwargs_inner: Any) -> HttpResponse:
            response = view(request, *args, **kwargs_inner)
            response._csp_update = config  # type: ignore[attr-defined]
            return response

        return wrapped

    return decorator


def legacy_csp_replace(**kwargs: Any) -> ViewFn:
    """Recreate the django-csp <4 ``@csp_replace(IMG_SRC=[...])`` call shape."""
    config = {legacy_kwarg_to_directive(key): value for key, value in kwargs.items()}

    def decorator(view: ViewFn) -> ViewFn:
        @wraps(view)
        def wrapped(request: HttpRequest, *args: Any, **kwargs_inner: Any) -> HttpResponse:
            response = view(request, *args, **kwargs_inner)
            response._csp_replace = config  # type: ignore[attr-defined]
            return response

        return wrapped

    return decorator


def legacy_csp_config(config: Mapping[str, Any]) -> ViewFn:
    """Recreate the old ``@csp({'img-src': [...]})`` whole-config override."""

    def decorator(view: ViewFn) -> ViewFn:
        @wraps(view)
        def wrapped(request: HttpRequest, *args: Any, **kwargs_inner: Any) -> HttpResponse:
            response = view(request, *args, **kwargs_inner)
            response._csp_config = dict(config)  # type: ignore[attr-defined]
            return response

        return wrapped

    return decorator


def legacy_csp_exempt() -> ViewFn:
    """Recreate the bare old-style ``@csp_exempt`` marker on the response."""

    def decorator(view: ViewFn) -> ViewFn:
        @wraps(view)
        def wrapped(request: HttpRequest, *args: Any, **kwargs_inner: Any) -> HttpResponse:
            response = view(request, *args, **kwargs_inner)
            response._csp_exempt = True  # type: ignore[attr-defined]
            return response

        return wrapped

    return decorator


SCENARIOS: tuple[ScenarioSpec, ...] = (
    ScenarioSpec("plain", "普通视图（无装饰器）"),
    ScenarioSpec(
        "nonce_view",
        "渲染 nonce 脚本的视图（模板读取 request.csp_nonce）",
        generate_nonce=True,
    ),
    ScenarioSpec(
        "decorator_update",
        "@csp_update 追加来源（旧写法 @csp_update(IMG_SRC=...)）",
        new_decorators=(csp_update({"img-src": ["https://img-deco.example.net"]}),),
        legacy_decorators=(legacy_csp_update(IMG_SRC=["https://img-deco.example.net"]),),
    ),
    ScenarioSpec(
        "decorator_replace",
        "@csp_replace 替换来源（旧写法 @csp_replace(IMG_SRC=...)）",
        new_decorators=(csp_replace({"img-src": ["https://only-img.example.net"]}),),
        legacy_decorators=(legacy_csp_replace(IMG_SRC=["https://only-img.example.net"]),),
    ),
    ScenarioSpec(
        "decorator_update_empty_connect",
        "对显式空 connect-src 执行 @csp_update 合并",
        new_decorators=(csp_update({"connect-src": ["https://api.example.net"]}),),
        legacy_decorators=(legacy_csp_update(CONNECT_SRC=["https://api.example.net"]),),
    ),
    ScenarioSpec(
        "decorator_csp_override",
        "@csp 整体替换视图策略配置（不注入 default-src 默认值）",
        new_decorators=(csp({"font-src": ["https://fonts-view.example.net"]}),),
        legacy_decorators=(legacy_csp_config({"font-src": ["https://fonts-view.example.net"]}),),
    ),
    ScenarioSpec(
        "decorator_stack",
        "堆叠 @csp_replace + @csp_update 的组合效果",
        new_decorators=(
            csp_replace({"img-src": ["https://only-img.example.net"]}),
            csp_update({"script-src": ["https://stacked-js.example.net"]}),
        ),
        legacy_decorators=(
            legacy_csp_replace(IMG_SRC=["https://only-img.example.net"]),
            legacy_csp_update(SCRIPT_SRC=["https://stacked-js.example.net"]),
        ),
    ),
    ScenarioSpec(
        "decorator_exempt",
        "@csp_exempt() 豁免视图（两侧都不应有 CSP 头）",
        new_decorators=(csp_exempt(),),
        legacy_decorators=(legacy_csp_exempt(),),
    ),
    ScenarioSpec(
        "report_only",
        "Report-Only 策略管道（旧 CSP_REPORT_ONLY=True 折叠目标）",
        report_only=True,
    ),
)


def canonicalize_nonce(token: str) -> str:
    """Replace a random nonce source with a stable placeholder."""
    return NONCE_TOKEN_RE.sub(NONCE_PLACEHOLDER, token)


def parse_policy_header(header: str | None) -> dict[str, list[str]]:
    """Parse a CSP header into ``{directive: [tokens]}``.

    Nonce values are canonicalised so two requests with different random
    nonces compare equal. Bare directives (boolean flags such as
    ``upgrade-insecure-requests`` or an explicit empty ``connect-src``) map
    to an empty token list.
    """
    if not header:
        return {}

    parsed: dict[str, list[str]] = {}
    for segment in header.split(";"):
        segment = segment.strip()
        if not segment:
            continue
        name, separator, raw_value = segment.partition(" ")
        tokens: list[str] = []
        if separator:
            for token in raw_value.split():
                token = canonicalize_nonce(token)
                if token not in tokens:
                    tokens.append(token)
        parsed[name] = tokens
    return parsed


def legacy_directive_config(legacy_settings: Mapping[str, Any]) -> dict[str, Any]:
    """Interpret historical ``CSP_*`` settings as a 4.0 directive mapping.

    Unlike :func:`csp.checks.migrate_settings`, this keeps explicit empty
    lists (``CSP_X = []`` is a meaningful bare directive) and folds
    ``CSP_INCLUDE_NONCE_IN`` into the ``NONCE`` sentinel.
    """
    directives: dict[str, Any] = {}
    for setting_name in OUTDATED_SETTINGS:
        if setting_name not in legacy_settings:
            continue
        directive = legacy_setting_to_directive(setting_name)
        value = copy.deepcopy(legacy_settings[setting_name])
        if isinstance(value, (list, tuple, set)):
            value = list(value)
        directives[directive] = value

    for included in legacy_settings.get("CSP_INCLUDE_NONCE_IN", []) or []:
        directive = legacy_kwarg_to_directive(str(included))
        current = directives.setdefault(directive, [])
        if not isinstance(current, list):
            current = [current]
            directives[directive] = current
        if NONCE not in current:
            current.append(NONCE)

    return directives


def fold_legacy_to_new(legacy_settings: Mapping[str, Any]) -> FoldedConfig:
    """Fold old ``CSP_*`` settings into a ``CONTENT_SECURITY_POLICY`` dict."""
    policy: dict[str, Any] = {"DIRECTIVES": legacy_directive_config(legacy_settings)}

    prefixes = legacy_settings.get("CSP_EXCLUDE_URL_PREFIXES")
    if prefixes is not None:
        policy["EXCLUDE_URL_PREFIXES"] = list(prefixes)

    percentage = legacy_settings.get("CSP_REPORT_PERCENTAGE")
    if percentage is not None:
        policy["REPORT_PERCENTAGE"] = float(percentage) * 100.0

    return FoldedConfig(policy=policy, report_only=bool(legacy_settings.get("CSP_REPORT_ONLY", False)))


CORRECTED_NEW_POLICY: dict[str, Any] = fold_legacy_to_new(LEGACY_CSP_SETTINGS).policy


def _repr_value(value: Any) -> str:
    if value is NONCE:
        return "NONCE"
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(_repr_value(item) for item in value) + "]"
    return repr(value)


def _classify_configured(value: Any, directive: str, legacy_settings: Mapping[str, Any]) -> tuple[str, str]:
    if isinstance(value, (list, tuple, set)) and len(value) == 0:
        return (
            CATEGORY_EXPLICIT_EMPTY,
            f"显式空列表：渲染为裸指令 {directive}（空来源列表），不回退继承 default-src",
        )
    if isinstance(value, bool):
        return CATEGORY_BOOL, f"布尔指令 {directive}：True 渲染为裸指令，False 不输出该指令"
    include_nonce_in = legacy_settings.get("CSP_INCLUDE_NONCE_IN", []) or []
    if directive in [legacy_kwarg_to_directive(str(item)) for item in include_nonce_in]:
        return CATEGORY_EXPLICIT, "显式配置；旧 CSP_INCLUDE_NONCE_IN 要求该指令追加 NONCE 哨兵"
    return CATEGORY_EXPLICIT, "显式配置：键名由 CSP_UNDERSCORE 折为小写连字符"


def build_provenance(legacy_settings: Mapping[str, Any], folded_policy: Mapping[str, Any]) -> list[ProvenanceItem]:
    """Classify every legacy directive slot as explicit / empty / defaulted."""
    folded_directives = folded_policy.get("DIRECTIVES", {})
    items: list[ProvenanceItem] = []
    for setting_name in OUTDATED_SETTINGS:
        directive = legacy_setting_to_directive(setting_name)
        if setting_name in legacy_settings:
            value = legacy_settings[setting_name]
            category, note = _classify_configured(value, directive, legacy_settings)
            items.append(
                ProvenanceItem(
                    setting=setting_name,
                    directive=directive,
                    category=category,
                    legacy_value=_repr_value(value),
                    folded_value=_repr_value(folded_directives.get(directive, "<absent>")),
                    note_zh=note,
                )
            )
        elif directive in DEFAULT_SRC_FALLBACK_DIRECTIVES:
            items.append(
                ProvenanceItem(
                    setting=setting_name,
                    directive=directive,
                    category=CATEGORY_INHERIT_DEFAULT,
                    legacy_value="<unset>",
                    folded_value=_repr_value(folded_directives.get(directive, "<absent>")),
                    note_zh="未配置：头部不输出该指令；浏览器按 CSP 回退继承 default-src 来源",
                )
            )
        else:
            items.append(
                ProvenanceItem(
                    setting=setting_name,
                    directive=directive,
                    category=CATEGORY_DEFAULTED,
                    legacy_value="<unset>",
                    folded_value=_repr_value(folded_directives.get(directive, "<absent>")),
                    note_zh="未配置：该指令不使用 default-src 回退，等同于不设置此策略",
                )
            )
    return items


def effective_directive_sources(
    directives: Mapping[str, Sequence[Any]],
) -> dict[str, frozenset[str]]:
    """Resolve browser-visible sources after applying default-src fallback.

    Explicit directives win even when their source list is empty; only
    absent fetch directives inherit the ``default-src`` token set.
    """
    default_sources = frozenset(str(token) for token in directives.get("default-src", ()))
    effective = {directive: frozenset(str(token) for token in tokens) for directive, tokens in directives.items()}
    for directive in DEFAULT_DIRECTIVES:
        if directive not in effective:
            if directive in DEFAULT_SRC_FALLBACK_DIRECTIVES:
                effective[directive] = default_sources
            else:
                effective[directive] = frozenset()
    return effective


def _header_value(response: HttpResponse, header_name: str) -> str | None:
    try:
        return response[header_name]
    except KeyError:
        return None


def _drive_scenario(decorators: Sequence[ViewFn], *, generate_nonce: bool) -> HttpResponse:
    request = RequestFactory().get("/migration-compare/")
    middleware = CSPMiddleware(lambda _request: HttpResponse())
    middleware.process_request(request)
    if generate_nonce:
        # Reading the lazy nonce is exactly what a NoncedScript template does.
        str(request.csp_nonce)

    def base_view(_request: HttpRequest) -> HttpResponse:
        return HttpResponse("ok")

    view: ViewFn = base_view
    for decorator in decorators:
        view = decorator(view)

    response = view(request)
    middleware.process_response(request, response)
    return response


def _header_kind(scenario: ScenarioSpec, header: str | None) -> str:
    if header is None:
        return KIND_ABSENT
    return KIND_REPORT_ONLY if scenario.report_only else KIND_ENFORCED


def run_new_side(policy: Mapping[str, Any], scenario: ScenarioSpec) -> SideResult:
    """Run the candidate 4.0 policy through the real middleware/decorators."""
    setting_name = "CONTENT_SECURITY_POLICY_REPORT_ONLY" if scenario.report_only else "CONTENT_SECURITY_POLICY"
    header_name = HEADER_REPORT_ONLY if scenario.report_only else HEADER
    with override_settings(**{setting_name: dict(policy)}):
        response = _drive_scenario(scenario.new_decorators, generate_nonce=scenario.generate_nonce)
    header = _header_value(response, header_name)
    return SideResult(_header_kind(scenario, header), header, parse_policy_header(header))


def run_legacy_side(legacy_settings: Mapping[str, Any], scenario: ScenarioSpec) -> SideResult:
    """Run the interpreted legacy rules through the same 4.0 middleware."""
    policy_setting: dict[str, Any] = {"DIRECTIVES": legacy_directive_config(legacy_settings)}
    prefixes = legacy_settings.get("CSP_EXCLUDE_URL_PREFIXES")
    if prefixes is not None:
        policy_setting["EXCLUDE_URL_PREFIXES"] = list(prefixes)

    setting_name = "CONTENT_SECURITY_POLICY_REPORT_ONLY" if scenario.report_only else "CONTENT_SECURITY_POLICY"
    header_name = HEADER_REPORT_ONLY if scenario.report_only else HEADER
    with override_settings(**{setting_name: policy_setting}):
        response = _drive_scenario(scenario.legacy_decorators, generate_nonce=scenario.generate_nonce)
    header = _header_value(response, header_name)
    return SideResult(_header_kind(scenario, header), header, parse_policy_header(header))


def _drift_note(directive: str, legacy_tokens: Sequence[str], candidate_tokens: Sequence[str]) -> str:
    legacy_has_nonce = any("nonce-" in token for token in legacy_tokens)
    candidate_has_nonce = any("nonce-" in token for token in candidate_tokens)
    if legacy_has_nonce and not candidate_has_nonce:
        return f"旧策略按 CSP_INCLUDE_NONCE_IN 注入了 nonce；折叠后的 {directive} 缺少 NONCE 哨兵，nonce 不会进入头部"
    if candidate_has_nonce and not legacy_has_nonce:
        return f"新配置的 {directive} 出现 nonce，但旧设置没有 CSP_INCLUDE_NONCE_IN 对应规则"
    removed = sorted(set(legacy_tokens) - set(candidate_tokens))
    added = sorted(set(candidate_tokens) - set(legacy_tokens))
    details = []
    if removed:
        details.append("旧有新无: " + ", ".join(removed))
    if added:
        details.append("新有旧无: " + ", ".join(added))
    return "; ".join(details) or "令牌集合不同"


def compare_sides(scenario: ScenarioSpec, legacy: SideResult, candidate: SideResult) -> ScenarioReport:
    diffs: list[DirectiveDiff] = []
    for directive in sorted(set(legacy.directives) | set(candidate.directives)):
        legacy_tokens = legacy.directives.get(directive, [])
        candidate_tokens = candidate.directives.get(directive, [])
        if sorted(legacy_tokens) == sorted(candidate_tokens):
            diffs.append(DirectiveDiff(directive, legacy_tokens, candidate_tokens, STATUS_MATCH))
        else:
            note = _drift_note(directive, legacy_tokens, candidate_tokens)
            diffs.append(DirectiveDiff(directive, legacy_tokens, candidate_tokens, STATUS_DRIFT, note))

    if (legacy.header is None) != (candidate.header is None):
        diffs.append(
            DirectiveDiff(
                "<header>",
                [legacy.header or "<absent>"],
                [candidate.header or "<absent>"],
                STATUS_DRIFT,
                "一侧输出 CSP 头，另一侧没有",
            )
        )

    return ScenarioReport(
        key=scenario.key,
        title_zh=scenario.title_zh,
        header_kind=_header_kind(scenario, candidate.header),
        legacy_header=legacy.header,
        candidate_header=candidate.header,
        legacy_directives=legacy.directives,
        candidate_directives=candidate.directives,
        diffs=diffs,
    )


def run_comparison(
    legacy_settings: Mapping[str, Any] = LEGACY_CSP_SETTINGS,
    new_policy: Mapping[str, Any] = CORRECTED_NEW_POLICY,
    scenario_keys: Sequence[str] | None = None,
    candidate_name: str = "CONTENT_SECURITY_POLICY",
) -> ComparisonReport:
    """Compare the legacy settings against one candidate new-format policy."""
    selected = [spec for spec in SCENARIOS if scenario_keys is None or spec.key in scenario_keys]
    folded = fold_legacy_to_new(legacy_settings).policy
    provenance = build_provenance(legacy_settings, folded)

    scenario_reports: list[ScenarioReport] = []
    for spec in selected:
        legacy_side = run_legacy_side(legacy_settings, spec)
        candidate_side = run_new_side(new_policy, spec)
        scenario_reports.append(compare_sides(spec, legacy_side, candidate_side))

    return ComparisonReport(candidate_name=candidate_name, scenarios=scenario_reports, provenance=provenance)


def render_text(report: ComparisonReport) -> str:
    """Render a human-readable Chinese comparison report."""
    lines: list[str] = []
    lines.append("=" * 84)
    lines.append("CSP 迁移对比：旧 CSP_* settings  vs  新 CONTENT_SECURITY_POLICY")
    lines.append(f"候选配置: {report.candidate_name}    场景数: {len(report.scenarios)}    漂移指令数: {report.drift_count}")
    lines.append("=" * 84)

    for scenario in report.scenarios:
        badge = "[DRIFT]" if scenario.drifts else "[ OK ]"
        lines.append("")
        lines.append(f"{badge} {scenario.key} — {scenario.title_zh} ({scenario.header_kind})")
        if scenario.legacy_header is None and scenario.candidate_header is None:
            lines.append("        两侧均无 CSP 响应头")
            continue
        for diff in scenario.diffs:
            if diff.directive == "<header>":
                lines.append(f"        ! 头部存在性漂移: {diff.note}")
                continue
            mark = "=" if diff.status == STATUS_MATCH else "X"
            legacy_text = " ".join(diff.legacy_tokens) or "(空/裸指令)"
            lines.append(f"      {mark} {diff.directive:<28} 旧: {legacy_text}")
            if diff.status == STATUS_DRIFT:
                candidate_text = " ".join(diff.candidate_tokens) or "(空/裸指令)"
                lines.append(f"        {'':<28} 新: {candidate_text}")
                lines.append(f"        原因: {diff.note}")

    lines.append("")
    lines.append("-" * 84)
    lines.append("指令来源分类（缺省项 / 显式空策略 / 继承）")
    for item in report.provenance:
        label = CATEGORY_LABELS_ZH.get(item.category, item.category)
        if item.category in (CATEGORY_EXPLICIT, CATEGORY_EXPLICIT_EMPTY, CATEGORY_BOOL):
            lines.append(f"  [{label}] {item.setting:<34} -> {item.directive:<24} {item.note_zh}")

    inherited = [item.directive for item in report.provenance if item.category == CATEGORY_INHERIT_DEFAULT]
    defaulted = [item.directive for item in report.provenance if item.category == CATEGORY_DEFAULTED]
    lines.append(f"  [{CATEGORY_LABELS_ZH[CATEGORY_INHERIT_DEFAULT]}] 未配置的 fetch 指令: {', '.join(inherited) or '(无)'}")
    lines.append(f"  [{CATEGORY_LABELS_ZH[CATEGORY_DEFAULTED]}] 未配置且无 default-src 回退: {', '.join(defaulted) or '(无)'}")

    lines.append("-" * 84)
    if report.all_match:
        lines.append("结论: 所有场景的生效策略一致，折叠结果可部署。")
    else:
        lines.append(f"结论: 发现 {report.drift_count} 处指令级漂移，部署前需要修正折叠映射（见上方原因）。")
    return "\n".join(lines)


def _ensure_django() -> None:
    os.environ.setdefault("DJANGO_SETTINGS_MODULE", "csp.tests.settings")
    import django

    django.setup()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Compare legacy django-csp CSP_* settings with the new dict format across views and decorators.")
    parser.add_argument(
        "--mode",
        choices=("naive", "corrected", "both"),
        default="both",
        help="naive=worked example with the planted look-alike trap; corrected=faithful fold; both=run both (default)",
    )
    parser.add_argument("--json", action="store_true", dest="as_json", help="emit machine-readable JSON")
    parser.add_argument("--scenario", action="append", default=None, help="only run this scenario key (repeatable)")
    args = parser.parse_args(argv)

    _ensure_django()

    runs: list[tuple[str, ComparisonReport]] = []
    if args.mode in ("naive", "both"):
        runs.append(
            (
                "naive-first-fold",
                run_comparison(
                    LEGACY_CSP_SETTINGS,
                    NAIVE_NEW_POLICY,
                    scenario_keys=args.scenario,
                    candidate_name="naive-first-fold (含设计的形似陷阱)",
                ),
            )
        )
    if args.mode in ("corrected", "both"):
        runs.append(
            (
                "corrected-fold",
                run_comparison(
                    LEGACY_CSP_SETTINGS,
                    CORRECTED_NEW_POLICY,
                    scenario_keys=args.scenario,
                    candidate_name="corrected-fold (忠实折叠)",
                ),
            )
        )

    if args.as_json:
        payload = {name: report.to_dict() for name, report in runs}
        sys.stdout.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
    else:
        for _name, report in runs:
            sys.stdout.write(render_text(report) + "\n\n")

    return 1 if any(not report.all_match for _name, report in runs) else 0


if __name__ == "__main__":
    raise SystemExit(main())
