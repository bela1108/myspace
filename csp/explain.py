from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import http.client as http_client
from typing import TYPE_CHECKING, Any

from django.conf import settings

from csp.constants import HEADER, HEADER_REPORT_ONLY
from csp.middleware import CSPMiddleware
from csp.utils import DEFAULT_DIRECTIVES, default_config, merge_policy

if TYPE_CHECKING:
    from django.http import HttpRequest, HttpResponseBase


__all__ = [
    "DirectiveExplanation",
    "DirectiveStatus",
    "Evidence",
    "FALLBACK_CHAINS",
    "HeaderState",
    "Layer",
    "PolicyExplanation",
    "explain_policy",
]


class Layer(str, Enum):
    """Where a piece of CSP configuration was observed."""

    SETTINGS = "settings"
    VIEW_CONFIG = "view_config"
    VIEW_UPDATE = "view_update"
    VIEW_REPLACE = "view_replace"


class HeaderState(str, Enum):
    """Whether the CSP header reaches the response, and why."""

    WRITTEN = "written"
    PREEXISTING = "preexisting_header"
    EXEMPT = "exempt"
    EXCLUDED_PATH = "excluded_path"
    DEBUG_RESPONSE = "debug_response"
    EMPTY_POLICY = "empty_policy"


class DirectiveStatus(str, Enum):
    """How an effective directive value was (or was not) established."""

    # A directive with a concrete value is present in the rebuilt policy.
    PRESENT = "present"
    # This directive type has no fallback relationship and nothing configured it.
    NOT_APPLICABLE = "not_applicable"
    # Inheritance would apply, but every directive on its fallback chain is absent.
    MISSING_EVIDENCE = "missing_evidence"
    # A node reached while walking another directive's fallback chain is absent.
    UNCONFIGURED = "unconfigured"


@dataclass(frozen=True)
class Evidence:
    """A single configuration observation at one layer."""

    layer: Layer
    directive: str
    # None means the layer explicitly removed the directive (e.g. csp_replace(..., None)).
    value: tuple[Any, ...] | None
    source: str

    def render(self) -> str:
        if self.value is None:
            return f"{self.source}: {self.directive} explicitly removed"
        rendered = " ".join(str(item) for item in self.value)
        return f"{self.source}: {self.directive} {rendered}".rstrip()


@dataclass
class DirectiveExplanation:
    """The reason tree for one directive on one response."""

    directive: str
    status: DirectiveStatus
    effective_value: str | None = None
    # Ordered from the first layer consulted to the layer that supplied the value.
    evidence: list[Evidence] = field(default_factory=list)
    # Fallback chain actually walked; empty when the directive was set directly.
    fallback_chain: tuple[str, ...] = ()
    children: list["DirectiveExplanation"] = field(default_factory=list)

    def render_tree(self, indent: int = 0) -> str:
        prefix = "  " * indent
        rendered_value = f" {self.effective_value}" if self.effective_value is not None else ""
        line = f"{prefix}{self.directive}:{rendered_value} [{self.status.value}]"
        lines = [line]
        for item in self.evidence:
            lines.append(f"{prefix}  - {item.render()}")
        for child in self.children:
            lines.append(child.render_tree(indent + 1))
        return "\n".join(lines)


@dataclass
class PolicyExplanation:
    """Full offline explanation of one CSP header decision for one response."""

    header_name: str
    header_state: HeaderState
    rebuilt_header: str
    observed_header: str | None
    setting_name: str
    directives: dict[str, DirectiveExplanation]

    def explain_directive(self, directive: str) -> DirectiveExplanation:
        return self.directives[directive]

    def render(self) -> str:
        lines = [
            f"{self.header_name}: {self.header_state.value}",
            f"rebuilt: {self.rebuilt_header or '(empty)'}",
        ]
        if self.observed_header is not None:
            lines.append(f"observed: {self.observed_header}")
        for directive in sorted(self.directives):
            lines.append(self.directives[directive].render_tree(indent=1))
        return "\n".join(lines)


# CSP Level 3 fallback chains. Directives absent from this mapping do not
# inherit from default-src and are simply not applicable when unconfigured.
FALLBACK_CHAINS: dict[str, tuple[str, ...]] = {
    "script-src": ("default-src",),
    "script-src-attr": ("script-src", "default-src"),
    "script-src-elem": ("script-src", "default-src"),
    "worker-src": ("child-src", "default-src"),
    "child-src": ("default-src",),
    "connect-src": ("default-src",),
    "manifest-src": ("default-src",),
    "prefetch-src": ("default-src",),
    "object-src": ("default-src",),
    "frame-src": ("child-src", "default-src"),
    "img-src": ("default-src",),
    "font-src": ("default-src",),
    "media-src": ("default-src",),
    "style-src": ("default-src",),
    "style-src-attr": ("style-src", "default-src"),
    "style-src-elem": ("style-src", "default-src"),
}

# Document, navigation, reporting and boolean directives never use default-src.
NO_FALLBACK_DIRECTIVES: tuple[str, ...] = tuple(
    name for name in DEFAULT_DIRECTIVES if name not in FALLBACK_CHAINS and name != "default-src"
)

_VIEW_ATTRS: dict[tuple[Layer, bool], tuple[str, str]] = {
    (Layer.VIEW_CONFIG, False): ("_csp_config", "@csp"),
    (Layer.VIEW_UPDATE, False): ("_csp_update", "@csp_update"),
    (Layer.VIEW_REPLACE, False): ("_csp_replace", "@csp_replace"),
    (Layer.VIEW_CONFIG, True): ("_csp_config_ro", "@csp(REPORT_ONLY=True)"),
    (Layer.VIEW_UPDATE, True): ("_csp_update_ro", "@csp_update(REPORT_ONLY=True)"),
    (Layer.VIEW_REPLACE, True): ("_csp_replace_ro", "@csp_replace(REPORT_ONLY=True)"),
}


def _as_tuple(value: Any) -> tuple[Any, ...] | None:
    if value is None:
        return None
    if isinstance(value, (list, tuple, set)):
        return tuple(sorted(value)) if isinstance(value, set) else tuple(value)
    return (value,)


def _load_settings_config(setting_name: str) -> dict[str, Any] | None:
    raw_setting = getattr(settings, setting_name, None)
    if raw_setting is None:
        return None
    return default_config(raw_setting.get("DIRECTIVES", {}))


def _load_raw_settings_directives(setting_name: str) -> dict[str, Any]:
    raw_setting = getattr(settings, setting_name, None)
    if not raw_setting:
        return {}
    return raw_setting.get("DIRECTIVES", {}) or {}


def _collect_view_evidence(response: HttpResponseBase, report_only: bool) -> dict[Layer, dict[str, Any] | None]:
    collected: dict[Layer, dict[str, Any] | None] = {}
    for layer in (Layer.VIEW_CONFIG, Layer.VIEW_UPDATE, Layer.VIEW_REPLACE):
        attr_name, _ = _VIEW_ATTRS[(layer, report_only)]
        collected[layer] = getattr(response, attr_name, None)
    return collected


def _directive_evidence(
    *,
    layer: Layer,
    directive: str,
    raw: dict[str, Any] | None,
    source: str,
) -> Evidence | None:
    if raw is None or directive not in raw:
        return None
    return Evidence(layer=layer, directive=directive, value=_as_tuple(raw[directive]), source=source)


def _effective_directive(
    directive: str,
    settings_config: dict[str, Any] | None,
    view_parts: dict[Layer, dict[str, Any] | None],
    rebuilt: dict[str, str],
    setting_name: str,
    report_only: bool,
    is_root: bool = True,
) -> DirectiveExplanation:
    evidence: list[Evidence] = []

    raw_settings_directives = _load_raw_settings_directives(setting_name)
    if settings_config is not None and directive in raw_settings_directives:
        settings_evidence = _directive_evidence(
            layer=Layer.SETTINGS,
            directive=directive,
            raw=raw_settings_directives,
            source=f"settings.{setting_name}[DIRECTIVES]",
        )
        if settings_evidence is not None:
            evidence.append(settings_evidence)
    for layer in (Layer.VIEW_REPLACE, Layer.VIEW_UPDATE, Layer.VIEW_CONFIG):
        _, source = _VIEW_ATTRS[(layer, report_only)]
        layer_raw = view_parts[layer]
        if layer_raw is None or directive not in layer_raw:
            continue
        layer_evidence = _directive_evidence(
            layer=layer,
            directive=directive,
            raw=layer_raw,
            source=source,
        )
        if layer_evidence is not None:
            evidence.append(layer_evidence)

    if directive in rebuilt:
        return DirectiveExplanation(
            directive=directive,
            status=DirectiveStatus.PRESENT,
            effective_value=rebuilt[directive],
            evidence=evidence,
        )

    fallback_chain = FALLBACK_CHAINS.get(directive, ())
    if not fallback_chain:
        if not is_root:
            status = DirectiveStatus.UNCONFIGURED
        else:
            status = DirectiveStatus.NOT_APPLICABLE
        return DirectiveExplanation(
            directive=directive,
            status=status,
            evidence=evidence,
        )

    children: list[DirectiveExplanation] = []
    for fallback in fallback_chain:
        if fallback == directive:
            continue
        child = _effective_directive(
            directive=fallback,
            settings_config=settings_config,
            view_parts=view_parts,
            rebuilt=rebuilt,
            setting_name=setting_name,
            report_only=report_only,
            is_root=False,
        )
        children.append(child)
        if child.status is DirectiveStatus.PRESENT:
            return DirectiveExplanation(
                directive=directive,
                status=DirectiveStatus.PRESENT,
                effective_value=child.effective_value,
                evidence=evidence,
                fallback_chain=fallback_chain,
                children=children,
            )

    return DirectiveExplanation(
        directive=directive,
        status=DirectiveStatus.MISSING_EVIDENCE,
        evidence=evidence,
        fallback_chain=fallback_chain,
        children=children,
    )


def _header_state(
    *,
    request: HttpRequest,
    response: HttpResponseBase,
    header_name: str,
    report_only: bool,
    rebuilt_header: str,
    setting_name: str,
) -> HeaderState:
    if header_name in response:
        return HeaderState.PREEXISTING

    exempt_attr = "_csp_exempt_ro" if report_only else "_csp_exempt"
    if getattr(response, exempt_attr, False):
        return HeaderState.EXEMPT

    if (
        response.status_code in (http_client.INTERNAL_SERVER_ERROR, http_client.NOT_FOUND)
        and settings.DEBUG
    ):
        return HeaderState.DEBUG_RESPONSE

    policy = getattr(settings, setting_name, None) or {}
    prefixes = policy.get("EXCLUDE_URL_PREFIXES", None) or ()
    if request.path_info.startswith(tuple(prefixes)):
        return HeaderState.EXCLUDED_PATH

    if not rebuilt_header:
        return HeaderState.EMPTY_POLICY

    return HeaderState.WRITTEN


def explain_policy(
    request: HttpRequest,
    response: HttpResponseBase,
    *,
    report_only: bool = False,
    middleware: CSPMiddleware | None = None,
) -> PolicyExplanation:
    """Rebuild, offline, why this response carries the CSP restriction it does.

    The function never sends a request: it replays the same settings lookup,
    response-attribute inspection, merge and header-write guards used by
    :class:`csp.middleware.CSPMiddleware` against objects already in memory.

    Pass a custom ``middleware`` instance if a subclass overrides
    ``get_policy_parts`` (for example the rate-limited middleware).
    """

    middleware = middleware or CSPMiddleware(lambda _request: response)
    header_name = HEADER_REPORT_ONLY if report_only else HEADER
    setting_name = "CONTENT_SECURITY_POLICY_REPORT_ONLY" if report_only else "CONTENT_SECURITY_POLICY"

    settings_config = _load_settings_config(setting_name)
    view_parts = _collect_view_evidence(response, report_only)
    policy_parts = middleware.get_policy_parts(request=request, response=response, report_only=report_only)
    nonce = getattr(request, "_csp_nonce", None)
    effective_config = policy_parts.config if policy_parts.config is not None else settings_config

    rebuilt = merge_policy(
        config=effective_config,
        update=policy_parts.update,
        replace=policy_parts.replace,
        nonce=nonce,
    )
    rebuilt_header = "; ".join(f"{name} {value}".strip() for name, value in rebuilt.items())
    state = _header_state(
        request=request,
        response=response,
        header_name=header_name,
        report_only=report_only,
        rebuilt_header=rebuilt_header,
        setting_name=setting_name,
    )
    observed_header = response.get(header_name) if header_name in response else None

    directives: dict[str, DirectiveExplanation] = {}
    directive_names = dict.fromkeys([*DEFAULT_DIRECTIVES, *rebuilt.keys()])
    for name in directive_names:
        explanation = _effective_directive(
            directive=name,
            settings_config=settings_config,
            view_parts=view_parts,
            rebuilt=rebuilt,
            setting_name=setting_name,
            report_only=report_only,
        )
        directives[name] = explanation

    return PolicyExplanation(
        header_name=header_name,
        header_state=state,
        rebuilt_header=rebuilt_header,
        observed_header=observed_header,
        setting_name=setting_name,
        directives=directives,
    )
