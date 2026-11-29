from __future__ import annotations

from itertools import product
from random import Random
from typing import TYPE_CHECKING, Callable, NamedTuple, Sequence

from django.http import HttpResponse, HttpResponsePermanentRedirect, HttpResponseRedirect
from django.test import RequestFactory
from django.test.utils import override_settings

from csp.constants import HEADER, HEADER_REPORT_ONLY, NONE, SELF, STRICT_DYNAMIC
from csp.decorators import csp, csp_exempt, csp_replace, csp_update
from csp.middleware import CSPMiddleware, PolicyParts

if TYPE_CHECKING:
    from django.http import HttpRequest, HttpResponseBase

    View = Callable[[HttpRequest], HttpResponseBase]

SEED = 20261130


class PolicyCase(NamedTuple):
    view_name: str
    path: str
    strategy: str
    response_category: str
    view: View


def get_empty_response(_request: HttpRequest) -> HttpResponse:
    return HttpResponse()


RESPONSE_CATEGORIES: dict[str, type[HttpResponseBase]] = {
    "ok": HttpResponse,
    "redirect": HttpResponseRedirect,
    "permanent_redirect": HttpResponsePermanentRedirect,
}

APPROVAL_STRATEGIES = ("default", "update", "custom", "replace", "exempt")

EXPECTED_POLICIES: dict[str, dict[str, str] | None] = {
    "default": {"default-src": SELF},
    "update": {"default-src": SELF, "script-src": STRICT_DYNAMIC},
    "custom": {"object-src": NONE},
    "replace": {"default-src": SELF, "img-src": "https://images.example"},
    "exempt": None,
}


def make_view(strategy: str, response_category: str) -> View:
    response_class = RESPONSE_CATEGORIES[response_category]

    def view(request: HttpRequest) -> HttpResponseBase:
        if response_class is HttpResponse:
            return response_class()
        return response_class("/redirect-target/")

    approval_decorators: dict[str, Callable[[View], View]] = {
        "default": lambda decorated_view: decorated_view,
        "update": csp_update({"script-src": [STRICT_DYNAMIC]}),
        "custom": csp({"object-src": [NONE]}),
        "replace": csp_replace({"img-src": ["https://images.example"]}),
        "exempt": csp_exempt(),
    }
    return approval_decorators[strategy](view)


rng = Random(SEED)
route_segments = ("dashboard", "billing", "settings", "reports")
combination_count = len(APPROVAL_STRATEGIES) * len(RESPONSE_CATEGORIES)
routes = [f"/normal/{index + 1}/{rng.choice(route_segments)}/" for index in range(combination_count)]
combinations = list(product(APPROVAL_STRATEGIES, RESPONSE_CATEGORIES))
rng.shuffle(combinations)

POLICY_CASES = tuple(
    PolicyCase(
        view_name=f"{strategy}_{response_category}_view",
        path=routes[index],
        strategy=strategy,
        response_category=response_category,
        view=make_view(strategy, response_category),
    )
    for index, (strategy, response_category) in enumerate(combinations)
)


def header_policy(response: HttpResponseBase) -> dict[str, str] | None:
    if HEADER not in response:
        return None
    return {
        parts[0]: parts[1] if len(parts) > 1 else ""
        for parts in (directive.split(" ", 1) for directive in response[HEADER].split("; "))
    }


def run_policy_cases(
    cases: Sequence[PolicyCase],
    middleware: CSPMiddleware | None = None,
) -> dict[str, dict[str, str] | None]:
    middleware = middleware or CSPMiddleware(get_empty_response)
    request_factory = RequestFactory()
    observed: dict[str, dict[str, str] | None] = {}

    for case in cases:
        request = request_factory.get(case.path)
        final_response = case.view(request)
        middleware.process_response(request, final_response)
        observed[case.view_name] = header_policy(final_response)
        assert HEADER_REPORT_ONLY not in final_response

    return observed


def find_policy_mismatches(cases: Sequence[PolicyCase], middleware: CSPMiddleware) -> list[str]:
    observed = run_policy_cases(cases, middleware)
    return [
        case.view_name
        for case in cases
        if observed[case.view_name] != EXPECTED_POLICIES[case.strategy]
    ]


class DefaultOmittingCSPMiddleware(CSPMiddleware):
    """Local test double that removes the default policy for one normal view."""

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponseBase], omitted_path: str) -> None:
        super().__init__(get_response)
        self.omitted_path = omitted_path

    def get_policy_parts(
        self,
        request: HttpRequest,
        response: HttpResponseBase,
        report_only: bool = False,
    ) -> PolicyParts:
        policy_parts = super().get_policy_parts(request=request, response=response, report_only=report_only)
        if not report_only and request.path_info == self.omitted_path and policy_parts.config is None:
            policy_parts.config = {}
        return policy_parts


@override_settings(
    CONTENT_SECURITY_POLICY={"DIRECTIVES": {"default-src": [SELF]}},
    CONTENT_SECURITY_POLICY_REPORT_ONLY=None,
)
def test_seeded_policy_table_stable_across_repeats_and_ordering() -> None:
    first_run = run_policy_cases(POLICY_CASES)
    second_run = run_policy_cases(POLICY_CASES)

    shuffled_cases = list(POLICY_CASES)
    Random(SEED + 1).shuffle(shuffled_cases)
    reordered_run = run_policy_cases(shuffled_cases)

    expected = {case.view_name: EXPECTED_POLICIES[case.strategy] for case in POLICY_CASES}
    assert first_run == expected
    assert first_run == second_run == reordered_run


@override_settings(
    CONTENT_SECURITY_POLICY={"DIRECTIVES": {"default-src": [SELF]}},
    CONTENT_SECURITY_POLICY_REPORT_ONLY=None,
)
def test_seeded_table_identifies_view_missing_default_config() -> None:
    missing_case = next(case for case in POLICY_CASES if case.strategy == "default")
    middleware = DefaultOmittingCSPMiddleware(get_empty_response, missing_case.path)

    assert find_policy_mismatches(POLICY_CASES, middleware) == [missing_case.view_name]
