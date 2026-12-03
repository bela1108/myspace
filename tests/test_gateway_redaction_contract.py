"""Contract tests for stripping confidential query fields at the gateway.

The gateway removes confidential query parameters (every duplicate
occurrence) before the request reaches the application.  The contract in this
module checks the three results that the test team needs to observe at the
same time:

1. the raw WSGI environ: QUERY_STRING and the request-target fields
   REQUEST_URI / RAW_URI;
2. werkzeug.Request.args, the ordered werkzeug.datastructures.MultiDict;
3. the diagnostic URL reported by the application (werkzeug.Request.url).

The reusable RedactionContract keeps two failure classes apart:

* QueryParseContractError for malformed query text, disagreeing views or
  wrong ordinary-field values/order;
* ConfidentialFieldResidueError for confidential field names that survive in
  any checked view.

Failure messages contain field names and a name-only residue view.  Secret
values are never rendered.
"""

from __future__ import annotations

import json
import re
import typing as t
from dataclasses import dataclass
from urllib.parse import parse_qsl
from urllib.parse import urlencode
from urllib.parse import urlsplit

import pytest
from werkzeug.datastructures import MultiDict
from werkzeug.test import Client
from werkzeug.test import EnvironBuilder
from werkzeug.wrappers import Request
from werkzeug.wrappers import Response

#: Confidential query field names the gateway must remove, all duplicates.
CONFIDENTIAL_FIELDS: frozenset[str] = frozenset(
    {"token", "access_token", "api_key", "secret", "password"}
)

#: Raw query with a repeated ordinary field and a repeated confidential field,
#: interleaved so the order after redaction is meaningful.
RAW_QUERY: str = (
    "tag=alpha&token=canary-token-one&tag=beta&token=canary-token-two&scope=read"
)

DIAGNOSTIC_PATH: str = "/diagnostics"
RAW_REQUEST_TARGET: str = f"{DIAGNOSTIC_PATH}?{RAW_QUERY}"

EXPECTED_QUERY_STRING: str = "tag=alpha&tag=beta&scope=read"
EXPECTED_DIAGNOSTIC_URL: str = (
    "http://localhost/diagnostics?tag=alpha&tag=beta&scope=read"
)

#: Ordered ordinary (name, value) pairs that must survive redaction.
EXPECTED_PUBLIC_ITEMS: tuple[tuple[str, str], ...] = (
    ("tag", "alpha"),
    ("tag", "beta"),
    ("scope", "read"),
)

#: Distinctive fake secret values used only as leak canaries.
SECRET_CANARIES: tuple[str, ...] = ("canary-token-one", "canary-token-two")

VIEW_ENVIRON_QUERY = "environ.QUERY_STRING"
VIEW_ENVIRON_REQUEST_URI = "environ.REQUEST_URI"
VIEW_ENVIRON_RAW_URI = "environ.RAW_URI"
VIEW_REQUEST_ARGS = "Request.args"
VIEW_DIAGNOSTIC_URL = "diagnostic_url"


WSGIEnviron = dict[str, t.Any]
StartResponse = t.Callable[..., t.Any]
WSGIApp = t.Callable[..., t.Iterable[bytes]]


def parse_ordered_pairs(
    query_string: str, *, strict: bool = False
) -> list[tuple[str, str]]:
    """Parse a query string into ordered (name, value) pairs.

    Strict mode rejects blank fields (for example && or a trailing &) and
    invalid percent-encoded UTF-8, so gateway text corruption is classified as
    a parse failure instead of being silently accepted.
    """
    return parse_qsl(
        query_string,
        keep_blank_values=True,
        strict_parsing=strict,
        errors="strict" if strict else "replace",
    )


def redact_query_string(
    query_string: str, confidential_fields: t.Collection[str]
) -> str:
    """Remove every confidential pair while preserving order and duplicates."""
    secret_names = frozenset(confidential_fields)
    kept_pairs = [
        (name, value)
        for name, value in parse_ordered_pairs(query_string)
        if name not in secret_names
    ]
    return urlencode(kept_pairs)


def redact_environ(
    environ: WSGIEnviron, confidential_fields: t.Collection[str]
) -> WSGIEnviron:
    """Rewrite QUERY_STRING and the request-target URIs in a WSGI environ."""
    cleaned_query = redact_query_string(
        environ.get("QUERY_STRING", ""), confidential_fields
    )
    environ["QUERY_STRING"] = cleaned_query

    for uri_key in ("REQUEST_URI", "RAW_URI"):
        request_uri = environ.get(uri_key)
        if not isinstance(request_uri, str):
            continue
        target_path = request_uri.split("?", 1)[0]
        environ[uri_key] = (
            f"{target_path}?{cleaned_query}" if cleaned_query else target_path
        )
    return environ


class QueryRedactionGateway:
    """WSGI middleware applying the redaction boundary before the application."""

    def __init__(
        self,
        app: WSGIApp,
        confidential_fields: t.Collection[str] = CONFIDENTIAL_FIELDS,
    ) -> None:
        self.app = app
        self.confidential_fields = frozenset(confidential_fields)

    def __call__(
        self, environ: WSGIEnviron, start_response: StartResponse
    ) -> t.Iterable[bytes]:
        redact_environ(environ, self.confidential_fields)
        return self.app(environ, start_response)


def diagnostic_app(
    environ: WSGIEnviron, start_response: StartResponse
) -> t.Iterable[bytes]:
    """Application endpoint echoing the three views covered by the contract."""
    request = Request(environ)
    payload = {
        "path_info": environ.get("PATH_INFO", ""),
        "query_string": environ.get("QUERY_STRING", ""),
        "request_uri": environ.get("REQUEST_URI", ""),
        "raw_uri": environ.get("RAW_URI", ""),
        "args": list(request.args.items(multi=True)),
        "diagnostic_url": request.url,
        "full_path": request.full_path,
    }
    response = Response(
        json.dumps(payload, ensure_ascii=False, separators=(",", ":")),
        mimetype="application/json",
    )
    return response(environ, start_response)


@dataclass(frozen=True)
class ContractView:
    """Post-gateway observations evaluated together by one contract check."""

    environ: WSGIEnviron
    request_args: MultiDict[str, str]
    diagnostic_url: str

    @classmethod
    def from_environ(
        cls, environ: WSGIEnviron, request: Request | None = None
    ) -> ContractView:
        request = request if request is not None else Request(environ)
        return cls(
            environ=environ,
            request_args=request.args,
            diagnostic_url=request.url,
        )

    @classmethod
    def from_diagnostic_payload(cls, payload: t.Mapping[str, t.Any]) -> ContractView:
        environ: WSGIEnviron = {
            "QUERY_STRING": payload["query_string"],
            "REQUEST_URI": payload["request_uri"],
            "RAW_URI": payload.get("raw_uri", payload["request_uri"]),
        }
        return cls(
            environ=environ,
            request_args=MultiDict(payload["args"]),
            diagnostic_url=payload["diagnostic_url"],
        )


class ContractViolation(AssertionError):
    """Base class for reusable redaction contract failures."""

    category: t.ClassVar[str] = "contract_violation"

    def __init__(
        self,
        message: str,
        *,
        field_names: t.Iterable[str] = (),
        residue_view: t.Mapping[str, t.Iterable[str]] | None = None,
    ) -> None:
        super().__init__(message)
        self.field_names: tuple[str, ...] = tuple(field_names)
        self.residue_view: dict[str, tuple[str, ...]] = {
            view: tuple(names) for view, names in (residue_view or {}).items()
        }


class QueryParseContractError(ContractViolation):
    """A query view is malformed, inconsistent, or fails the field contract."""

    category = "parse_failure"


class ConfidentialFieldResidueError(ContractViolation):
    """A confidential field name is still visible in a checked view."""

    category = "confidential_residue"


def _render_name_view(name_view: t.Mapping[str, t.Sequence[str]]) -> str:
    """Render a name-only view; values are never included."""
    return repr({view: list(names) for view, names in name_view.items()})


def _names_from_query(query_string: str) -> list[str]:
    """Tolerant, name-only extraction used to build error views."""
    return [name for name, _ in parse_ordered_pairs(query_string)]


def group_ordered_pairs(
    pairs: t.Iterable[tuple[str, str]],
) -> tuple[tuple[str, tuple[str, ...]], ...]:
    """Collapse flat pairs to the order used by a MultiDict.

    A MultiDict keeps all values of one key in a list: keys retain their
    first-occurrence order and each key's values retain their original order.
    """
    grouped: dict[str, list[str]] = {}
    for name, value in pairs:
        grouped.setdefault(name, []).append(value)
    return tuple((name, tuple(values)) for name, values in grouped.items())


def assert_multidict_contract(
    args: MultiDict[str, str], expected_items: t.Sequence[tuple[str, str]]
) -> None:
    """Reusable MultiDict assertion for values, duplicates and their order."""
    expected_grouped = group_ordered_pairs(expected_items)
    actual_grouped = tuple((key, tuple(values)) for key, values in args.lists())
    assert actual_grouped == expected_grouped, (
        "MultiDict value/order contract mismatch; "
        f"expected_grouped_fields={[name for name, _ in expected_grouped]}; "
        f"observed_grouped_fields={[key for key, _ in actual_grouped]}"
    )
    for name, values in expected_grouped:
        assert args.getlist(name) == list(values)


def collect_name_view(view: ContractView) -> dict[str, tuple[str, ...]]:
    """Ordered field-name sequences for every checked view (names only)."""
    environ = view.environ
    name_view: dict[str, tuple[str, ...]] = {
        VIEW_ENVIRON_QUERY: tuple(_names_from_query(environ.get("QUERY_STRING", ""))),
    }

    request_uri = environ.get("REQUEST_URI")
    if isinstance(request_uri, str):
        name_view[VIEW_ENVIRON_REQUEST_URI] = tuple(
            _names_from_query(urlsplit(request_uri).query)
        )

    raw_uri = environ.get("RAW_URI")
    if isinstance(raw_uri, str):
        name_view[VIEW_ENVIRON_RAW_URI] = tuple(
            _names_from_query(urlsplit(raw_uri).query)
        )

    name_view[VIEW_REQUEST_ARGS] = tuple(
        name for name, _ in view.request_args.items(multi=True)
    )
    name_view[VIEW_DIAGNOSTIC_URL] = tuple(
        _names_from_query(urlsplit(view.diagnostic_url).query)
    )
    return name_view


def collect_residue_view(
    view: ContractView, confidential_fields: t.Collection[str]
) -> dict[str, tuple[str, ...]]:
    """Name-only map of views that still contain confidential field names."""
    secret_names = frozenset(confidential_fields)
    return {
        view_name: tuple(name for name in names if name in secret_names)
        for view_name, names in collect_name_view(view).items()
        if any(name in secret_names for name in names)
    }


@dataclass(frozen=True)
class ContractReport:
    """Successful contract result with the canonical ordered pairs."""

    ordered_items: tuple[tuple[str, str], ...]
    name_view: dict[str, tuple[str, ...]]
    residue_view: dict[str, tuple[str, ...]]


class RedactionContract:
    """Reusable three-view contract for gateway query redaction.

    :param confidential_fields: Field names the gateway must remove. Every
        duplicate occurrence is treated as confidential.
    :param expected_public_items: Optional ordered (name, value) pairs that
        must survive with exact values and order (the MultiDict contract).
    """

    def __init__(
        self,
        confidential_fields: t.Collection[str] = CONFIDENTIAL_FIELDS,
        *,
        expected_public_items: t.Collection[tuple[str, str]] = (),
    ) -> None:
        self.confidential_fields = frozenset(confidential_fields)
        self.expected_public_items = tuple(expected_public_items)

    def assert_holds(self, view: ContractView) -> ContractReport:
        """Assert the contract and return the parsed report on success."""
        return self.check(view)

    def check(self, view: ContractView) -> ContractReport:
        name_view = collect_name_view(view)
        ordered_items = self._verify_parse_alignment(view, name_view)

        if self.expected_public_items and ordered_items != self.expected_public_items:
            expected_names = tuple(name for name, _ in self.expected_public_items)
            raise QueryParseContractError(
                "query contract parse failure: surviving ordinary fields/values "
                "or their order do not match the expected MultiDict sequence; "
                f"expected_field_names={list(expected_names)}; "
                f"observed_name_view={_render_name_view(name_view)}",
                field_names=expected_names,
                residue_view=name_view,
            )

        residue_view = collect_residue_view(view, self.confidential_fields)
        if residue_view:
            residual_names = tuple(
                sorted({name for names in residue_view.values() for name in names})
            )
            raise ConfidentialFieldResidueError(
                "confidential query field residue detected in "
                f"{', '.join(residue_view)}; field_names={list(residual_names)}; "
                f"residue_view={_render_name_view(residue_view)}",
                field_names=residual_names,
                residue_view=residue_view,
            )

        return ContractReport(
            ordered_items=ordered_items,
            name_view=name_view,
            residue_view=residue_view,
        )

    def _verify_parse_alignment(
        self,
        view: ContractView,
        name_view: t.Mapping[str, t.Sequence[str]],
    ) -> tuple[tuple[str, str], ...]:
        environ = view.environ
        raw_query = environ.get("QUERY_STRING", "")

        try:
            canonical_items = tuple(parse_ordered_pairs(raw_query, strict=True))
        except (ValueError, UnicodeDecodeError):
            raise QueryParseContractError(
                "query contract parse failure: WSGI QUERY_STRING cannot be parsed "
                "as an ordered query; "
                f"field_names={list(name_view.get(VIEW_ENVIRON_QUERY, ()))}; "
                f"name_view={_render_name_view(name_view)}",
                field_names=name_view.get(VIEW_ENVIRON_QUERY, ()),
                residue_view=name_view,
            ) from None

        uri_queries: tuple[tuple[str, t.Any], ...] = (
            (VIEW_ENVIRON_REQUEST_URI, environ.get("REQUEST_URI", "")),
            (VIEW_ENVIRON_RAW_URI, environ.get("RAW_URI", "")),
        )
        for view_name, request_uri in uri_queries:
            if not isinstance(request_uri, str) or "?" not in request_uri:
                continue
            try:
                uri_items = tuple(
                    parse_ordered_pairs(urlsplit(request_uri).query, strict=True)
                )
            except (ValueError, UnicodeDecodeError):
                raise QueryParseContractError(
                    f"query contract parse failure: {view_name} query is "
                    f"malformed; name_view={_render_name_view(name_view)}",
                    field_names=name_view.get(view_name, ()),
                    residue_view=name_view,
                ) from None
            if uri_items != canonical_items:
                self._raise_view_mismatch(name_view, (view_name, VIEW_ENVIRON_QUERY))

        try:
            url_items = tuple(
                parse_ordered_pairs(urlsplit(view.diagnostic_url).query, strict=True)
            )
        except (ValueError, UnicodeDecodeError):
            raise QueryParseContractError(
                "query contract parse failure: diagnostic URL query is "
                f"malformed; name_view={_render_name_view(name_view)}",
                field_names=name_view.get(VIEW_DIAGNOSTIC_URL, ()),
                residue_view=name_view,
            ) from None
        if url_items != canonical_items:
            self._raise_view_mismatch(
                name_view, (VIEW_DIAGNOSTIC_URL, VIEW_ENVIRON_QUERY)
            )

        # Request.args is a MultiDict, which groups repeated values by key while
        # preserving key first-occurrence order and per-key value order. Compare
        # that canonical shape instead of the flat wire interleaving.
        args_grouped = tuple(
            (key, tuple(values)) for key, values in view.request_args.lists()
        )
        canonical_grouped = group_ordered_pairs(canonical_items)
        if args_grouped != canonical_grouped:
            self._raise_view_mismatch(
                name_view, (VIEW_REQUEST_ARGS, VIEW_ENVIRON_QUERY)
            )

        return canonical_items

    @staticmethod
    def _raise_view_mismatch(
        name_view: t.Mapping[str, t.Sequence[str]],
        differing_views: t.Sequence[str],
    ) -> t.NoReturn:
        raise QueryParseContractError(
            "query contract parse failure: checked views disagree on the ordered "
            f"field sequence; differing_views={list(differing_views)}; "
            f"name_view={_render_name_view(name_view)}",
            field_names=tuple(
                name
                for view_name in differing_views
                for name in name_view.get(view_name, ())
            ),
            residue_view=name_view,
        )


def assert_redaction_contract(
    view: ContractView,
    *,
    confidential_fields: t.Collection[str] = CONFIDENTIAL_FIELDS,
    expected_public_items: t.Collection[tuple[str, str]] = (),
) -> ContractReport:
    """Functional reusable contract assertion for plain pytest-style tests."""
    return RedactionContract(
        confidential_fields,
        expected_public_items=expected_public_items,
    ).assert_holds(view)


def test_redact_query_string_removes_all_duplicate_secrets_in_order() -> None:
    assert redact_query_string(RAW_QUERY, CONFIDENTIAL_FIELDS) == (
        EXPECTED_QUERY_STRING
    )
    assert redact_query_string("a=1&token=x&a=2", {"token"}) == "a=1&a=2"
    assert redact_query_string("", CONFIDENTIAL_FIELDS) == ""
    assert redact_query_string("tag=alpha&tag=beta", CONFIDENTIAL_FIELDS) == (
        "tag=alpha&tag=beta"
    )
    redacted_once = redact_query_string(RAW_QUERY, CONFIDENTIAL_FIELDS)
    assert redact_query_string(redacted_once, CONFIDENTIAL_FIELDS) == redacted_once


def test_duplicate_public_and_confidential_fields_run_full_chain() -> None:
    contract = RedactionContract(
        CONFIDENTIAL_FIELDS, expected_public_items=EXPECTED_PUBLIC_ITEMS
    )

    # Werkzeug request construction keeps the raw repeated pairs and ordering.
    builder = EnvironBuilder(path=RAW_REQUEST_TARGET)
    try:
        built_environ = builder.get_environ()
    finally:
        builder.close()

    assert built_environ["QUERY_STRING"] == RAW_QUERY
    assert built_environ["REQUEST_URI"] == RAW_REQUEST_TARGET
    raw_args = Request(built_environ).args
    # MultiDict groups duplicate keys while preserving per-key value order.
    assert raw_args.getlist("tag") == ["alpha", "beta"]
    assert raw_args.getlist("token") == list(SECRET_CANARIES)
    assert raw_args.getlist("scope") == ["read"]
    assert list(raw_args.items(multi=True)) == [
        ("tag", "alpha"),
        ("tag", "beta"),
        ("token", SECRET_CANARIES[0]),
        ("token", SECRET_CANARIES[1]),
        ("scope", "read"),
    ]

    # Gateway boundary transforms the constructed WSGI environ.
    sanitized_environ = redact_environ(dict(built_environ), CONFIDENTIAL_FIELDS)
    direct_request = Request(sanitized_environ)
    direct_view = ContractView.from_environ(sanitized_environ, direct_request)

    report = contract.assert_holds(direct_view)
    assert report.ordered_items == EXPECTED_PUBLIC_ITEMS

    # Ordinary MultiDict values, duplicates and order are verifiable.
    assert direct_request.args.getlist("tag") == ["alpha", "beta"]
    assert direct_request.args.getlist("scope") == ["read"]
    assert direct_request.args.getlist("token") == []
    assert [name for name, _ in direct_request.args.items(multi=True)] == [
        "tag",
        "tag",
        "scope",
    ]
    assert list(direct_request.args.items(multi=True)) == list(EXPECTED_PUBLIC_ITEMS)
    assert_multidict_contract(direct_request.args, EXPECTED_PUBLIC_ITEMS)
    assert direct_request.url == EXPECTED_DIAGNOSTIC_URL
    assert sanitized_environ["QUERY_STRING"] == EXPECTED_QUERY_STRING
    expected_target = f"{DIAGNOSTIC_PATH}?{EXPECTED_QUERY_STRING}"
    assert sanitized_environ["REQUEST_URI"] == expected_target
    assert sanitized_environ["RAW_URI"] == expected_target

    # Complete WSGI chain: gateway middleware -> diagnostic application, driven
    # by the Werkzeug test client with an EnvironBuilder-constructed request.
    client = Client(QueryRedactionGateway(diagnostic_app, CONFIDENTIAL_FIELDS))
    response = client.open(EnvironBuilder(path=RAW_REQUEST_TARGET))

    assert response.status_code == 200
    assert response.mimetype == "application/json"
    payload = response.get_json()

    chain_report = assert_redaction_contract(
        ContractView.from_diagnostic_payload(payload),
        confidential_fields=CONFIDENTIAL_FIELDS,
        expected_public_items=EXPECTED_PUBLIC_ITEMS,
    )
    assert chain_report.ordered_items == EXPECTED_PUBLIC_ITEMS

    # The diagnostic URL result and echoed args agree with the environ view.
    assert payload["diagnostic_url"] == EXPECTED_DIAGNOSTIC_URL
    assert payload["full_path"] == expected_target
    assert payload["query_string"] == EXPECTED_QUERY_STRING
    assert payload["request_uri"] == expected_target
    assert payload["args"] == [list(item) for item in EXPECTED_PUBLIC_ITEMS]

    # Secret canary values never appear on any post-gateway surface.
    response_text = response.get_data(as_text=True)
    serialized_payload = json.dumps(payload)
    for canary in SECRET_CANARIES:
        assert canary not in response_text
        assert canary not in serialized_payload
        assert canary not in sanitized_environ["QUERY_STRING"]
        assert canary not in direct_request.url


def test_contract_distinguishes_residue_and_keeps_values_out_of_errors() -> None:
    builder = EnvironBuilder(path=RAW_REQUEST_TARGET)
    environ = builder.get_environ()
    builder.close()

    contract = RedactionContract({"token"})
    with pytest.raises(ConfidentialFieldResidueError) as exc_info:
        contract.assert_holds(ContractView.from_environ(environ))

    error = exc_info.value
    assert error.category == "confidential_residue"
    assert isinstance(error, AssertionError)
    assert not isinstance(error, QueryParseContractError)
    assert error.field_names == ("token",)
    assert set(error.residue_view) == {
        VIEW_ENVIRON_QUERY,
        VIEW_ENVIRON_REQUEST_URI,
        VIEW_ENVIRON_RAW_URI,
        VIEW_REQUEST_ARGS,
        VIEW_DIAGNOSTIC_URL,
    }
    # Both duplicate confidential occurrences remain visible by field name.
    assert error.residue_view[VIEW_ENVIRON_QUERY] == ("token", "token")
    assert error.residue_view[VIEW_REQUEST_ARGS] == ("token", "token")
    assert error.residue_view[VIEW_DIAGNOSTIC_URL] == ("token", "token")

    message = str(error)
    assert "token" in message
    assert "residue_view" in message
    for canary in SECRET_CANARIES:
        assert canary not in message


def test_contract_classifies_corrupted_gateway_output_as_parse_failure() -> None:
    # Naive textual deletion removes the token=... text but leaves the adjacent
    # separators, producing blank query fields ("tag=alpha&&tag=beta&&...").
    corrupted_query = re.sub(r"token=[^&]*", "", RAW_QUERY)
    assert corrupted_query == "tag=alpha&&tag=beta&&scope=read"

    builder = EnvironBuilder(path="/diagnostics?safe=1")
    environ = builder.get_environ()
    builder.close()
    environ["QUERY_STRING"] = corrupted_query
    corrupted_target = f"{DIAGNOSTIC_PATH}?{corrupted_query}"
    environ["REQUEST_URI"] = corrupted_target
    environ["RAW_URI"] = corrupted_target

    contract = RedactionContract(
        CONFIDENTIAL_FIELDS, expected_public_items=EXPECTED_PUBLIC_ITEMS
    )
    with pytest.raises(QueryParseContractError) as exc_info:
        contract.assert_holds(ContractView.from_environ(environ))

    error = exc_info.value
    assert error.category == "parse_failure"
    assert not isinstance(error, ConfidentialFieldResidueError)
    assert error.residue_view[VIEW_ENVIRON_QUERY] == ("tag", "tag", "scope")
    message = str(error)
    assert "parse failure" in message
    assert "tag" in message
    for canary in SECRET_CANARIES:
        assert canary not in message


def test_contract_flags_cross_view_sequence_mismatch_as_parse_failure() -> None:
    # QUERY_STRING is clean but the diagnostic URL still carries a stale,
    # shorter query, so the three views no longer describe one sequence.
    clean_query = EXPECTED_QUERY_STRING
    stale_diagnostic_url = f"http://localhost{DIAGNOSTIC_PATH}?tag=alpha&tag=beta"
    view = ContractView(
        environ={
            "QUERY_STRING": clean_query,
            "REQUEST_URI": f"{DIAGNOSTIC_PATH}?{clean_query}",
            "RAW_URI": f"{DIAGNOSTIC_PATH}?{clean_query}",
        },
        request_args=MultiDict(EXPECTED_PUBLIC_ITEMS),
        diagnostic_url=stale_diagnostic_url,
    )

    contract = RedactionContract(CONFIDENTIAL_FIELDS)
    with pytest.raises(QueryParseContractError) as exc_info:
        contract.assert_holds(view)

    error = exc_info.value
    assert error.category == "parse_failure"
    assert VIEW_DIAGNOSTIC_URL in str(error)
    assert error.residue_view[VIEW_DIAGNOSTIC_URL] == ("tag", "tag")


def _run_contract_checks() -> int:
    """Run the zero-argument checks when the module is executed directly.

    Pytest remains the primary runner; this entry point also lets the complete
    chain be exercised by running this file with the project Python.
    """
    checks = sorted(
        (name, func)
        for name, func in globals().items()
        if name.startswith("test_") and callable(func)
    )
    for name, check in checks:
        try:
            check()
        except AssertionError as exc:
            print(f"FAIL {name}: {type(exc).__name__}: {exc}")
            return 1
        print(f"PASS {name}")
    print(f"{len(checks)} contract checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(_run_contract_checks())
