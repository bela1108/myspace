### IMPORTS
### ============================================================================
## Future
from __future__ import annotations

## Standard Library
import io
import json
import logging
import warnings
from itertools import count
from typing import Any
from collections.abc import Generator

## Installed
import pytest

## Application
import pythonjsonlogger
from pythonjsonlogger.json import JsonFormatter
from pythonjsonlogger.ownership import (
    DEFAULT_REDACTION_MASK,
    PUBLIC_LOG_FIELDS,
    FieldConflictWarning,
    FieldOwnership,
    RedactionPolicy,
    get_platform_license,
)

if pythonjsonlogger.ORJSON_AVAILABLE:
    from pythonjsonlogger.orjson import OrjsonFormatter

if pythonjsonlogger.MSGSPEC_AVAILABLE:
    from pythonjsonlogger.msgspec import MsgspecFormatter


### SETUP
### ============================================================================
ALL_FORMATTERS: list[type[Any]] = [JsonFormatter]
if pythonjsonlogger.ORJSON_AVAILABLE:
    ALL_FORMATTERS.append(OrjsonFormatter)  # type: ignore[unbound-name]
if pythonjsonlogger.MSGSPEC_AVAILABLE:
    ALL_FORMATTERS.append(MsgspecFormatter)  # type: ignore[unbound-name]

_SINK_COUNTER = count()


class Sink:
    """A logger/handler/buffer bundle for formatting assertions."""

    def __init__(self, formatter: Any) -> None:
        self.logger = logging.getLogger(f"pythonjsonlogger.ownership.{next(_SINK_COUNTER)}")
        self.logger.setLevel(logging.DEBUG)
        self.buffer = io.StringIO()
        self.handler = logging.StreamHandler(self.buffer)
        self.handler.setFormatter(formatter)
        self.logger.addHandler(self.handler)

    def close(self) -> None:
        self.logger.removeHandler(self.handler)
        self.handler.close()
        self.buffer.close()

    def text(self) -> str:
        return self.buffer.getvalue()

    def json(self) -> dict[str, Any]:
        return json.loads(self.buffer.getvalue())


@pytest.fixture
def sinks() -> Generator[Any, None, None]:
    created: list[Sink] = []

    def make(formatter: Any) -> Sink:
        sink = Sink(formatter)
        created.append(sink)
        return sink

    yield make
    for sink in created:
        sink.close()
    return


def employee_extra(*, reverse: bool = False) -> dict[str, Any]:
    profile = {"ssn": "123-45-6789", "home": "Main St 1"}
    employee = {
        "name": "Alice Employee",
        "email": "alice@example.com",
        "profile": profile,
    }
    if reverse:
        employee = {key: employee[key] for key in reversed(list(employee))}
        profile = {key: profile[key] for key in reversed(list(profile))}
        employee["profile"] = profile
    return {"employee": employee, "team": "platform"}


### LEGACY COMPATIBILITY
### ============================================================================
def test_default_path_keeps_historical_precedence(sinks: Any) -> None:
    sink = sinks(JsonFormatter(static_fields={"environment": "platform"}))
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        sink.logger.info("hello", extra={"environment": "team"})

    assert sink.json()["environment"] == "team"
    assert not [w for w in caught if issubclass(w.category, FieldConflictWarning)]
    assert sink.handler.formatter.field_conflicts == ()


def test_ownership_disabled_by_default(sinks: Any) -> None:
    formatter = JsonFormatter()
    assert formatter._ownership_mode is False
    assert formatter.redaction is None
    assert formatter.field_conflicts == ()
    sink = sinks(formatter)
    sink.logger.info("hello", extra={"any_key": 1})
    assert sink.json()["any_key"] == 1


### LICENSE MARKER
### ============================================================================
def test_license_marker_comes_from_platform(sinks: Any) -> None:
    sink = sinks(JsonFormatter(field_ownership=True))
    sink.logger.info("hello")

    data = sink.json()
    assert data["license"] == get_platform_license() == "BSD-2-Clause"


@pytest.mark.parametrize("channel", ["extra", "message_dict"])
def test_license_marker_cannot_be_overridden_by_extension(sinks: Any, channel: str) -> None:
    sink = sinks(JsonFormatter(field_ownership=True))
    with pytest.warns(FieldConflictWarning, match="license"):
        if channel == "extra":
            sink.logger.info("hello", extra={"license": "MIT"})
        else:
            sink.logger.info({"license": "MIT", "event": "login"})

    data = sink.json()
    assert data["license"] == "BSD-2-Clause"
    conflicts = sink.handler.formatter.field_conflicts
    assert conflicts[-1].output_key == "license"
    assert conflicts[-1].source == channel
    assert conflicts[-1].platform_source == "license_marker"


def test_license_marker_custom_key(sinks: Any) -> None:
    sink = sinks(JsonFormatter(field_ownership=True, license_marker="platform.license"))
    with pytest.warns(FieldConflictWarning, match="platform\\.license"):
        sink.logger.info("hello", extra={"platform.license": "Apache-2.0"})

    data = sink.json()
    assert data["platform.license"] == "BSD-2-Clause"
    assert "license" not in data


def test_license_marker_can_be_disabled(sinks: Any) -> None:
    sink = sinks(JsonFormatter(field_ownership=True, license_marker=False))
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        sink.logger.info("hello", extra={"license": "MIT"})

    assert sink.json()["license"] == "MIT"
    assert not [w for w in caught if issubclass(w.category, FieldConflictWarning)]


### FIELD OWNERSHIP ACROSS RENAME AND SOURCES
### ============================================================================
def test_renamed_platform_field_wins_over_same_named_extra(sinks: Any) -> None:
    sink = sinks(
        JsonFormatter(
            ["message", "levelname"],
            rename_fields={"levelname": "log.level"},
            field_ownership=True,
        )
    )
    with pytest.warns(FieldConflictWarning, match="log\\.level"):
        sink.logger.info("hello", extra={"log.level": "FORGED"})

    data = sink.json()
    assert data["log.level"] == "INFO"
    conflict = sink.handler.formatter.field_conflicts[0]
    assert conflict.output_key == "log.level"
    assert conflict.platform_source == "required_fields"


@pytest.mark.parametrize("reverse", [False, True])
def test_collision_resolution_is_independent_of_extra_order(sinks: Any, reverse: bool) -> None:
    colliding = {"log.level": "FORGED", "safe": "ok"}
    ordered = dict(reversed(list(colliding.items()))) if reverse else colliding
    sink = sinks(
        JsonFormatter(
            ["levelname"],
            rename_fields={"levelname": "log.level"},
            field_ownership=True,
        )
    )
    with pytest.warns(FieldConflictWarning):
        sink.logger.info("hello", extra=ordered)

    data = sink.json()
    assert data["log.level"] == "INFO"
    assert data["safe"] == "ok"


def test_static_and_default_fields_are_platform_owned(sinks: Any) -> None:
    sink = sinks(
        JsonFormatter(
            defaults={"environment": "dev"},
            static_fields={"service": "platform"},
            field_ownership=True,
        )
    )
    with pytest.warns(FieldConflictWarning):
        sink.logger.info("hello", extra={"environment": "prod", "service": "team-service"})

    data = sink.json()
    assert data["environment"] == "dev"
    assert data["service"] == "platform"
    sources = {c.output_key: c.platform_source for c in sink.handler.formatter.field_conflicts}
    assert sources["environment"] == "defaults"
    assert sources["service"] == "static_fields"


def test_timestamp_key_is_platform_owned(sinks: Any) -> None:
    sink = sinks(JsonFormatter(timestamp="ts", field_ownership=True))
    with pytest.warns(FieldConflictWarning, match="'ts'"):
        sink.logger.info("hello", extra={"ts": "not-a-timestamp"})

    data = sink.json()
    assert data["ts"] != "not-a-timestamp"
    assert isinstance(data["ts"], str) and "T" in data["ts"]


def test_keep_missing_rename_target_is_protected(sinks: Any) -> None:
    sink = sinks(
        JsonFormatter(
            rename_fields={"missing_field": "new_field"},
            rename_fields_keep_missing=True,
            field_ownership=True,
        )
    )
    with pytest.warns(FieldConflictWarning, match="new_field"):
        sink.logger.info("hello", extra={"new_field": "extension"})

    assert sink.json()["new_field"] is None


def test_dict_message_collision_is_diagnosed_as_extension(sinks: Any) -> None:
    sink = sinks(JsonFormatter(static_fields={"environment": "test"}, field_ownership=True))
    with pytest.warns(FieldConflictWarning, match="environment"):
        sink.logger.info({"message": "dict", "environment": "staging"})

    data = sink.json()
    assert data["environment"] == "test"
    assert sink.handler.formatter.field_conflicts[-1].source == "message_dict"


### REDACTION
### ============================================================================
def test_redaction_masks_declared_nested_paths(sinks: Any) -> None:
    sink = sinks(
        JsonFormatter(
            field_ownership=True,
            redact_fields=["employee.email", "employee.profile.ssn"],
        )
    )
    sink.logger.info("employee update", extra=employee_extra())

    raw = sink.text()
    data = sink.json()
    assert data["employee"]["email"] == DEFAULT_REDACTION_MASK
    assert data["employee"]["profile"]["ssn"] == DEFAULT_REDACTION_MASK
    assert data["employee"]["name"] == "Alice Employee"
    assert data["employee"]["profile"]["home"] == "Main St 1"
    assert "alice@example.com" not in raw
    assert "123-45-6789" not in raw


def test_redaction_supports_custom_mask_mapping(sinks: Any) -> None:
    sink = sinks(JsonFormatter(redact_fields={"employee.profile.ssn": "[REDACTED-SSN]"}))
    sink.logger.info("employee update", extra=employee_extra())

    data = sink.json()
    assert data["employee"]["profile"]["ssn"] == "[REDACTED-SSN]"
    assert "123-45-6789" not in sink.text()


@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("channel", ["extra", "message_dict"])
def test_redaction_cannot_be_bypassed_by_order_or_channel(
    sinks: Any, reverse: bool, channel: str
) -> None:
    sink = sinks(
        JsonFormatter(
            redact_fields=["employee.email", "employee.profile.ssn"],
        )
    )
    payload = employee_extra(reverse=reverse)["employee"]
    if channel == "extra":
        sink.logger.info("employee update", extra={"employee": payload})
    else:
        sink.logger.info({"event": "employee update", "employee": payload})

    raw = sink.text()
    assert "alice@example.com" not in raw
    assert "123-45-6789" not in raw
    data = sink.json()
    assert data["employee"]["email"] == "***"
    assert data["employee"]["profile"]["ssn"] == "***"


def test_redaction_runs_after_custom_processing(sinks: Any) -> None:
    class SecretFormatter(JsonFormatter):
        def process_log_record(self, log_data: dict[str, Any]) -> dict[str, Any]:
            log_data["injected_secret"] = "super-secret-value"
            return super().process_log_record(log_data)

    sink = sinks(SecretFormatter(redact_fields=["injected_secret"]))
    sink.logger.info("hello")
    assert sink.json()["injected_secret"] == "***"
    assert "super-secret-value" not in sink.text()


def test_redaction_declaration_is_normalized_once_and_isolated(sinks: Any) -> None:
    declarations = ["employee.ssn"]
    formatter = JsonFormatter(redact_fields=declarations)
    declarations.append("other.path")
    declarations[0] = "changed.path"

    assert formatter.redaction is not None
    assert formatter.redaction.paths() == ("employee.ssn",)

    mapping = {"a.b": "M"}
    formatter2 = JsonFormatter(redact_fields=mapping)
    mapping["c.d"] = "N"
    assert formatter2.redaction.paths() == ("a.b",)
    sink = sinks(formatter2)
    sink.logger.info("hello", extra={"a": {"b": "value"}})
    assert sink.json()["a"]["b"] == "M"


def test_redaction_missing_intermediate_paths_are_safe() -> None:
    policy = RedactionPolicy(["a.b.c", "missing"])
    data = {"a": {"other": 1}}
    assert policy.apply(data) == data
    assert data == {"a": {"other": 1}}


@pytest.mark.parametrize(
    "declarations,expected_error",
    [([""], ValueError), (["a..b"], ValueError), ({"a": 123}, TypeError)],
)
def test_invalid_redaction_declarations(declarations: Any, expected_error: type[Exception]) -> None:
    with pytest.raises(expected_error):
        JsonFormatter(redact_fields=declarations)


def test_same_named_protected_tree_emits_diagnostic_and_masks(sinks: Any) -> None:
    sink = sinks(JsonFormatter(redact_fields=["employee.profile.ssn"]))
    with pytest.warns(FieldConflictWarning, match="employee") as record:
        sink.logger.info("employee update", extra=employee_extra())

    assert any("redaction_declaration" in str(w.message) for w in record.list)
    conflict = sink.handler.formatter.field_conflicts[0]
    assert conflict.output_key == "employee"
    assert conflict.platform_source == "redaction_declaration"
    assert sink.json()["employee"]["profile"]["ssn"] == "***"


def test_conflict_warning_is_minimal_and_deduped_per_key(sinks: Any) -> None:
    sink = sinks(JsonFormatter(field_ownership=True))
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        for _ in range(3):
            sink.logger.info("hello", extra={"license": "MIT"})

    conflict_warnings = [w for w in caught if issubclass(w.category, FieldConflictWarning)]
    assert len(conflict_warnings) == 1
    assert "license" in str(conflict_warnings[0].message)
    # Every collision is still recorded as a structured diagnostic.
    assert len(sink.handler.formatter.field_conflicts) == 3


### REGISTRY UNIT TESTS
### ============================================================================
def test_field_ownership_registry_resolves_owners() -> None:
    ownership = FieldOwnership()
    ownership.register_platform("level", source="required_fields", canonical="levelname")
    ownership.register_platform("level", source="rename_fields", canonical="levelname")

    assert ownership.is_platform_owned("level")
    assert ownership.platform_source("level") == "required_fields"
    assert not ownership.is_platform_owned("extra_key")

    conflict = ownership.record_conflict("level", source="extra", warn=False)
    assert conflict.output_key == "level"
    assert conflict.platform_source == "required_fields"
    assert ownership.conflicts == [conflict]

    ownership.reset_conflicts()
    assert ownership.conflicts == []


def test_public_contract_describes_names_and_shapes() -> None:
    names = {field.name for field in PUBLIC_LOG_FIELDS}
    assert {"message", "levelname", "name", "asctime", "created", "exc_info"} <= names
    message_field = next(field for field in PUBLIC_LOG_FIELDS if field.name == "message")
    assert message_field.shape == "str"
    assert issubclass(FieldConflictWarning, UserWarning)
    assert get_platform_license()


@pytest.mark.parametrize("formatter_class", ALL_FORMATTERS)
def test_ownership_and_redaction_across_json_backends(
    sinks: Any, formatter_class: type[Any]
) -> None:
    sink = sinks(
        formatter_class(
            ["message"],
            rename_fields={"message": "@message"},
            field_ownership=True,
            redact_fields=["profile.ssn"],
        )
    )
    with pytest.warns(FieldConflictWarning):
        sink.logger.info(
            "backend test",
            extra={"@message": "collision", "profile": {"ssn": "secret-123"}},
        )

    raw = sink.text()
    data = json.loads(raw)
    assert data["@message"] == "backend test"
    assert data["profile"]["ssn"] == "***"
    assert "secret-123" not in raw
