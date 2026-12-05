"""Core functionality shared by all JSON loggers"""

### IMPORTS
### ============================================================================
## Future
from __future__ import annotations

## Standard Library
from datetime import datetime, timezone
import logging
import re
import string
import sys
from typing import TypeAlias, Any
from collections.abc import Container, Mapping, Sequence

## Installed

## Application
from .ownership import (
    CANONICAL_FIELD_SHAPES,
    LICENSE_FIELD_NAME,
    FieldConflict,
    FieldOwnership,
    RedactionPolicy,
    get_platform_license,
)

### CONSTANTS
### ============================================================================
RESERVED_ATTRS: list[str] = [
    "args",
    "asctime",
    "created",
    "exc_info",
    "exc_text",
    "filename",
    "funcName",
    "levelname",
    "levelno",
    "lineno",
    "module",
    "msecs",
    "message",
    "msg",
    "name",
    "pathname",
    "process",
    "processName",
    "relativeCreated",
    "stack_info",
    "thread",
    "threadName",
]
"""Default reserved attributes.

These come from the [default attributes of `LogRecord` objects](http://docs.python.org/library/logging.html#logrecord-attributes).

Note:
    Although considered a constant, this list is dependent on the Python version due to
    different `LogRecord` objects having different attributes in different Python versions.

*Changed in 3.0*: `RESERVED_ATTRS` is now `list[str]` instead of `tuple[str, ...]`.
"""

if sys.version_info >= (3, 12):
    # taskName added in python 3.12
    RESERVED_ATTRS.append("taskName")
    RESERVED_ATTRS.sort()


STYLE_STRING_TEMPLATE_REGEX = re.compile(
    r"\$(?:\$|\{(?P<braced>.+?)\}|(?P<named>[_a-z][_a-z0-9]*))", re.IGNORECASE
)  # $ style
STYLE_PERCENT_REGEX = re.compile(r"%(?:%|\((?P<named>.+?)\))", re.IGNORECASE)  # % style

## Type Aliases
## -----------------------------------------------------------------------------
LogData: TypeAlias = dict[str, Any]
"""Type alias

*Changed in 4.0*: renamed from `LogRecord` to `LogData`
"""


### FUNCTIONS
### ============================================================================
def merge_record_extra(
    record: logging.LogRecord,
    target: dict[Any, Any],
    reserved: Container[str],
    rename_fields: dict[str, str] | None = None,
) -> dict[Any, Any]:
    """
    Merges extra attributes from LogRecord object into target dictionary

    Args:
        record: logging.LogRecord
        target: dict to update
        reserved: dict or list with reserved keys to skip
        rename_fields: an optional dict, used to rename field names in the output.
            e.g. Rename `levelname` to `log.level`: `{'levelname': 'log.level'}`

    *Changed in 3.1*: `reserved` is now `Container[str]`.
    """
    if rename_fields is None:
        rename_fields = {}
    for key, value in record.__dict__.items():
        # this allows to have numeric keys
        if key not in reserved and not (hasattr(key, "startswith") and key.startswith("_")):
            target[rename_fields.get(key, key)] = value
    return target


### CLASSES
### ============================================================================
class BaseJsonFormatter(logging.Formatter):
    """Base class for all formatters

    Must not be used directly.

    *New in 3.1*
    """

    _style: logging.PercentStyle | str  # type: ignore[assignment]

    ## Parent Methods
    ## -------------------------------------------------------------------------
    # pylint: disable=too-many-arguments,super-init-not-called
    def __init__(
        self,
        fmt: str | Sequence[str] | None = None,
        datefmt: str | None = None,
        style: str = "%",
        validate: bool = True,
        *,
        prefix: str = "",
        rename_fields: dict[str, str] | None = None,
        rename_fields_keep_missing: bool = False,
        static_fields: dict[str, Any] | None = None,
        reserved_attrs: Sequence[str] | None = None,
        timestamp: bool | str = False,
        defaults: dict[str, Any] | None = None,
        exc_info_as_array: bool = False,
        stack_info_as_array: bool = False,
        field_ownership: bool = False,
        redact_fields: Sequence[str] | Mapping[str, str] | str | None = None,
        license_marker: bool | str | None = None,
    ) -> None:
        """
        Args:
            fmt: String format or `Sequence` of field names of fields to log.
            datefmt: format to use when formatting `asctime` field
            style: how to extract log fields from `fmt`. Ignored if `fmt` is a `Sequence[str]`.
            validate: validate `fmt` against style, if implementing a custom `style` you
                must set this to `False`. Ignored if `fmt` is a `Sequence[str]`.
            defaults: a dictionary containing default fields that are added before all other fields and
                may be overridden. The supplied fields are still subject to `rename_fields`.
            prefix: an optional string prefix added at the beginning of
                the formatted string
            rename_fields: an optional dict, used to rename field names in the output.
                Rename `message` to `@message`: `{'message': '@message'}`
            rename_fields_keep_missing: When renaming fields, include missing fields in the output.
            static_fields: an optional dict, used to add fields with static values to all logs
            reserved_attrs: an optional list of fields that will be skipped when
                outputting json log record. Pass a list or tuple, not a string.
                Defaults to [all log record attributes][pythonjsonlogger.core.RESERVED_ATTRS].
            timestamp: an optional string/boolean field to add a timestamp when
                outputting the json log record. If string is passed, timestamp will be added
                to log record using string as key. If True boolean is passed, timestamp key
                will be "timestamp". Defaults to False/off.
            exc_info_as_array: break the exc_info into a list of lines based on line breaks,
                including cached exception text in records received over a transport.
            stack_info_as_array: break the stack_info into a list of lines based on line breaks.
            field_ownership: opt in to fixed field ownership across construction,
                renaming and serialization. Platform-owned output keys (selected fields,
                renamed targets, static/default fields and the license marker) always
                keep their platform value; dynamic ``extra`` and dictionary-message
                fields that collide are ignored and emit a minimal
                :class:`~pythonjsonlogger.ownership.FieldConflictWarning`. Defaults to
                ``False``, which keeps the historical last-source-wins behaviour.
            redact_fields: platform redaction declarations as dotted output paths
                (e.g. ``["employee.ssn"]``) or a mapping of path to mask string
                (e.g. ``{"employee.ssn": "***"}``). Rules are applied to the final
                output tree after all sources merge and cannot be overridden by
                extension fields. Providing this enables the ownership mode.
            license_marker: control the public license marker, whose value always
                comes from package metadata. ``None`` (the default; when ownership
                mode is enabled the marker is emitted at ``license``), ``True`` also
                uses ``license``, a string is used as the output key, and ``False``
                disables the marker. Providing any value other than ``None`` enables
                the ownership mode.

        *Changed in 3.1*:

        - you can now use custom values for style by setting validate to `False`.
          The value is stored in `self._style` as a string. The `parse` method will need to be
          overridden in order to support the new style.
        - Renaming fields now preserves the order that fields were added in and avoids adding
          missing fields. The original behaviour, missing fields have a value of `None`, is still
          available by setting `rename_fields_keep_missing` to `True`.

        *Changed in 3.2*: `defaults` argument is no longer ignored.

        *Added in 3.3*: `exc_info_as_array` and `stack_info_as_array` options are added.

        *Added in 4.0*:

        - `fmt` now supports comma separated lists (`style=","`). Note that this style is specific
          to `python-json-logger` and thus care should be taken to not to pass this format to other
          logging Formatter implementations.
        - `fmt` now supports sequences of strings (e.g. lists and tuples) of field names.
        """
        ## logging.Formatter compatibility
        ## ---------------------------------------------------------------------
        if fmt is None or isinstance(fmt, str):
            if style in logging._STYLES:
                _style = logging._STYLES[style][0](fmt)  # type: ignore[operator]
                if validate:
                    _style.validate()
                self._style = _style
                self._fmt = _style._fmt

            elif style == "," or not validate:
                self._style = style
                self._fmt = fmt
                # TODO: Validate comma format

            else:
                raise ValueError("Style must be one of: '%{$,'")

            self._required_fields = self.parse()

        # Note: we do this check second as string is still a Sequence[str]
        elif isinstance(fmt, Sequence):
            self._style = "__sequence__"
            self._fmt = str(fmt)
            self._required_fields = list(fmt)

        self.datefmt = datefmt

        ## JSON Logging specific
        ## ---------------------------------------------------------------------
        self.prefix = prefix

        # Recreate these dicts so DictConfigurator `ext://` / `cfg://` prefixes
        # are converted (ConvertingDict only converts on `__getitem__`) and so
        # later mutation of the caller's dict cannot change formatter state.
        # For more details see: https://github.com/nhairs/python-json-logger/pull/45
        self.rename_fields = (
            {key: rename_fields[key] for key in rename_fields} if rename_fields is not None else {}
        )
        self.static_fields = (
            {key: static_fields[key] for key in static_fields} if static_fields is not None else {}
        )
        self.defaults = {key: defaults[key] for key in defaults} if defaults is not None else {}

        self.rename_fields_keep_missing = rename_fields_keep_missing
        if reserved_attrs is None:
            reserved_attrs = RESERVED_ATTRS
        elif isinstance(reserved_attrs, str):
            raise TypeError("reserved_attrs must be a sequence of field names, not a string")
        self.reserved_attrs = set(reserved_attrs)
        self.timestamp = timestamp

        self._skip_fields = set(self._required_fields)
        self._skip_fields.update(self.reserved_attrs)
        self.exc_info_as_array = exc_info_as_array
        self.stack_info_as_array = stack_info_as_array

        ## Field ownership and platform policy (opt-in)
        ## ---------------------------------------------------------------------
        self.ownership = FieldOwnership()
        self.redaction: RedactionPolicy | None = None
        self._license_output_key: str | None = None
        self._platform_license = get_platform_license()
        self._ownership_mode = bool(
            field_ownership or redact_fields is not None or license_marker is not None
        )

        if self._ownership_mode:
            if redact_fields is not None:
                self.redaction = RedactionPolicy(redact_fields)

            # Register the final output keys of every platform source. Ownership is
            # fixed here, taking rename_fields into account, before any record is
            # formatted so collision resolution is independent of entry order.
            for field in self._required_fields:
                self.ownership.register_platform(
                    self._get_rename(field),
                    source="required_fields",
                    canonical=field,
                    shape=CANONICAL_FIELD_SHAPES.get(field),
                )
            for field in self.defaults:
                self.ownership.register_platform(
                    self._get_rename(field), source="defaults", canonical=field
                )
            for key in self.static_fields:
                self.ownership.register_platform(
                    self._get_rename(key), source="static_fields", canonical=key
                )
            if self.timestamp:
                timestamp_key = self.timestamp if isinstance(self.timestamp, str) else "timestamp"
                self.ownership.register_platform(
                    self._get_rename(timestamp_key),
                    source="timestamp",
                    canonical=timestamp_key,
                )
            for canonical, target in self.rename_fields.items():
                self.ownership.register_platform(
                    target, source="rename_fields", canonical=canonical
                )

            if license_marker is not False:
                license_key = (
                    LICENSE_FIELD_NAME if license_marker in (None, True) else license_marker
                )
                license_output_key = self._get_rename(license_key)
                self._license_output_key = license_output_key
                self.ownership.register_platform(
                    license_output_key,
                    source="license_marker",
                    canonical=LICENSE_FIELD_NAME,
                    shape="str",
                )

            if self.redaction is not None:
                for rule in self.redaction.rules:
                    self.ownership.register_protected_tree(rule.path[0], rule)
        return

    def usesTime(self) -> bool:
        """Return whether the parsed format fields include `asctime`."""
        return "asctime" in self._required_fields

    def format(self, record: logging.LogRecord) -> str:
        """Formats a log record and serializes to json

        When `record.msg` is a `dict`, adding `exc_info` and `stack_info` does not
        modify the caller's dict.

        Args:
            record: the record to format

        *Changed in 4.2.0*: a `dict` `record.msg` is copied instead of modified
        in place.
        """
        message_dict: dict[str, Any] = {}
        # TODO: logging.LogRecord.msg and logging.LogRecord.message in typeshed
        #        are always type of str. We shouldn't need to override that.
        if isinstance(record.msg, dict):
            message_dict = record.msg.copy()
            record.message = ""
        else:
            record.message = record.getMessage()

        # only format time if needed
        if "asctime" in self._required_fields:
            record.asctime = self.formatTime(record, self.datefmt)

        # Display formatted exception, but allow overriding it in the
        # user-supplied dict.
        if record.exc_info and not message_dict.get("exc_info"):
            message_dict["exc_info"] = self.formatException(record.exc_info)
        if not message_dict.get("exc_info") and record.exc_text:
            message_dict["exc_info"] = (
                record.exc_text.splitlines() if self.exc_info_as_array else record.exc_text
            )

        # Display formatted record of stack frames
        # default format is a string returned from :func:`traceback.print_stack`
        if record.stack_info and not message_dict.get("stack_info"):
            message_dict["stack_info"] = self.formatStack(record.stack_info)

        log_data: LogData = {}
        self.add_fields(log_data, record, message_dict)
        log_data = self.process_log_record(log_data)

        # Platform redaction is the final authority on sensitive shapes: it runs
        # after custom processing so no source or ordering can bypass declarations.
        if self._ownership_mode and self.redaction is not None:
            log_data = self.redaction.apply(log_data)

        return self.serialize_log_record(log_data)

    ## JSON Formatter Specific Methods
    ## -------------------------------------------------------------------------
    def parse(self) -> list[str]:
        """Parses format string looking for substitutions

        This method is responsible for returning a list of fields (as strings)
        to include in all log messages.

        You can support custom styles by overriding this method.

        Returns:
            list of fields to be extracted and serialized
        """
        if self._fmt is None:
            return []

        if isinstance(self._style, str):
            if self._style == "__sequence__":
                raise RuntimeError("Must not call parse when fmt is a sequence of strings")

            if self._style == ",":
                return [field.strip() for field in self._fmt.split(",") if field.strip()]

            raise ValueError(f"Style {self._style!r} is not supported")

        if isinstance(self._style, logging.StringTemplateStyle):
            # String templates support both ${name} and $name, and $$ is an escaped literal
            return [
                match.group("braced") or match.group("named")
                for match in STYLE_STRING_TEMPLATE_REGEX.finditer(self._fmt)
                if match.group("braced") or match.group("named")
            ]

        if isinstance(self._style, logging.StrFormatStyle):
            return [
                field_name
                for _, field_name, _, _ in string.Formatter().parse(self._fmt)
                if field_name
            ]

        if isinstance(self._style, logging.PercentStyle):
            # PercentStyle is parent class of StringTemplateStyle and StrFormatStyle
            # so it must be checked last.
            return [
                match.group("named")
                for match in STYLE_PERCENT_REGEX.finditer(self._fmt)
                if match.group("named")
            ]

        raise ValueError(f"Style {self._style!r} is not supported")

    def serialize_log_record(self, log_data: LogData) -> str:
        """Returns the final representation of the data to be logged

        Args:
            log_data: the data

        *Changed in 4.0*: `log_record` renamed to `log_data`
        """
        return self.prefix + self.jsonify_log_record(log_data)

    def add_fields(
        self,
        log_data: dict[str, Any],
        record: logging.LogRecord,
        message_dict: dict[str, Any],
    ) -> None:
        """Extract fields from a LogRecord for logging

        This method can be overridden to implement custom logic for adding fields.

        Args:
            log_data: data that will be logged
            record: the record to extract data from
            message_dict: dictionary that was logged instead of a message. e.g
                `logger.info({"is_this_message_dict": True})`

        *Changed in 4.0*: `log_record` renamed to `log_data`
        *Changed in 4.3*: when the opt-in field ownership mode is enabled the
        assembly is routed through :meth:`_add_fields_owned`; otherwise the
        historical behaviour in :meth:`_add_fields_legacy` is used unchanged.
        """
        if self._ownership_mode:
            self._add_fields_owned(log_data, record, message_dict)
        else:
            self._add_fields_legacy(log_data, record, message_dict)
        return

    def _add_fields_legacy(
        self,
        log_data: dict[str, Any],
        record: logging.LogRecord,
        message_dict: dict[str, Any],
    ) -> None:
        """Historical field assembly with last-source-wins precedence.

        This is the pre-4.3 behaviour and is used whenever field ownership is not
        enabled.
        """
        for field in self.defaults:
            log_data[self._get_rename(field)] = self.defaults[field]

        for field in self._required_fields:
            log_data[self._get_rename(field)] = record.__dict__.get(field)

        for data_dict in [self.static_fields, message_dict]:
            for key, value in data_dict.items():
                log_data[self._get_rename(key)] = value

        merge_record_extra(
            record,
            log_data,
            reserved=self._skip_fields,
            rename_fields=self.rename_fields,
        )

        if self.timestamp:
            key = self.timestamp if isinstance(self.timestamp, str) else "timestamp"
            log_data[self._get_rename(key)] = datetime.fromtimestamp(
                record.created, tz=timezone.utc
            )

        if self.rename_fields_keep_missing:
            for field in self.rename_fields.values():
                if field not in log_data:
                    log_data[field] = None
        return

    def _add_fields_owned(
        self,
        log_data: dict[str, Any],
        record: logging.LogRecord,
        message_dict: dict[str, Any],
    ) -> None:
        """Assemble fields with platform ownership fixed across every source.

        Platform configuration layers write directly and keep their value;
        dynamic extension fields (dictionary messages and ``extra`` attributes)
        are routed through :meth:`_put_extension_field`, which resolves collisions
        in favour of the platform and records a minimal diagnostic.
        """
        for field in self.defaults:
            log_data[self._get_rename(field)] = self.defaults[field]

        for field in self._required_fields:
            log_data[self._get_rename(field)] = record.__dict__.get(field)

        for key, value in self.static_fields.items():
            log_data[self._get_rename(key)] = value

        # A dictionary message is dynamic extension data.  The ``exc_info`` and
        # ``stack_info`` entries injected into the copied dict by ``format`` are
        # formatter-produced platform runtime fields, so their origin is split
        # using the caller's original mapping.
        user_message = record.msg if isinstance(record.msg, dict) else {}
        for key, value in message_dict.items():
            output_key = self._get_rename(key)
            if key in user_message:
                self._put_extension_field(log_data, output_key, value, source="message_dict")
            else:
                log_data[output_key] = value

        extra_fields = merge_record_extra(
            record,
            {},
            reserved=self._skip_fields,
            rename_fields=None,
        )
        for key, value in extra_fields.items():
            output_key = self._get_rename(key)
            self._put_extension_field(log_data, output_key, value, source="extra")

        if self.timestamp:
            key = self.timestamp if isinstance(self.timestamp, str) else "timestamp"
            log_data[self._get_rename(key)] = datetime.fromtimestamp(
                record.created, tz=timezone.utc
            )

        # The license marker is a platform field whose value never comes from
        # log data; writing it last makes the ownership guarantee explicit.
        if self._license_output_key is not None:
            log_data[self._license_output_key] = self._platform_license

        if self.rename_fields_keep_missing:
            for field in self.rename_fields.values():
                if field not in log_data:
                    log_data[field] = None
        return

    def _put_extension_field(
        self,
        log_data: dict[str, Any],
        output_key: Any,
        value: Any,
        *,
        source: str,
    ) -> None:
        """Write an extension field unless it collides with platform ownership."""
        ownership = self.ownership
        if ownership.is_platform_owned(output_key):
            ownership.record_conflict(output_key, source=source)
            return
        if ownership.is_protected_tree_root(output_key) and isinstance(value, dict):
            # Same-named tree covered by a platform redaction declaration: keep
            # the data but diagnose the collision; the final redaction pass masks
            # every declared path regardless of entry order.
            ownership.record_conflict(
                output_key,
                source=source,
                platform_source="redaction_declaration",
            )
        log_data[output_key] = value
        return

    @property
    def field_conflicts(self) -> tuple[FieldConflict, ...]:
        """Conflict diagnostics collected by the ownership layer.

        Empty unless the opt-in field ownership mode is enabled.
        """
        return tuple(self.ownership.conflicts)

    def _get_rename(self, key: str) -> str:
        return self.rename_fields.get(key, key)

    # Child Methods
    # ..........................................................................
    def jsonify_log_record(self, log_data: LogData) -> str:
        """Convert the log data into a JSON string.

        Child classes MUST override this method.

        Args:
            log_data: the data to serialize

        *Changed in 4.0*: `log_record` renamed to `log_data`
        """
        raise NotImplementedError()

    def process_log_record(self, log_data: LogData) -> LogData:
        """Custom processing of the data to be logged.

        Child classes can override this method to alter the log record before it
        is serialized.

        Args:
            log_data: incoming data

        *Changed in 4.0*: `log_record` renamed to `log_data`
        """
        return log_data

    def formatException(self, ei) -> str | list[str]:  # type: ignore[override]
        """Format and return the specified exception information.

        If exc_info_as_array is set to True, This method returns an array of strings.
        """
        exception_info_str = super().formatException(ei)
        return exception_info_str.splitlines() if self.exc_info_as_array else exception_info_str

    def formatStack(self, stack_info) -> str | list[str]:  # type: ignore[override]
        """Format and return the specified stack information.

        If stack_info_as_array is set to True, This method returns an array of strings.
        """
        stack_info_str = super().formatStack(stack_info)
        return stack_info_str.splitlines() if self.stack_info_as_array else stack_info_str
