# Field Ownership and Redaction

The JSON log format publishes a fixed set of field names and shapes (the
[`LogRecord` attributes][logrecord-attributes] selected by `fmt`, the targets of
[`rename_fields`][rename-fields], `defaults`, `static_fields`, the timestamp and
the platform license marker).  Teams often attach dynamic data through
`extra=` or a dictionary message, and those extension fields may declare keys
with the same names as the public structures — including nested same-named
trees such as an `employee` profile.

By default `python-json-logger` keeps its historical precedence (a later
source replaces an earlier value for the same output key).  The opt-in **field
ownership** mode fixes ownership between construction, renaming and
serialization so that platform fields can never be overridden by extension
data, conflicts produce a minimal diagnostic, and the platform's redaction
declarations are applied as the final authority on sensitive shapes.

[logrecord-attributes]: https://docs.python.org/3/library/logging.html#logrecord-attributes
[rename-fields]: quickstart.md#renaming-fields

## Enabling the mode

The mode is enabled by passing `field_ownership=True`, or by configuring a
platform policy with `redact_fields` or `license_marker`.  With none of these
options the formatter behaves exactly as before.

```python
import logging
import io
from pythonjsonlogger.json import JsonFormatter

buffer = io.StringIO()
handler = logging.StreamHandler(buffer)
handler.setFormatter(
    JsonFormatter(
        ["message", "levelname"],
        rename_fields={"levelname": "log.level"},
        field_ownership=True,
    )
)
logger = logging.getLogger("ownership.example")
logger.addHandler(handler)
logger.setLevel(logging.INFO)

logger.info("started", extra={"log.level": "FORGED"})
print(buffer.getvalue())
# {"message": "started", "log.level": "INFO", "license": "BSD-2-Clause"}
```

The renamed platform field `log.level` keeps the record's real level (`INFO`);
the extension value `"FORGED"` is ignored.  A
[`FieldConflictWarning`][field-conflict-warning] is emitted for the collision
and the structured diagnostic is available on `formatter.field_conflicts`.

[field-conflict-warning]: reference/pythonjsonlogger/ownership.md#pythonjsonlogger.ownership.FieldConflictWarning

## Ownership rules

Ownership is fixed when the formatter is constructed, using the **final output
names** after `rename_fields`:

- Platform-owned keys: fields selected by `fmt`, every `rename_fields` target,
  `defaults`, `static_fields`, the timestamp key and the license marker.
- Extension keys: non-reserved `LogRecord` attributes supplied through
  `extra=` and keys coming from a dictionary message.

When an extension key collides with a platform-owned output key the platform
value always wins, regardless of the order in which the extension mapping was
built or whether the data arrived through `extra=` or a dictionary message.
The warning is deduplicated once per output key and extension source for the
lifetime of the formatter; every collision is still recorded in
`formatter.field_conflicts` as a [`FieldConflict`][field-conflict].

[field-conflict]: reference/pythonjsonlogger/ownership.md#pythonjsonlogger.ownership.FieldConflict

```python
for conflict in formatter.field_conflicts:
    print(conflict.output_key, conflict.source, conflict.platform_source)
# log.level extra required_fields
```

## Platform license marker

The public license marker is a platform field whose value is sourced from
package metadata (`License-Expression`, falling back to `BSD-2-Clause`).  It
is emitted at the `license` key whenever the ownership mode is active and can
never be supplied or overridden by extension fields:

```python
formatter = JsonFormatter(field_ownership=True)  # emits "license": "BSD-2-Clause"
formatter = JsonFormatter(license_marker="platform.license")  # custom output key
formatter = JsonFormatter(field_ownership=True, license_marker=False)  # disable
```

## Redaction declarations

`redact_fields` declares the platform's sensitive paths using dotted names in
the **final JSON output** namespace (after renaming).  Paths can be given as a
sequence of paths (masked with `***`) or as a mapping of path to a custom mask
string:

```python
formatter = JsonFormatter(
    ["message"],
    redact_fields=["employee.email", "employee.profile.ssn"],
)

logger.info(
    "employee update",
    extra={
        "employee": {
            "name": "Alice",
            "email": "alice@example.com",
            "profile": {"ssn": "123-45-6789"},
        }
    },
)
# {"message": "employee update", "employee": {
#     "name": "Alice",
#     "email": "***",
#     "profile": {"ssn": "***"}
# }, "license": "BSD-2-Clause"}
```

Redaction runs after all field sources (and after `process_log_record`) have
been merged.  Because the declarations live on the formatter and are applied
as the final step, extension fields cannot disable a rule, change its mask, or
expose a declared value through a same-named nested tree — no matter the
insertion order or entry channel.  When an extension supplies a tree rooted at
a redaction-declared path, a conflict diagnostic is emitted while the declared
leaves are still masked in place.

For programmatic use the normalization and masking are available as
[`RedactionPolicy`][redaction-policy] and the registry as
[`FieldOwnership`][field-ownership].

[redaction-policy]: reference/pythonjsonlogger/ownership.md#pythonjsonlogger.ownership.RedactionPolicy
[field-ownership]: reference/pythonjsonlogger/ownership.md#pythonjsonlogger.ownership.FieldOwnership

## Backwards compatibility

The ownership and redaction layer is strictly opt-in.  A plain `JsonFormatter()`
(or any formatter constructed without `field_ownership`, `redact_fields` or
`license_marker`) uses the original assembly and precedence semantics, emits
no ownership warnings and does not add a license field.
