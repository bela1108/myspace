r"""
===========================================================
B116: Check permissions passed to a trusted file factory
===========================================================

Projects often wrap file creation in a local factory so that every handle is
created with restrictive permissions.  This check is opt-in: it only examines
calls to factories named in the ``trusted_file_factory`` config block.

The configured permission argument is resolved from keyword arguments, the
factory's local signature and its defaults, local aliases, and explicit
constant conversions such as ``int("600", 8)`` or ``stat.S_IRUSR |
stat.S_IWUSR``.  If a value cannot be proven statically, the check reports a
low-severity manual-review item at the argument's source instead of treating
the value as safe or insecure.

**Config Options:**

.. code-block:: yaml

    trusted_file_factory:
        factories:
            - project.files.restricted_open
        permission_argument: permissions
        maximum_mode: 0o600

``factories`` may be a single dotted name or a list.  A dispatch-table entry
may also be a mapping with its own ``permission_argument``, ``position``,
``maximum_mode`` or ``allowed_values``.  When ``permission_argument`` is
omitted, the check infers it from a local factory signature.  Without a
configured factory the plugin does not run.

.. versionadded:: 1.8.0
"""  # noqa: E501
import ast
import stat

import bandit
from bandit.core import issue
from bandit.core import test_properties as test


_CONFIG_NAME = "trusted_file_factory"
_DEFAULT_MAXIMUM_MODE = 0o600
_PERMISSION_NAMES = (
    "permissions",
    "permission",
    "perm",
    "perms",
    "file_permissions",
    "file_mode",
    "mode",
    "mask",
)
_FACTORY_KEYS = (
    "factories",
    "trusted_factories",
    "trusted_factory_paths",
    "factory_names",
    "factory",
    "trusted_factory",
    "names",
)
_CONFIG_OPTION_KEYS = set(_FACTORY_KEYS) | {
    "permission_argument",
    "permission_parameter",
    "permission_arg",
    "permission_name",
    "argument",
    "parameter",
    "position",
    "permission_position",
    "argument_index",
    "index",
    "maximum_mode",
    "max_mode",
    "permission_mask",
    "maximum_permissions",
    "max_permissions",
    "allowed_values",
    "allowed_permissions",
    "permission_values",
    "permissions_allowlist",
    "allowed_modes",
    "open_modes",
}
_STAT_VALUES = {}
for _name in dir(stat):
    if _name.startswith("S_I") and isinstance(getattr(stat, _name), int):
        _value = getattr(stat, _name)
        _STAT_VALUES[_name] = _value
        _STAT_VALUES[f"stat.{_name}"] = _value


def gen_config(name):
    if name == _CONFIG_NAME:
        return {"factories": []}


def _first(entry, defaults, keys, fallback=None):
    for source in (entry, defaults):
        if not isinstance(source, dict):
            continue
        for key in keys:
            if key in source and source[key] is not None:
                return source[key]
    return fallback


def _factory_name(entry):
    if isinstance(entry, str):
        return entry
    if not isinstance(entry, dict):
        return None

    for key in (
        "qualname",
        "qualified_name",
        "name",
        "factory",
        "function",
        "path",
    ):
        value = entry.get(key)
        if isinstance(value, str) and value:
            module = entry.get("module")
            if module and "." not in value:
                return f"{module}.{value}"
            return value
    return None


def _normalise_factories(config):
    if not config:
        return [], {}

    defaults = config if isinstance(config, dict) else {}
    raw = config
    if isinstance(config, dict):
        for key in _FACTORY_KEYS:
            if key in config:
                raw = config[key]
                break
        else:
            if _factory_name(config):
                raw = [config]
            else:
                raw = {
                    key: value
                    for key, value in config.items()
                    if key not in _CONFIG_OPTION_KEYS
                    and isinstance(value, (dict, str))
                }

    if isinstance(raw, dict):
        if _factory_name(raw):
            raw = [raw]
        else:
            raw = [
                {**value, "name": key} if isinstance(value, dict) else key
                for key, value in raw.items()
            ]
    elif isinstance(raw, str):
        raw = [raw]
    elif not isinstance(raw, (list, tuple)):
        raw = []

    specs = []
    for entry in raw:
        name = _factory_name(entry)
        if not name:
            continue
        entry_config = entry if isinstance(entry, dict) else {}
        specs.append(
            {
                "name": name,
                "permission_argument": _first(
                    entry_config,
                    defaults,
                    (
                        "permission_argument",
                        "permission_parameter",
                        "permission_arg",
                        "permission_name",
                        "argument",
                        "parameter",
                    ),
                ),
                "position": _first(
                    entry_config,
                    defaults,
                    (
                        "position",
                        "permission_position",
                        "argument_index",
                        "index",
                    ),
                ),
                "maximum_mode": _first(
                    entry_config,
                    defaults,
                    (
                        "maximum_mode",
                        "max_mode",
                        "permission_mask",
                        "maximum_permissions",
                        "max_permissions",
                    ),
                    _DEFAULT_MAXIMUM_MODE,
                ),
                "allowed_values": _first(
                    entry_config,
                    defaults,
                    (
                        "allowed_values",
                        "allowed_permissions",
                        "permission_values",
                        "permissions_allowlist",
                    ),
                ),
                "allowed_modes": _first(
                    entry_config,
                    defaults,
                    ("allowed_modes", "open_modes"),
                ),
            }
        )
    return specs, defaults


def _reference_name(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _reference_name(node.value)
        if base:
            return f"{base}.{node.attr}"
    return None


def _resolve_reference(name, bindings, import_aliases, seen=None):
    """Resolve local aliases and imported module aliases to a dotted name."""
    if not name:
        return name
    seen = seen or set()
    if name in seen:
        return name
    seen.add(name)

    if name in bindings:
        bound = _reference_name(bindings[name])
        if bound:
            return _resolve_reference(bound, bindings, import_aliases, seen)

    head, dot, tail = name.partition(".")
    if head in import_aliases:
        resolved = import_aliases[head]
        if dot:
            resolved = f"{resolved}.{tail}"
        return _resolve_reference(resolved, bindings, import_aliases, seen)
    return name


def _call_target_names(context):
    raw_name = context.call_function_name_qual or context.call_function_name
    if not raw_name:
        raw_name = _reference_name(context.node.func)
    if not raw_name:
        return []

    bindings = context.local_bindings
    aliases = context.import_aliases or {}
    resolved = _resolve_reference(raw_name, bindings, aliases)
    names = {raw_name, resolved}
    if resolved:
        names.add(resolved.rsplit(".", 1)[-1])
    if raw_name:
        names.add(raw_name.rsplit(".", 1)[-1])
    return [name for name in names if name]


def _name_matches(configured_name, call_names):
    configured = configured_name.strip()
    for call_name in call_names:
        if configured == call_name:
            return True
        if "." not in configured:
            if call_name.rsplit(".", 1)[-1] == configured:
                return True
        elif "." not in call_name:
            if configured.endswith("." + call_name):
                return True
        elif configured.endswith("." + call_name) or call_name.endswith(
            "." + configured
        ):
            return True
    return False


def _find_function_info(context, spec, call_names):
    definitions = context.function_defs
    for call_name in call_names:
        if call_name in definitions:
            return definitions[call_name]

    configured = spec["name"]
    basename = configured.rsplit(".", 1)[-1]
    matches = []
    for key, info in definitions.items():
        if not isinstance(info, dict):
            continue
        if key == configured or key.rsplit(".", 1)[-1] == basename:
            matches.append(info)
    return matches[-1] if matches else None


def _permission_argument(spec, function_info):
    configured = spec.get("permission_argument")
    if configured:
        return configured
    if not function_info:
        return None

    parameters = list(function_info["positional"]) + list(
        function_info["kwonly"]
    )
    for candidate in _PERMISSION_NAMES:
        if candidate in parameters:
            return candidate
    return None


def _as_mode(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        text = value.strip().replace("_", "")
        if text.lower().startswith("0o"):
            try:
                return int(text, 8)
            except ValueError:
                return None
        if text.lower().startswith(("0x", "0b")):
            try:
                return int(text, 0)
            except ValueError:
                return None
    return None


def _converted_int(value, base=None):
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if not isinstance(value, str):
        return None

    text = value.strip().replace("_", "")
    if base is None:
        if text.lower().startswith("0o"):
            base = 8
        elif text.lower().startswith(("0x", "0b")):
            base = 0
        else:
            base = 10
    elif base == 8:
        if text.lower().startswith("0o"):
            text = text[2:]

    try:
        return int(text, base)
    except (TypeError, ValueError):
        return None


def _static_value(node, context, depth=0):
    """Resolve literals, visible constants and explicit conversions."""
    if node is None or depth > 12:
        return None

    bindings = context.local_bindings
    aliases = context.import_aliases or {}

    if isinstance(node, ast.Constant):
        if isinstance(node.value, (int, str)) and not isinstance(
            node.value, bool
        ):
            return node.value
        return None

    if isinstance(node, ast.Name):
        if node.id in bindings:
            return _static_value(bindings[node.id], context, depth + 1)
        reference = _resolve_reference(node.id, bindings, aliases)
        return _STAT_VALUES.get(reference)

    if isinstance(node, ast.Attribute):
        reference = _resolve_reference(
            _reference_name(node), bindings, aliases
        )
        return _STAT_VALUES.get(reference)

    if isinstance(node, ast.UnaryOp):
        value = _static_value(node.operand, context, depth + 1)
        if not isinstance(value, int) or isinstance(value, bool):
            return None
        if isinstance(node.op, ast.USub):
            return -value
        if isinstance(node.op, ast.UAdd):
            return value
        if isinstance(node.op, ast.Invert):
            return ~value
        return None

    if isinstance(node, ast.BinOp):
        left = _static_value(node.left, context, depth + 1)
        right = _static_value(node.right, context, depth + 1)
        if not isinstance(left, int) or not isinstance(right, int):
            return None
        operations = {
            ast.BitOr: lambda: left | right,
            ast.BitAnd: lambda: left & right,
            ast.BitXor: lambda: left ^ right,
            ast.Add: lambda: left + right,
            ast.Sub: lambda: left - right,
            ast.LShift: lambda: left << right,
            ast.RShift: lambda: left >> right,
        }
        operation = operations.get(type(node.op))
        return operation() if operation else None

    if isinstance(node, ast.Call):
        function = _reference_name(node.func)
        function = _resolve_reference(function, bindings, aliases)
        if function in ("int", "builtins.int"):
            if not node.args:
                return None
            value = _static_value(node.args[0], context, depth + 1)
            if len(node.args) > 1:
                base = _static_value(node.args[1], context, depth + 1)
                if base is None:
                    return None
            else:
                base = None
            if base is not None and not isinstance(base, int):
                return None
            return _converted_int(value, base)
        if function in ("oct", "builtins.oct"):
            if not node.args:
                return None
            value = _static_value(node.args[0], context, depth + 1)
            return f"0o{value:o}" if isinstance(value, int) else None
    return None


def _format_value(value):
    if isinstance(value, int):
        if value < 0:
            return str(value)
        return oct(value)
    return repr(value)


def _maximum_mode(spec):
    value = spec.get("maximum_mode", _DEFAULT_MAXIMUM_MODE)
    if isinstance(value, str):
        try:
            return int(value, 0)
        except ValueError:
            return _DEFAULT_MAXIMUM_MODE
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    return _DEFAULT_MAXIMUM_MODE


def _allowed_values(spec):
    values = spec.get("allowed_values") or spec.get("allowed_modes")
    if not isinstance(values, (list, tuple, set)):
        return None
    normalised = []
    for value in values:
        parsed = _as_mode(value)
        normalised.append(parsed if parsed is not None else value)
    return normalised


def _permission_is_allowed(value, spec):
    allowed = _allowed_values(spec)
    if allowed is not None:
        return value in allowed
    if not isinstance(value, int) or isinstance(value, bool):
        return None
    maximum = _maximum_mode(spec)
    return (value & ~maximum) == 0


def _expression(context, node):
    file_data = context.file_data
    if file_data is not None:
        try:
            position = file_data.tell()
            file_data.seek(0)
            source = file_data.read()
            file_data.seek(position)
            if isinstance(source, bytes):
                source = source.decode("utf-8")
            segment = ast.get_source_segment(source, node)
            if segment:
                return segment
        except Exception:
            pass
    try:
        return ast.unparse(node)
    except Exception:
        return node.__class__.__name__


def _location(context, node):
    if node is None or not hasattr(node, "lineno"):
        return context.filename or "unknown source"
    column = getattr(node, "col_offset", 0) + 1
    return (
        f"{context.filename}:{node.lineno}:{column} "
        f"(`{_expression(context, node)}`)"
    )


def _binding_location(context, node):
    if not isinstance(node, ast.Name):
        return None
    binding = context.local_bindings.get(node.id)
    if binding is None:
        return None
    return _location(context, binding)


def _make_issue(context, node, severity, confidence, text):
    lineno = getattr(node, "lineno", None) if node is not None else None
    col_offset = (
        getattr(node, "col_offset", -1) if node is not None else -1
    )
    result = bandit.Issue(
        severity=severity,
        confidence=confidence,
        cwe=issue.Cwe.INCORRECT_PERMISSION_ASSIGNMENT,
        text=text,
        lineno=lineno,
        col_offset=col_offset,
    )
    if lineno is not None:
        result.linerange = [lineno]
    return result


def _pending(context, node, factory_name, message):
    source = _location(context, node)
    text = (
        f"Manual review required: {message} for trusted file factory "
        f"'{factory_name}'; inspect {source}."
    )
    return _make_issue(context, node, bandit.LOW, bandit.MEDIUM, text)


def _argument_from_call(context, function_info, parameter, position):
    call_node = context.node
    keyword_nodes = context.call_keyword_nodes
    if parameter and parameter in keyword_nodes:
        return keyword_nodes[parameter], "keyword"

    args = context.call_arg_nodes
    star_index = next(
        (idx for idx, arg in enumerate(args) if isinstance(arg, ast.Starred)),
        None,
    )
    if position is not None:
        if star_index is not None and position >= star_index:
            return args[star_index], "starred"
        if position < len(args) and not isinstance(args[position], ast.Starred):
            return args[position], "position"

    if context.call_keyword_splats:
        return context.call_keyword_splats[0], "keyword_splat"

    if function_info and parameter in function_info.get("defaults", {}):
        return function_info["defaults"][parameter], "default"

    return call_node, "missing"


def _check_permission_value(context, spec, node, parameter, source_kind):
    value = _static_value(node, context)
    if value is None:
        binding_source = _binding_location(context, node)
        detail = f"the '{parameter}' argument is not statically known"
        if binding_source:
            detail = f"{detail} (bound at {binding_source})"
        return _pending(context, node, spec["name"], detail)

    allowed = _permission_is_allowed(value, spec)
    if allowed is True:
        return None
    if allowed is None:
        return _pending(
            context,
            node,
            spec["name"],
            f"the '{parameter}' value {_format_value(value)} cannot be "
            "checked against the configured permission policy",
        )

    allowed_values = _allowed_values(spec)
    if allowed_values is not None:
        expectation = f"is not one of {allowed_values!r}"
    else:
        expectation = (
            f"exceeds the configured maximum mode "
            f"{oct(_maximum_mode(spec))}"
        )
    where = "default value" if source_kind == "default" else "call value"
    return _make_issue(
        context,
        node,
        bandit.HIGH,
        bandit.HIGH,
        f"Trusted file factory '{spec['name']}' {where} for "
        f"'{parameter}' is {_format_value(value)}, which {expectation}; "
        f"inspect {_location(context, node)}.",
    )


def _check_trusted_factory_call(context, spec):
    call_names = _call_target_names(context)
    function_info = _find_function_info(context, spec, call_names)
    parameter = _permission_argument(spec, function_info)
    if parameter is None:
        for candidate in _PERMISSION_NAMES:
            if candidate in context.call_keyword_nodes:
                parameter = candidate
                break

    if parameter is None:
        return _pending(
            context,
            context.node,
            spec["name"],
            "no permission argument could be identified; configure "
            "permission_argument in trusted_file_factory",
        )

    position = None
    if function_info:
        position = function_info["positional_index"].get(parameter)
    elif spec.get("position") is not None:
        try:
            position = int(spec["position"])
        except (TypeError, ValueError):
            position = None

    node, source_kind = _argument_from_call(
        context, function_info, parameter, position
    )

    if source_kind == "starred":
        return _pending(
            context,
            node,
            spec["name"],
            f"'*args' obscures the '{parameter}' argument",
        )

    if source_kind == "keyword_splat":
        keyword_nodes = context.call_keyword_nodes
        if parameter in keyword_nodes:
            return _check_permission_value(
                context, spec, keyword_nodes[parameter], parameter, "keyword"
            )
        return _pending(
            context,
            node,
            spec["name"],
            f"'**kwargs' may supply the '{parameter}' argument",
        )

    if source_kind == "missing":
        return _pending(
            context,
            node,
            spec["name"],
            f"no '{parameter}' argument or signature default is visible",
        )

    return _check_permission_value(
        context, spec, node, parameter, source_kind
    )


@test.takes_config(_CONFIG_NAME)
@test.checks("Call")
@test.test_id("B116")
def trusted_file_factory_permissions(context, config):
    """Check calls to explicitly configured trusted file factories."""
    specs, _ = _normalise_factories(config)
    if not specs:
        return None

    call_names = _call_target_names(context)
    for spec in specs:
        if _name_matches(spec["name"], call_names):
            return _check_trusted_factory_call(context, spec)
    return None


trusted_file_factory_permissions._config_aliases = (
    "trusted_factory",
    "file_factory",
    "trusted_file_factories",
    "trusted_factories",
)
