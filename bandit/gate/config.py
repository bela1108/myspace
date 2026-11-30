"""Canonical configuration identity for gate observations.

Two runs of the same effective configuration are one observation lens, even if
the runs have different run IDs or report timestamps.  Presentation-only
settings (output format, verbosity, ...) are ignored so that they cannot be
used to manufacture a second "independent" observation.
"""

import configparser
import hashlib
import json
import os
from collections.abc import Mapping

import yaml

try:
    import tomllib
except ImportError:  # Python 3.10
    try:
        import tomli as tomllib
    except ImportError:  # pragma: no cover - optional on 3.10
        tomllib = None


_NON_IDENTITY_KEYS = frozenset(
    {
        "aggregate",
        "confidence",
        "context_lines",
        "exclude",
        "exclude_dirs",
        "format",
        "include",
        "lines",
        "more_info",
        "number",
        "output",
        "quiet",
        "severity",
        "show_code",
        "targets",
        "verbose",
    }
)

_ORDER_INSENSITIVE_KEYS = frozenset(
    {
        "exclude",
        "exclude_dirs",
        "include",
        "plugins",
        "skips",
        "targets",
        "tests",
    }
)

_PATH_KEYS = frozenset({"exclude", "exclude_dirs", "include", "targets"})

_BANDIT_CONFIG_KEYS = frozenset(
    {
        "aggregate",
        "confidence",
        "context_lines",
        "exclude",
        "exclude_dirs",
        "format",
        "include",
        "lines",
        "more_info",
        "number",
        "output",
        "plugins",
        "quiet",
        "severity",
        "show_code",
        "skips",
        "targets",
        "tests",
        "verbose",
    }
)

_NON_BANDIT_TOP_LEVEL_KEYS = frozenset(
    {"build-system", "metadata", "options", "project", "tool"}
)


def normalise_config_path(value):
    """Return a stable, POSIX-style spelling of a configuration path."""
    if not isinstance(value, str):
        return value
    value = value.replace("\\", "/")
    while value.startswith("./"):
        value = value[2:]
    return value


def _normalise_value(key, value):
    if isinstance(value, Mapping):
        return {
            normalise_config_path(str(k)): _normalise_value(k, v)
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple, set)):
        items = [_normalise_value(key, item) for item in value]
        if key in _ORDER_INSENSITIVE_KEYS:
            items.sort(key=_sort_key)
        return items
    if isinstance(value, str):
        if key in _PATH_KEYS:
            return normalise_config_path(value)
        if key in ("severity", "confidence"):
            return value.upper()
    return value


def _sort_key(value):
    return json.dumps(value, sort_keys=True, default=str)


def canonical_config(config):
    """Return a JSON-stable representation of a Bandit configuration.

    ``config`` may be a mapping, ``None``, a path to a configuration file, or
    raw configuration text.  File contents are used rather than the file path,
    so two copies of the same settings share an identity.
    """
    if config is None:
        return {}

    if isinstance(config, str):
        path = os.path.expanduser(config)
        if os.path.isfile(path):
            with open(path, encoding="utf-8") as stream:
                text = stream.read()
            suffix = os.path.splitext(path)[1].lower()
            return _canonical_text(text, suffix)
        return _canonical_text(config.strip(), "")

    if isinstance(config, Mapping):
        return _canonical_mapping(config)

    raise TypeError(
        "configuration must be a mapping, path, text or None, got %r"
        % (type(config).__name__,)
    )


def _canonical_text(text, suffix):
    parsed = _parse_text(text, suffix)
    section = _extract_bandit_config(parsed)
    if section is None:
        return {"raw_config": text.strip()}
    return _canonical_mapping(section)


def _parse_text(text, suffix):
    try:
        if suffix == ".json":
            return json.loads(text)
        if suffix in (".yaml", ".yml"):
            return yaml.safe_load(text)
        if suffix == ".toml":
            return tomllib.loads(text) if tomllib else None
        if suffix in (".cfg", ".ini"):
            return _parse_ini(text)
    except (ValueError, yaml.YAMLError, configparser.Error):
        return None

    # Unknown suffix or raw text: only accept a parser result that contains a
    # recognisable Bandit section.
    for parser in (_parse_json, _parse_yaml, _parse_toml, _parse_ini):
        parsed = parser(text)
        if _extract_bandit_config(parsed) is not None:
            return parsed
    return None


def _parse_json(text):
    try:
        return json.loads(text)
    except ValueError:
        return None


def _parse_yaml(text):
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError:
        return None


def _parse_toml(text):
    if not tomllib:
        return None
    try:
        return tomllib.loads(text)
    except ValueError:
        return None


def _parse_ini(text):
    parser = configparser.ConfigParser(interpolation=None)
    try:
        parser.read_string(text)
    except configparser.Error:
        return None
    if "bandit" not in parser:
        return None
    return {
        "bandit": {
            key: _ini_value(key, value)
            for key, value in parser["bandit"].items()
        }
    }


def _ini_value(key, value):
    value = value.strip()
    if key in _ORDER_INSENSITIVE_KEYS:
        return [
            item.strip()
            for line in value.splitlines()
            for item in line.split(",")
            if item.strip()
        ]
    if value.lower() in ("true", "false"):
        return value.lower() == "true"
    return value


def _extract_bandit_config(parsed):
    if not isinstance(parsed, Mapping):
        return None
    tool = parsed.get("tool")
    if isinstance(tool, Mapping) and isinstance(tool.get("bandit"), Mapping):
        return tool["bandit"]
    bandit = parsed.get("bandit")
    if isinstance(bandit, Mapping):
        return bandit
    if not parsed:
        return None
    if set(parsed) <= _BANDIT_CONFIG_KEYS:
        return parsed
    if set(parsed) & _BANDIT_CONFIG_KEYS and not (
        set(parsed) & _NON_BANDIT_TOP_LEVEL_KEYS
    ):
        return parsed
    return None


def _canonical_mapping(config):
    if not isinstance(config, Mapping):
        return {"raw_config": config}
    # Some callers wrap settings in a top-level ``bandit`` key, as in a
    # pyproject/tox section.  Unwrap it so the wrapper is not an identity.
    if set(config) == {"bandit"} and isinstance(config["bandit"], Mapping):
        config = config["bandit"]
    canonical = {}
    for key, value in config.items():
        key = str(key)
        if key in _NON_IDENTITY_KEYS:
            continue
        canonical[key] = _normalise_value(key, value)
    return canonical


def config_fingerprint(config):
    """Return a stable fingerprint for the *effective* configuration."""
    canonical = canonical_config(config)
    if not canonical:
        # No rule-selection settings means the default configuration.  Scope
        # targeting alone must not manufacture a separate observation lens.
        return "default:no-config"
    payload = json.dumps(
        canonical,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        default=str,
    ).encode("utf-8")
    return "sha256:" + hashlib.sha256(payload).hexdigest()
