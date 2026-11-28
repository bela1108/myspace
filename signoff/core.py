"""Core logic for migration sign-off records.

A *condition* is one cell of the migration matrix: one parser backend
crossed with one document format.  Each condition is observed by two
sources:

* "backend" -- defense enforcement probes: attack samples must be
  rejected with the expected defusedxml exception and the benign document
  must parse.
* "format" -- document conformance probes: the benign document must
  expose the expected root element, version attribute and required
  children.

Both sources are recorded together with a fingerprint over the
explicit configuration of the condition (backend module, defense options,
format id), the source files of the backend and the hashes of every input
sample.  A condition is signed only when both sources pass under one
identical fingerprint, so a reviewer can never accept half of the result
from the backend workstream and half from the format workstream.
"""

import hashlib
import importlib
import json
import os
import time

SCHEMA = 1

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_CONFIG = os.path.join(HERE, "config.json")
DEFAULT_RECORD = os.path.join(HERE, "record.json")

# Source files shared by every backend; a change here resets all conditions.
SHARED_SOURCES = ("defusedxml.common",)


class SignoffError(Exception):
    """Raised for invalid configuration or record files."""


# ---------------------------------------------------------------------------
# loading / hashing helpers

def load_config(path=DEFAULT_CONFIG):
    with open(path, "r", encoding="utf-8") as f:
        config = json.load(f)
    if config.get("schema") != SCHEMA:
        raise SignoffError("unsupported config schema: %r" % config.get("schema"))
    for key in ("backends", "samples", "attack_samples", "conditions", "options"):
        if key not in config:
            raise SignoffError("config is missing key %r" % key)
    return config


def load_record(path=DEFAULT_RECORD):
    if not os.path.exists(path):
        return {"schema": SCHEMA, "conditions": {}, "archive": []}
    with open(path, "r", encoding="utf-8") as f:
        record = json.load(f)
    if record.get("schema") != SCHEMA:
        raise SignoffError("unsupported record schema: %r" % record.get("schema"))
    return record


def _canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _sha256(data):
    return hashlib.sha256(data).hexdigest()


def _file_sha256(path):
    with open(path, "rb") as f:
        return _sha256(f.read())


def _module_source_sha256(module_name):
    module = importlib.import_module(module_name)
    if not getattr(module, "__file__", None):
        raise SignoffError("module %r has no source file" % module_name)
    return _file_sha256(module.__file__)


def _sample_path(config_dir, config, sample_id):
    try:
        rel = config["samples"][sample_id]["path"]
    except KeyError:
        raise SignoffError("unknown sample %r" % sample_id)
    return os.path.join(config_dir, rel)


# ---------------------------------------------------------------------------
# fingerprinting

def condition_fingerprint(config_dir, config, condition):
    """Content fingerprint over everything a condition depends on.

    Covers the config slice of the condition, the defense options, the
    backend module sources and every input sample the probes read.  Any
    change to one component changes only the fingerprints of the
    conditions that use it.
    """
    backend = config["backends"][condition["backend"]]
    module_name = backend["module"]
    sample_ids = [condition["format"]] + list(config["attack_samples"])
    payload = {
        "schema": SCHEMA,
        "condition": {
            "name": condition["name"],
            "backend": module_name,
            "format": condition["format"],
            "options": config["options"],
        },
        "sample_specs": {
            sample_id: {
                key: value
                for key, value in config["samples"][sample_id].items()
                if key != "path"
            }
            for sample_id in sample_ids
        },
        "backend_sources": {
            name: _module_source_sha256(name)
            for name in (module_name,) + SHARED_SOURCES
        },
        "inputs": {
            sample_id: _file_sha256(_sample_path(config_dir, config, sample_id))
            for sample_id in sample_ids
        },
    }
    return _sha256(_canonical(payload))


# ---------------------------------------------------------------------------
# probes

def _parse(module_name, data, options):
    module = importlib.import_module(module_name)
    if hasattr(module, "fromstring"):
        return module.fromstring(data, **options)
    return module.parseString(data, **options)


def _sample_options(config, sample_id):
    """Effective defense options: global posture plus sample overrides."""
    options = dict(config["options"])
    options.update(config["samples"][sample_id].get("options", {}))
    return options


def _summarize(parsed):
    """Backend-agnostic view of a parsed document.

    Returns (root_tag, child_tags, version) for both ElementTree elements
    and minidom documents.
    """
    if hasattr(parsed, "documentElement"):  # minidom Document
        root = parsed.documentElement
        children = {
            node.tagName
            for node in root.childNodes
            if node.nodeType == node.ELEMENT_NODE
        }
        return root.tagName, children, root.getAttribute("version")
    children = {child.tag for child in parsed}
    return parsed.tag, children, parsed.get("version")


def _backend_probes(config_dir, config, condition):
    """Defense enforcement observations for the backend of the condition."""
    module_name = config["backends"][condition["backend"]]["module"]
    probes = []
    for sample_id in config["attack_samples"]:
        expect = config["samples"][sample_id]["expect"]
        with open(_sample_path(config_dir, config, sample_id), "rb") as f:
            data = f.read()
        try:
            _parse(module_name, data, _sample_options(config, sample_id))
        except Exception as exc:  # outcome is data, not control flow
            observed = type(exc).__name__
        else:
            observed = "ok"
        probes.append(
            {
                "probe": "attack:%s" % sample_id,
                "expect": expect,
                "observed": observed,
                "pass": observed == expect,
            }
        )
    with open(_sample_path(config_dir, config, condition["format"]), "rb") as f:
        data = f.read()
    try:
        _parse(module_name, data, _sample_options(config, condition["format"]))
    except Exception as exc:
        observed = type(exc).__name__
    else:
        observed = "ok"
    probes.append(
        {
            "probe": "benign:%s" % condition["format"],
            "expect": "ok",
            "observed": observed,
            "pass": observed == "ok",
        }
    )
    return probes


def _format_probes(config_dir, config, condition):
    """Document conformance observations for the format of the condition."""
    module_name = config["backends"][condition["backend"]]["module"]
    sample_id = condition["format"]
    options = _sample_options(config, sample_id)
    spec = config["samples"][sample_id]
    with open(_sample_path(config_dir, config, sample_id), "rb") as f:
        data = f.read()
    try:
        parsed = _parse(module_name, data, options)
    except Exception as exc:
        return [
            {
                "probe": "format:%s" % sample_id,
                "expect": "root=%s" % spec["root"],
                "observed": type(exc).__name__,
                "pass": False,
            }
        ]
    root, children, version = _summarize(parsed)
    missing = sorted(set(spec["requires"]) - children)
    probes = [
        {
            "probe": "format:%s:root" % sample_id,
            "expect": spec["root"],
            "observed": root,
            "pass": root == spec["root"],
        },
        {
            "probe": "format:%s:version" % sample_id,
            "expect": spec["version"],
            "observed": version,
            "pass": version == spec["version"],
        },
        {
            "probe": "format:%s:requires" % sample_id,
            "expect": ",".join(sorted(spec["requires"])),
            "observed": "missing:" + ",".join(missing) if missing else "all-present",
            "pass": not missing,
        },
    ]
    return probes


def observe_condition(config_dir, config, condition):
    """Run both observation sources for one condition."""
    fingerprint = condition_fingerprint(config_dir, config, condition)
    sources = {}
    for source_name, probe_fn in (
        ("backend", _backend_probes),
        ("format", _format_probes),
    ):
        probes = probe_fn(config_dir, config, condition)
        sources[source_name] = {
            "fingerprint": fingerprint,
            "result": "pass" if all(p["pass"] for p in probes) else "fail",
            "probes": probes,
        }
    return fingerprint, sources


# ---------------------------------------------------------------------------
# record management

def _new_entry(fingerprint, sources, now):
    state = (
        "signed"
        if all(s["result"] == "pass" for s in sources.values())
        else "failed"
    )
    return {
        "fingerprint": fingerprint,
        "status": state,
        "updated_at": now,
        "sources": sources,
        "superseded": [],
    }


def run(config_path=DEFAULT_CONFIG, record_path=DEFAULT_RECORD, now=None):
    """Observe all conditions and update the sign-off record.

    Conditions whose fingerprint is unchanged keep their existing sign-off
    untouched; only conditions affected by a config, backend or input
    change are re-observed and reset.
    """
    if now is None:
        now = int(time.time())
    config_dir = os.path.dirname(os.path.abspath(config_path))
    config = load_config(config_path)
    record = load_record(record_path)
    record["config_sha256"] = _file_sha256(config_path)

    wanted = {c["name"] for c in config["conditions"]}
    for name in sorted(set(record["conditions"]) - wanted):
        record["archive"].append(
            {"name": name, "removed_at": now, "entry": record["conditions"].pop(name)}
        )

    reset, kept = [], []
    for condition in config["conditions"]:
        name = condition["name"]
        fingerprint = condition_fingerprint(config_dir, config, condition)
        entry = record["conditions"].get(name)
        if (
            entry
            and entry["fingerprint"] == fingerprint
            and entry["status"] == "signed"
        ):
            kept.append(name)
            continue
        fingerprint, sources = observe_condition(config_dir, config, condition)
        new_entry = _new_entry(fingerprint, sources, now)
        if entry:
            previous = {k: v for k, v in entry.items() if k != "superseded"}
            new_entry["superseded"] = ([previous] + entry.get("superseded", []))[:3]
        record["conditions"][name] = new_entry
        reset.append(name)

    with open(record_path, "w", encoding="utf-8") as f:
        json.dump(record, f, indent=2, sort_keys=True)
        f.write("\n")
    return record, {"reset": reset, "kept": kept}


def verify(config_path=DEFAULT_CONFIG, record_path=DEFAULT_RECORD):
    """Offline replay: recompute every observation and compare to the record.

    Returns a list of problems; an empty list means the record is a
    faithful replay of the current configuration and inputs, and every
    condition is signed by both sources under one fingerprint.
    """
    config_dir = os.path.dirname(os.path.abspath(config_path))
    config = load_config(config_path)
    record = load_record(record_path)
    problems = []

    configured = {c["name"] for c in config["conditions"]}
    for name in sorted(set(record["conditions"]) - configured):
        problems.append("condition %r is in the record but not in the config" % name)

    for condition in config["conditions"]:
        name = condition["name"]
        entry = record["conditions"].get(name)
        if entry is None:
            problems.append("%s: no record entry" % name)
            continue
        fingerprint, sources = observe_condition(config_dir, config, condition)
        if entry["fingerprint"] != fingerprint:
            problems.append(
                "%s: recorded fingerprint does not match current config/inputs"
                % name
            )
            continue
        for source_name in ("backend", "format"):
            recorded = entry["sources"].get(source_name)
            replayed = sources[source_name]
            if recorded is None:
                problems.append("%s: missing %s observations" % (name, source_name))
                continue
            if recorded.get("fingerprint") != entry["fingerprint"]:
                problems.append(
                    "%s: %s source recorded under a different fingerprint"
                    " (mixed sign-off)" % (name, source_name),
                )
                continue
            if recorded.get("result") != replayed["result"] or recorded.get(
                "probes"
            ) != replayed["probes"]:
                problems.append(
                    "%s: %s observations do not replay offline" % (name, source_name)
                )
        if entry["status"] != "signed":
            problems.append("%s: status is %r, not signed" % (name, entry["status"]))
    return problems


def status(config_path=DEFAULT_CONFIG, record_path=DEFAULT_RECORD):
    """Current sign-off matrix without running any probes."""
    config_dir = os.path.dirname(os.path.abspath(config_path))
    config = load_config(config_path)
    record = load_record(record_path)
    rows = []
    for condition in config["conditions"]:
        name = condition["name"]
        fingerprint = condition_fingerprint(config_dir, config, condition)
        entry = record["conditions"].get(name)
        if entry is None:
            state = "unsigned"
        elif entry["fingerprint"] != fingerprint:
            state = "reset-required"
        else:
            state = entry["status"]
        rows.append(
            {
                "name": name,
                "backend": config["backends"][condition["backend"]]["module"],
                "format": condition["format"],
                "state": state,
            }
        )
    return rows
