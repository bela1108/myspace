"""
Offline evidence mode for sanitization audits.

Some Django projects sanitize content at two different stages:

- Content which is edited and saved again is sanitized at save time
  before being stored in the database.
- Legacy archives which were never migrated still hold unsanitized
  HTML and are sanitized lazily every time they are read.

Reviewers who want to prove that both stages offer consistent
protection need an offline trail: the configuration which was in
effect (the *configuration basis*) and the sanitization records
themselves. This module provides exactly that.

Evidence records are self-contained JSON documents holding the raw
input, the recorded output and a snapshot of the sanitizer
configuration. Records can be replayed offline with :func:'replay',
which recalls the configuration from its fingerprint, re-sanitizes
the input and compares *protection conclusions* instead of raw bytes.
Two legitimate formatting differences are normalized before
comparing, since they do not affect protection:

- Void tag serialization: '<br>' versus '<br />' (typically produced
  by different serializer versions at save time).
- Attribute ordering: '<a href="..." target="...">' versus
  '<a target="..." href="...">' (typically found in historical
  read-time output).

Replay is deterministic and insensitive to the ordering of the
records: shuffling the samples still reproduces the original
protection conclusions.
"""

import argparse
import hashlib
import json
import re
import sys
import time
from dataclasses import dataclass
from dataclasses import field as _field
from pathlib import Path

import lxml.html

from . import sanitizer as _sanitizer_module
from .sanitizer import DEFAULT_SETTINGS, Sanitizer, tag_replacer


__all__ = (
    "STAGE_READ",
    "STAGE_SAVE",
    "EvidenceRecord",
    "EvidenceStore",
    "ReplayReport",
    "UnresolvableConfiguration",
    "canonicalize_html",
    "config_fingerprint",
    "protection_profile",
    "replay",
    "sanitize_with_evidence",
    "sanitizer_from_snapshot",
    "snapshot_settings",
)

STAGE_SAVE = "save"
STAGE_READ = "read"
STAGES = (STAGE_SAVE, STAGE_READ)

EVIDENCE_VERSION = 1

_SET_KEYS = frozenset(
    {
        "tags",
        "empty",
        "separate",
        "whitespace",
        "preserve_whitespace",
        "embedded_hosts",
    }
)
_CALLABLE_LIST_KEYS = frozenset({"element_preprocessors", "element_postprocessors"})


class UnresolvableConfiguration(TypeError):
    """
    A callable in a settings snapshot cannot be resolved offline.

    Only callables living in 'html_sanitizer.sanitizer' (and
    'tag_replacer' closures, which carry an 'evidence_spec') can be
    reconstructed without a live sanitizer.
    """


def _digest(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _callable_spec(fn):
    evidence_spec = getattr(fn, "evidence_spec", None)
    if evidence_spec is not None:
        name, *args = evidence_spec
        return {"callable": name, "args": list(args)}
    module = getattr(fn, "__module__", None)
    qualname = getattr(fn, "__qualname__", None)
    if module and qualname:
        return f"{module}.{qualname}"
    raise UnresolvableConfiguration(f"Cannot snapshot callable {fn!r}")


def _resolve_callable(spec):
    if isinstance(spec, dict):
        if spec.get("callable") == "tag_replacer":
            return tag_replacer(*spec["args"])
        raise UnresolvableConfiguration(f"Unknown callable spec {spec!r}")
    module, _, qualname = spec.rpartition(".")
    if module != "html_sanitizer.sanitizer" or "<locals>" in qualname:
        raise UnresolvableConfiguration(
            f"Cannot resolve callable {spec!r} offline; pass a live sanitizer"
            " to replay() instead"
        )
    target = _sanitizer_module
    for part in qualname.split("."):
        try:
            target = getattr(target, part)
        except AttributeError:
            raise UnresolvableConfiguration(
                f"Cannot resolve callable {spec!r} offline"
            ) from None
    return target


def _snapshot_value(value):
    if isinstance(value, set):
        return sorted(value)
    if isinstance(value, dict):
        return {key: _snapshot_value(item) for key, item in sorted(value.items())}
    if isinstance(value, list | tuple):
        return [_snapshot_value(item) for item in value]
    if callable(value):
        return _callable_spec(value)
    return value


def snapshot_settings(sanitizer):
    """
    Return a JSON-serializable, deterministic snapshot of the effective
    configuration of 'sanitizer'. This snapshot is the configuration
    basis reviewers can recall later.
    """
    return {key: _snapshot_value(getattr(sanitizer, key)) for key in DEFAULT_SETTINGS}


def config_fingerprint(snapshot):
    """Return a stable fingerprint identifying a settings snapshot."""
    payload = json.dumps(snapshot, sort_keys=True, separators=(",", ":"))
    return _digest(payload)


def sanitizer_from_snapshot(snapshot):
    """
    Rebuild a 'Sanitizer' from a settings snapshot. Raises
    'UnresolvableConfiguration' if a callable cannot be resolved
    offline.
    """
    settings = {}
    for key, value in snapshot.items():
        if key in _SET_KEYS:
            settings[key] = set(value)
        elif key == "attributes":
            settings[key] = {tag: set(attrs) for tag, attrs in value.items()}
        elif key in _CALLABLE_LIST_KEYS:
            settings[key] = [_resolve_callable(spec) for spec in value]
        elif key == "sanitize_href":
            settings[key] = _resolve_callable(value)
        else:
            settings[key] = value
    return Sanitizer(settings)


def _parse_fragment(html):
    try:
        return lxml.html.fromstring("<div>%s</div>" % html)
    except Exception:  # noqa: BLE001 -- same fallback as the sanitizer itself
        from lxml.html import soupparser  # noqa: PLC0415

        return soupparser.fromstring("<div>%s</div>" % html)


def canonicalize_html(html):
    """
    Normalize legitimate formatting differences which do not affect
    protection: void tag serialization ('<br>' vs '<br />') and
    attribute ordering. Semantically different fragments still produce
    different canonical forms.
    """
    doc = _parse_fragment(html)
    for element in doc.iter():
        if len(element.attrib) > 1:
            attributes = sorted(element.attrib.items())
            element.attrib.clear()
            element.attrib.update(attributes)
    canonical = lxml.html.tostring(doc, encoding="unicode")
    return re.sub(r"^<div>|</div>$", "", canonical)


def protection_profile(html):
    """
    Extract the protection-relevant facts of a sanitized fragment:
    which tags and attributes survived, and which hrefs are referenced.
    """
    doc = _parse_fragment(html)
    tags = set()
    attributes = {}
    hrefs = []
    for element in doc.iter():
        if element is doc or not isinstance(element.tag, str):
            continue
        tags.add(element.tag)
        if element.attrib:
            attributes.setdefault(element.tag, set()).update(element.attrib)
        href = element.get("href")
        if href is not None:
            hrefs.append(href)
    return {
        "tags": sorted(tags),
        "attributes": {
            tag: sorted(attrs) for tag, attrs in sorted(attributes.items())
        },
        "hrefs": sorted(hrefs),
    }


def protection_violations(profile, sanitizer):
    """Return a list of ways in which 'profile' escapes the allowlist."""
    problems = []
    for tag in profile["tags"]:
        if tag not in sanitizer.tags:
            problems.append(f"tag <{tag}> outside the allowlist survived sanitization")
    for tag, attrs in profile["attributes"].items():
        allowed = sanitizer.attributes.get(tag, set())
        for attr in attrs:
            if attr not in allowed:
                problems.append(
                    f"attribute {attr!r} on <{tag}> outside the allowlist"
                    " survived sanitization"
                )
    for href in profile["hrefs"]:
        if sanitizer.sanitize_href(href) != href:
            problems.append(f"unsafe href {href!r} survived sanitization")
    return problems


@dataclass
class EvidenceRecord:
    """
    A single sanitization event. 'stage' is either 'STAGE_SAVE'
    (content edited and stored again) or 'STAGE_READ' (legacy archive
    sanitized lazily at read time, never migrated).
    """

    stage: str
    config: dict
    config_fingerprint: str
    input: str
    input_digest: str
    output: str
    output_digest: str
    recorded_at: float | None = None

    @classmethod
    def build(cls, *, stage, config, input, output, recorded_at=None):
        if stage not in STAGES:
            raise ValueError(f"Unknown evidence stage {stage!r}")
        return cls(
            stage=stage,
            config=config,
            config_fingerprint=config_fingerprint(config),
            input=input,
            input_digest=_digest(input),
            output=output,
            output_digest=_digest(output),
            recorded_at=recorded_at,
        )

    def to_json(self):
        return {
            "version": EVIDENCE_VERSION,
            "stage": self.stage,
            "config": self.config,
            "config_fingerprint": self.config_fingerprint,
            "input": self.input,
            "input_digest": self.input_digest,
            "output": self.output,
            "output_digest": self.output_digest,
            "recorded_at": self.recorded_at,
        }

    @classmethod
    def from_json(cls, data):
        if data.get("version") != EVIDENCE_VERSION:
            raise ValueError(f"Unsupported evidence version {data.get('version')!r}")
        return cls(
            stage=data["stage"],
            config=data["config"],
            config_fingerprint=data["config_fingerprint"],
            input=data["input"],
            input_digest=data["input_digest"],
            output=data["output"],
            output_digest=data["output_digest"],
            recorded_at=data.get("recorded_at"),
        )


class EvidenceStore:
    """Append-only JSONL store for evidence records."""

    def __init__(self, path):
        self.path = Path(path)

    def append(self, record):
        with self.path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record.to_json(), sort_keys=True) + "\n")

    @classmethod
    def load(cls, path):
        records = []
        with Path(path).open(encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    records.append(EvidenceRecord.from_json(json.loads(line)))
        return records


def sanitize_with_evidence(sanitizer, html, *, stage, recorded_at=None):
    """
    Sanitize 'html' and return '(cleaned, record)' where 'record' is an
    'EvidenceRecord' capturing the configuration basis and the
    sanitization result for the given stage.
    """
    output = sanitizer.sanitize(html)
    record = EvidenceRecord.build(
        stage=stage,
        config=snapshot_settings(sanitizer),
        input=html,
        output=output,
        recorded_at=time.time() if recorded_at is None else recorded_at,
    )
    return output, record


@dataclass
class RecordVerdict:
    """The replayed protection conclusion for a single evidence record."""

    stage: str
    config_fingerprint: str
    snapshot_integrity: bool
    payload_integrity: bool
    config_recalled: bool
    reproduced: bool | None
    protection_intact: bool | None
    canonical_digest: str
    problems: list = _field(default_factory=list)

    @property
    def ok(self):
        return (
            self.snapshot_integrity
            and self.payload_integrity
            and self.config_recalled
            and self.reproduced is True
            and self.protection_intact is True
        )


@dataclass
class SampleConclusion:
    """The combined conclusion for all records of one logical sample."""

    input_digest: str
    verdicts: list

    @property
    def stages(self):
        return [verdict.stage for verdict in self.verdicts]

    @property
    def consistent(self):
        """True if all stages produced the same canonical output."""
        return len({verdict.canonical_digest for verdict in self.verdicts}) == 1

    @property
    def ok(self):
        return self.consistent and all(verdict.ok for verdict in self.verdicts)


@dataclass
class ReplayReport:
    samples: list

    @property
    def ok(self):
        return all(sample.ok for sample in self.samples)

    def render(self):
        lines = []
        record_count = 0
        for sample in self.samples:
            status = "consistent" if sample.consistent else "INCONSISTENT"
            lines.append(
                f"sample {sample.input_digest[:12]}"
                f" (stages: {', '.join(sample.stages)}): {status}"
            )
            for verdict in sample.verdicts:
                record_count += 1
                lines.append(
                    f"  [{verdict.stage}] config={verdict.config_fingerprint[:12]}"
                    f" recalled={'yes' if verdict.config_recalled else 'NO'}"
                    f" reproduced={_yesno(verdict.reproduced)}"
                    f" protection={_yesno(verdict.protection_intact)}"
                )
                for problem in verdict.problems:
                    lines.append(f"    ! {problem}")
        summary = "OK" if self.ok else "FAILED"
        lines.append(
            f"{summary}: {len(self.samples)} sample(s),"
            f" {record_count} record(s) replayed"
        )
        return "\n".join(lines)


def _yesno(value):
    if value is None:
        return "n/a"
    return "yes" if value else "NO"


def _verify_record(record, sanitizers):
    problems = []
    snapshot_integrity = (
        config_fingerprint(record.config) == record.config_fingerprint
    )
    if not snapshot_integrity:
        problems.append("embedded settings snapshot does not match its fingerprint")
    payload_integrity = _digest(record.input) == record.input_digest and _digest(
        record.output
    ) == record.output_digest
    if not payload_integrity:
        problems.append("recorded input or output does not match its digest")

    sanitizer = sanitizers.get(record.config_fingerprint)
    config_recalled = sanitizer is not None
    if sanitizer is None and snapshot_integrity:
        try:
            sanitizer = sanitizer_from_snapshot(record.config)
            config_recalled = True
        except UnresolvableConfiguration as exc:
            problems.append(str(exc))

    reproduced = None
    protection_intact = None
    if sanitizer is not None:
        expected = canonicalize_html(sanitizer.sanitize(record.input))
        reproduced = expected == canonicalize_html(record.output)
        if not reproduced:
            problems.append(
                "recorded output cannot be reproduced from the recalled"
                " configuration"
            )
        violations = protection_violations(
            protection_profile(record.output), sanitizer
        )
        problems.extend(violations)
        protection_intact = not violations

    return RecordVerdict(
        stage=record.stage,
        config_fingerprint=record.config_fingerprint,
        snapshot_integrity=snapshot_integrity,
        payload_integrity=payload_integrity,
        config_recalled=config_recalled,
        reproduced=reproduced,
        protection_intact=protection_intact,
        canonical_digest=_digest(canonicalize_html(record.output)),
        problems=problems,
    )


def replay(records, *, sanitizers=None):
    """
    Replay evidence records offline and return a 'ReplayReport'.

    'sanitizers' may map configuration fingerprints to live 'Sanitizer'
    instances; records whose configuration cannot be recalled from
    their embedded snapshot are checked against those. Records are
    grouped by input digest and processed in sorted order, so
    reordering the samples does not change the conclusions.
    """
    sanitizers = dict(sanitizers or {})
    ordered = sorted(
        records, key=lambda r: (r.input_digest, r.stage, r.output_digest)
    )
    groups = {}
    for record in ordered:
        groups.setdefault(record.input_digest, []).append(record)
    samples = [
        SampleConclusion(
            input_digest=input_digest,
            verdicts=[_verify_record(record, sanitizers) for record in group],
        )
        for input_digest, group in sorted(groups.items())
    ]
    return ReplayReport(samples=samples)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="python -m html_sanitizer.evidence",
        description="Record and replay sanitization evidence offline.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    record_parser = subparsers.add_parser(
        "record", help="sanitize input and append evidence records"
    )
    record_parser.add_argument("--stage", choices=STAGES, required=True)
    record_parser.add_argument(
        "--out", required=True, help="evidence JSONL file to append to"
    )
    record_parser.add_argument(
        "files", nargs="*", help="HTML files, or stdin when omitted"
    )

    replay_parser = subparsers.add_parser(
        "replay", help="replay evidence records offline"
    )
    replay_parser.add_argument("files", nargs="+", help="evidence JSONL files")

    args = parser.parse_args(argv)

    if args.command == "record":
        sanitizer = Sanitizer()
        store = EvidenceStore(args.out)
        inputs = (
            [Path(filename).read_text(encoding="utf-8") for filename in args.files]
            if args.files
            else [sys.stdin.read()]
        )
        for html in inputs:
            _, record = sanitize_with_evidence(sanitizer, html, stage=args.stage)
            store.append(record)
        return 0

    records = []
    for filename in args.files:
        records.extend(EvidenceStore.load(filename))
    report = replay(records)
    print(report.render())
    return 0 if report.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())

