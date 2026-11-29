"""Read-only review of release manifests against PE section layouts.

A release manifest declares byte ranges that were observed in a shipped
artifact. A PE section, however, has two different extents:

* the *declared* range (VirtualSize): the span the section occupies
  once loaded into memory, and
* the *file-backed* range (SizeOfRawData): the span actually stored
  in the file on disk.

When VirtualSize exceeds SizeOfRawData the tail of the section is
a *logical extension*: the loader materialises it as zero-fill at run
time and no corresponding bytes exist in the file. A manifest entry that
covers such a tail cannot be recovered from the shipped file bytes and
must be supplemented from a different provenance.

This module cross-checks, separately:

* section names,
* declared (virtual) ranges,
* file-backed ranges, and
* release manifest entries,

and renders a read-only review report. The PE image is only ever read;
nothing is written back or modified.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from enum import Enum

import pefile


@dataclass(frozen=True)
class ManifestEntry:
    """One declared observation range from a release manifest.

    rva and size describe the range, relative to the image base,
    that the manifest claims to have observed in the shipped artifact.
    """

    entry_id: str
    section: str
    rva: int
    size: int

    @property
    def end(self) -> int:
        return self.rva + self.size


@dataclass(frozen=True)
class SectionAudit:
    """Cross-check view of one section.

    Keeps the section name, the declared (virtual) range and the
    file-backed range as separate facts so a review never conflates
    loader zero-fill with bytes actually stored in the file.
    """

    name: str
    declared_start: int
    declared_end: int
    backed_start: int
    backed_end: int
    raw_start: int
    raw_end: int

    @property
    def has_logical_extension(self) -> bool:
        return self.backed_end < self.declared_end


class Verdict(Enum):
    BACKED = "backed"
    PARTIALLY_BACKED = "partially-backed"
    LOGICAL_ONLY = "logical-only"
    UNMAPPED = "unmapped"


@dataclass(frozen=True)
class EntryReview:
    entry: ManifestEntry
    verdict: Verdict
    missing: tuple  # (start, end) RVA ranges not backed by file bytes
    notes: tuple  # human-readable cross-check findings


@dataclass(frozen=True)
class ReviewReport:
    source: str
    image_base: int
    sections: tuple  # tuple of SectionAudit
    entries: tuple  # tuple of EntryReview

    @property
    def needs_supplementation(self) -> list:
        return [r for r in self.entries if r.verdict is not Verdict.BACKED]


def _merge(ranges):
    merged = []
    for start, end in sorted(ranges):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def _subtract(cover, start, end):
    """Return the parts of [start, end) not covered by cover."""
    gaps = []
    cursor = start
    for span_start, span_end in _merge(cover):
        if span_end <= cursor:
            continue
        if span_start > cursor:
            gaps.append((cursor, min(span_start, end)))
        cursor = max(cursor, span_end)
        if cursor >= end:
            break
    if cursor < end:
        gaps.append((cursor, end))
    return gaps


def _audit_sections(pe) -> tuple:
    audits = []
    file_size = len(pe.__data__)
    for section in pe.sections:
        virtual_address = section.get_VirtualAddress_adj()
        raw_pointer = section.get_PointerToRawData_adj()
        virtual_size = section.Misc_VirtualSize or 0
        raw_size = section.SizeOfRawData or 0
        # When VirtualSize is zero the loader uses SizeOfRawData as the
        # in-memory size of the section.
        declared_size = virtual_size if virtual_size else raw_size
        backed_size = min(declared_size, raw_size, max(0, file_size - raw_pointer))
        name = section.get_name()
        if isinstance(name, bytes):
            name = name.decode("utf-8", "replace")
        audits.append(
            SectionAudit(
                name=name,
                declared_start=virtual_address,
                declared_end=virtual_address + declared_size,
                backed_start=virtual_address,
                backed_end=virtual_address + backed_size,
                raw_start=raw_pointer,
                raw_end=raw_pointer + backed_size,
            )
        )
    return tuple(audits)


def _review_entry(entry: ManifestEntry, audits: tuple) -> EntryReview:
    declared_spans = []
    backed_spans = []
    for audit in audits:
        start = max(entry.rva, audit.declared_start)
        end = min(entry.end, audit.declared_end)
        if start >= end:
            continue
        declared_spans.append((start, end))
        backed_start = max(start, audit.backed_start)
        backed_end = min(end, audit.backed_end)
        if backed_start < backed_end:
            backed_spans.append((backed_start, backed_end))

    missing = tuple(_subtract(backed_spans, entry.rva, entry.end))

    notes = []
    container = next(
        (a for a in audits if a.declared_start <= entry.rva < a.declared_end), None
    )
    if container is not None and container.name != entry.section:
        notes.append(
            f"manifest names section '{entry.section}' but the range starts "
            f"inside section '{container.name}'"
        )
    for start, end in missing:
        host = next(
            (a for a in audits if a.declared_start <= start and end <= a.declared_end),
            None,
        )
        if host is not None:
            notes.append(
                f"{_fmt_range(start, end)} lies in the logical extension of "
                f"section '{host.name}': the loader materialises these bytes "
                f"as zero-fill at run time, so they are not stored in the file"
            )
        elif not any(
            a.declared_start <= start < a.declared_end
            or a.declared_start < end <= a.declared_end
            for a in audits
        ):
            notes.append(
                f"{_fmt_range(start, end)} lies outside every declared "
                f"section range of the image"
            )
        else:
            notes.append(
                f"{_fmt_range(start, end)} straddles a section boundary; "
                f"only part of it is declared by the image"
            )

    if not declared_spans:
        verdict = Verdict.UNMAPPED
    elif not missing:
        verdict = Verdict.BACKED
    elif not backed_spans:
        verdict = Verdict.LOGICAL_ONLY
    else:
        verdict = Verdict.PARTIALLY_BACKED
    return EntryReview(entry=entry, verdict=verdict, missing=missing, notes=tuple(notes))


def review(pe, manifest, source: str = "<memory>") -> ReviewReport:
    """Cross-check manifest (iterable of ManifestEntry) against pe.

    The review is strictly read-only: the image is never written back.
    """
    audits = _audit_sections(pe)
    entries = tuple(_review_entry(entry, audits) for entry in manifest)
    return ReviewReport(
        source=source,
        image_base=pe.OPTIONAL_HEADER.ImageBase,
        sections=audits,
        entries=entries,
    )


def review_file(path, manifest) -> ReviewReport:
    """Open path read-only and review manifest against it."""
    with open(path, "rb") as fh:
        data = fh.read()
    with pefile.PE(data=data) as pe:
        return review(pe, manifest, source=str(path))


def _fmt_range(start: int, end: int) -> str:
    return f"0x{start:08X}-0x{end:08X}"


def render_report(report: ReviewReport) -> str:
    """Render the review as text with the four aspects kept separate."""
    lines = []
    lines.append("PE release manifest review (read-only)")
    lines.append("=" * 72)
    lines.append(f"source image : {report.source}")
    lines.append(f"image base   : 0x{report.image_base:X}")
    lines.append("")
    lines.append("Sections: name / declared range / file-backed range")
    lines.append("-" * 72)
    lines.append(
        f"{'section':<10}{'declared range (RVA)':<24}"
        f"{'file-backed range (RVA)':<24}{'file offsets':<24}logical tail (RVA)"
    )
    for audit in report.sections:
        tail = (
            _fmt_range(audit.backed_end, audit.declared_end)
            if audit.has_logical_extension
            else "-"
        )
        lines.append(
            f"{audit.name:<10}"
            f"{_fmt_range(audit.declared_start, audit.declared_end):<24}"
            f"{_fmt_range(audit.backed_start, audit.backed_end):<24}"
            f"{_fmt_range(audit.raw_start, audit.raw_end):<24}"
            f"{tail}"
        )
    lines.append("")
    lines.append("Release manifest entries")
    lines.append("-" * 72)
    lines.append(f"{'entry':<12}{'section':<10}{'declared range (RVA)':<24}verdict")
    for result in report.entries:
        entry = result.entry
        lines.append(
            f"{entry.entry_id:<12}{entry.section:<10}"
            f"{_fmt_range(entry.rva, entry.end):<24}{result.verdict.value}"
        )
        for note in result.notes:
            lines.append(f"  note: {note}")
    lines.append("")
    pending = report.needs_supplementation
    if not pending:
        lines.append(
            "All manifest entries are fully backed by file bytes; "
            "no supplementation required."
        )
    else:
        lines.append("Supplementation required")
        lines.append("-" * 72)
        for result in pending:
            entry = result.entry
            total = sum(end - start for start, end in result.missing)
            lines.append(
                f"entry '{entry.entry_id}' ({result.verdict.value}): "
                f"0x{total:X} byte(s) not backed by file bytes:"
            )
            for start, end in result.missing:
                lines.append(f"  missing {_fmt_range(start, end)}")
            for note in result.notes:
                lines.append(f"  {note}")
            lines.append(
                "  The missing bytes are NOT part of the existing file bytes; "
                "re-reading the same batch of shipped file bytes cannot "
                "recover them. The supplement must come from a different "
                "provenance (for example the build artifacts from before "
                "section padding was applied)."
            )
    lines.append("")
    lines.append("Review performed read-only; the source image was not modified.")
    return "\n".join(lines)


def _parse_int(value) -> int:
    if isinstance(value, int):
        return value
    return int(str(value), 0)


def load_manifest(path) -> list:
    """Load a JSON manifest: a list of {id, section, rva, size} objects.

    rva and size accept integers or strings such as "0x1200".
    """
    with open(path, "r", encoding="utf-8") as fh:
        raw = json.load(fh)
    return [
        ManifestEntry(
            entry_id=str(item["id"]),
            section=str(item["section"]),
            rva=_parse_int(item["rva"]),
            size=_parse_int(item["size"]),
        )
        for item in raw
    ]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description="Read-only cross-check of a release manifest against "
        "the section layout of a PE image."
    )
    parser.add_argument("image", help="path to the PE image (opened read-only)")
    parser.add_argument("manifest", help="path to the JSON release manifest")
    args = parser.parse_args(argv)
    report = review_file(args.image, load_manifest(args.manifest))
    print(render_report(report))
    return 1 if report.needs_supplementation else 0


if __name__ == "__main__":
    sys.exit(main())
