"""Read-only release checks for Mach-O section data.

The helpers in this module answer two related questions without running the
binary or trusting the order of load commands:

* Does every approved read-only section still live in the slice and segment
  that the release note describes?
* If the bytes changed, which file ranges changed and which approval covers
  the change?

Reports contain references (file name, slice, segment, section, offset and
size) and SHA-256 digests.  They never copy the section payload into the
report.  A caller can use :meth:`SectionCheck.read` to fetch the exact bytes
behind a reference.
"""

from __future__ import print_function

import argparse
import hashlib
import json
import os
import sys

from macholib.MachO import MachO
from macholib.mach_o import LC_SEGMENT, LC_SEGMENT_64, S_GB_ZEROFILL, S_ZEROFILL

__all__ = [
    "Approval",
    "ApprovedSection",
    "ReleaseAuditReport",
    "ReleaseNote",
    "SectionCheck",
    "SectionRef",
    "audit_release",
    "compare_releases",
    "snapshot_macho",
]

VM_PROT_WRITE = 2

_CPU_NAMES = {
    0x00000007: "i386",
    0x01000007: "x86_64",
    0x0000000C: "arm",
    0x0100000C: "arm64",
    0x0200000C: "arm64_32",
    0x00000012: "ppc",
    0x01000012: "ppc64",
}

_CPU_SUBTYPE_NAMES = {
    (0x01000007, 3): "x86_64h",
    (0x0100000C, 2): "arm64e",
}


def _text(value):
    if isinstance(value, bytes):
        value = value.split(b"\x00", 1)[0]
        return value.decode("utf-8", "replace")
    return str(value).split("\x00", 1)[0]


def _int(value, default=None):
    if value is None:
        return default
    return int(value)


def _sha256(data):
    if data is None:
        return None
    return hashlib.sha256(data).hexdigest()


def _arch_name(cpu_type, cpu_subtype):
    subtype = int(cpu_subtype) & 0x00FFFFFF
    if (int(cpu_type), subtype) in _CPU_SUBTYPE_NAMES:
        return _CPU_SUBTYPE_NAMES[(int(cpu_type), subtype)]
    name = _CPU_NAMES.get(int(cpu_type), "cpu-%#x" % int(cpu_type))
    if subtype:
        return "%s:%d" % (name, subtype)
    return name


def _file_size(path):
    if path and os.path.exists(path):
        return os.path.getsize(path)
    return None


def _read_range(path, offset, size):
    if not path or size < 0 or offset < 0:
        return None
    try:
        with open(path, "rb") as fp:
            fp.seek(offset)
            data = fp.read(size)
    except (IOError, OSError):
        return None
    if len(data) != size:
        return None
    return data


def _merge_ranges(ranges):
    merged = []
    for start, size in sorted(ranges):
        if size <= 0:
            continue
        end = start + size
        if merged and start <= merged[-1][0] + merged[-1][1]:
            old_start, old_size = merged[-1]
            merged[-1] = (old_start, max(old_start + old_size, end) - old_start)
        else:
            merged.append((start, size))
    return merged


def _diff_ranges(before, after):
    """Return merged ``(offset, size)`` runs that differ in two byte strings."""
    if before is None or after is None:
        return []
    size = max(len(before), len(after))
    ranges = []
    start = None
    for index in range(size):
        left = before[index] if index < len(before) else None
        right = after[index] if index < len(after) else None
        changed = left != right
        if changed and start is None:
            start = index
        elif not changed and start is not None:
            ranges.append((start, index - start))
            start = None
    if start is not None:
        ranges.append((start, size - start))
    return _merge_ranges(ranges)


def _range_dict(path, slice_offset, offset, size, digest=None, approved_by=None):
    return {
        "file": path,
        "file_offset": slice_offset + offset,
        "offset": offset,
        "size": size,
        "sha256": digest,
        "approved_by": list(approved_by or ()),
    }


class SectionRef(object):
    """A reproducible reference to section bytes in one slice."""

    def __init__(
        self,
        path,
        slice_index,
        slice_offset,
        segment,
        section,
        offset,
        size,
        digest=None,
        zero_fill=False,
    ):
        self.path = str(path) if path is not None else None
        self.slice_index = slice_index
        self.slice_offset = slice_offset
        self.segment = segment
        self.section = section
        self.offset = offset
        self.size = size
        self.digest = digest
        self.zero_fill = zero_fill

    @property
    def file_offset(self):
        return self.slice_offset + self.offset

    @property
    def file_range(self):
        return (self.file_offset, self.size)

    def read(self, path=None):
        """Read the referenced bytes back from disk."""
        if self.zero_fill:
            return None
        return _read_range(path or self.path, self.file_offset, self.size)

    def to_dict(self):
        return {
            "file": self.path,
            "slice": self.slice_index,
            "slice_offset": self.slice_offset,
            "segment": self.segment,
            "section": self.section,
            "offset": self.offset,
            "size": self.size,
            "file_offset": self.file_offset,
            "sha256": self.digest,
            "zero_fill": self.zero_fill,
        }


class ApprovedSection(object):
    """A section recorded in a release note."""

    def __init__(
        self,
        segment,
        section,
        offset=None,
        size=None,
        digests=None,
        slice_index=None,
        cpu_type=None,
        cpu_subtype=None,
        zero_fill=False,
        fruits=None,
        data=None,
        arch=None,
    ):
        self.segment = segment
        self.section = section
        self.offset = _int(offset)
        self.size = _int(size)
        self.digests = tuple(digests or ())
        self.slice_index = slice_index
        self.cpu_type = cpu_type
        self.cpu_subtype = cpu_subtype
        self.zero_fill = bool(zero_fill)
        self.fruits = fruits or {}
        self.data = data
        self.arch = arch or self.fruits.get("arch")

    @classmethod
    def from_mapping(cls, value):
        segment = value.get("segment", value.get("segname"))
        section = value.get("section", value.get("sectname"))
        if segment is None or section is None:
            raise ValueError("approved section needs segment and section names")
        digests = value.get("digests")
        if digests is None:
            digests = value.get("approved_digests")
        if digests is None:
            digests = []
        elif isinstance(digests, str):
            digests = [digests]
        digest = value.get("sha256", value.get("digest"))
        if digest is not None and digest not in digests:
            digests = [digest] + list(digests)
        fruits = dict(value.get("fruits") or {})
        for name in (
            "arch",
            "addr",
            "writable",
            "segment_offset",
            "segment_size",
            "order",
        ):
            if name in value:
                fruits[name] = value[name]
        return cls(
            segment=segment,
            section=section,
            offset=value.get("offset"),
            size=value.get("size"),
            digests=digests,
            slice_index=value.get("slice"),
            cpu_type=value.get("cpu_type"),
            cpu_subtype=value.get("cpu_subtype"),
            zero_fill=value.get("zero_fill", False),
            fruits=fruits,
            arch=value.get("arch"),
        )

    @property
    def primary_digest(self):
        return self.digests[0] if self.digests else None

    def to_dict(self):
        value = {
            "segment": self.segment,
            "section": self.section,
            "offset": self.offset,
            "size": self.size,
            "digests": list(self.digests),
            "zero_fill": self.zero_fill,
        }
        if self.slice_index is not None:
            value["slice"] = self.slice_index
        if self.cpu_type is not None:
            value["cpu_type"] = self.cpu_type
        if self.cpu_subtype is not None:
            value["cpu_subtype"] = self.cpu_subtype
        if self.fruits:
            value.update(self.fruits)
        return value


class Approval(object):
    """An allowed change in one architecture, segment or section."""

    def __init__(
        self,
        identifier=None,
        segment=None,
        section=None,
        kinds=None,
        reason=None,
        slice_index=None,
        cpu_type=None,
        cpu_subtype=None,
        arch=None,
        id=None,
    ):
        self.identifier = identifier or id
        if self.identifier is None:
            raise ValueError("approval needs an identifier")
        self.segment = segment
        self.section = section
        self.kinds = tuple(kinds or ("layout", "content", "container", "zero_fill"))
        self.reason = reason
        self.slice_index = slice_index
        self.cpu_type = cpu_type
        self.cpu_subtype = cpu_subtype
        self.arch = arch

    @classmethod
    def from_mapping(cls, value, index=0):
        identifier = value.get("id", value.get("approval", "approval-%d" % (index + 1)))
        kinds = value.get("kinds", value.get("kind"))
        if isinstance(kinds, str):
            kinds = [kinds]
        return cls(
            identifier=identifier,
            segment=value.get("segment", value.get("segname")),
            section=value.get("section", value.get("sectname")),
            kinds=kinds,
            reason=value.get("reason"),
            slice_index=value.get("slice"),
            cpu_type=value.get("cpu_type"),
            cpu_subtype=value.get("cpu_subtype"),
            arch=value.get("arch"),
        )

    def to_dict(self):
        value = {
            "id": self.identifier,
            "kinds": list(self.kinds),
        }
        for name in ("segment", "section", "reason", "arch"):
            item = getattr(self, name)
            if item is not None:
                value[name] = item
        if self.slice_index is not None:
            value["slice"] = self.slice_index
        if self.cpu_type is not None:
            value["cpu_type"] = self.cpu_type
        if self.cpu_subtype is not None:
            value["cpu_subtype"] = self.cpu_subtype
        return value

    def covers(self, slice_info, segment, section, kind):
        if kind not in self.kinds:
            return False
        if self.arch is not None:
            if self.arch not in (slice_info.arch, _arch_name(slice_info.cpu_type, 0)):
                return False
        if self.cpu_type is not None and int(self.cpu_type) != int(slice_info.cpu_type):
            return False
        if self.cpu_subtype is not None:
            if int(self.cpu_subtype) != int(slice_info.cpu_subtype):
                return False
        if self.slice_index is not None and int(self.slice_index) != int(
            slice_info.index
        ):
            return False
        if self.segment is not None and self.segment != segment:
            return False
        if self.section is not None and self.section != section:
            return False
        return True


class _ObservedSlice(object):
    def __init__(self, index, header, slice_offset, slice_size, header_end, path):
        self.index = index
        self.header = header
        self.cpu_type = int(header.cputype)
        self.cpu_subtype = int(header.cpusubtype)
        self.arch = _arch_name(self.cpu_type, self.cpu_subtype)
        self.slice_offset = int(slice_offset)
        self.size = int(slice_size)
        self.header_end = int(header_end)
        self.path = str(path) if path is not None else None
        self.sections = []
        self.issues = []

    @property
    def slice_end(self):
        return self.slice_offset + self.size

    def to_dict(self):
        return {
            "index": self.index,
            "arch": self.arch,
            "cpu_type": self.cpu_type,
            "cpu_subtype": self.cpu_subtype,
            "slice_offset": self.slice_offset,
            "size": self.size,
            "file_offset": self.slice_offset,
            "issues": list(self.issues),
        }


class _ObservedSection(object):
    def __init__(self, slice_info, segment, section, order, sec, cmd, data):
        self.slice = slice_info
        self.segment = segment
        self.section = section
        self.order = order
        self.sec = sec
        self.cmd = cmd
        self.offset = int(sec.offset)
        self.size = int(sec.size)
        self.addr = int(sec.addr)
        self.flags = int(sec.flags)
        self.segment_offset = int(cmd.fileoff)
        self.segment_size = int(cmd.filesize)
        self.writable = bool(int(cmd.initprot) & VM_PROT_WRITE)
        section_type = self.flags & 0xFF
        self.zero_fill = section_type in (S_ZEROFILL, S_GB_ZEROFILL)
        self.data = data
        self.digest = _sha256(data) if data is not None else None
        self.snapshot_data = getattr(sec, "section_data", None)
        self.range_issues = []
        self.readback_issues = []
        self._check_range()

    @property
    def key(self):
        return "%s,%s" % (self.segment, self.section)

    @property
    def selection_key(self):
        return (self.segment, self.section)

    @property
    def file_offset(self):
        return self.slice.slice_offset + self.offset

    def _check_range(self):
        if self.zero_fill or self.size <= 0:
            return
        if self.offset < self.slice.header_end - self.slice.slice_offset:
            self.range_issues.append("section overlaps the Mach-O header")
        if self.offset + self.size > self.slice.size:
            self.range_issues.append("section extends past the containing slice")
        if self.segment_size:
            segment_end = self.segment_offset + self.segment_size
            if (
                self.offset < self.segment_offset
                or self.offset + self.size > segment_end
            ):
                self.range_issues.append(
                    "section extends past segment %s" % (self.segment,)
                )
        file_size = _file_size(self.slice.path)
        if file_size is not None and self.file_offset + self.size > file_size:
            self.range_issues.append("section extends past the end of the file")
        if self.data is None:
            self.range_issues.append("section bytes could not be read back")
        if self.snapshot_data is not None and self.data is not None:
            if self.snapshot_data != self.data:
                self.readback_issues.append(
                    "macholib snapshot bytes differ from the current file bytes"
                )

    def to_ref(self):
        return SectionRef(
            path=self.slice.path,
            slice_index=self.slice.index,
            slice_offset=self.slice.slice_offset,
            segment=self.segment,
            section=self.section,
            offset=self.offset,
            size=self.size,
            digest=self.digest,
            zero_fill=self.zero_fill,
        )


def snapshot_macho(target, include_writable=False):
    """Capture slice and section ranges from a Mach-O file or ``MachO`` object."""
    if isinstance(target, MachO):
        macho = target
    else:
        macho = MachO(target, allow_unknown_load_commands=True)
    path = macho.filename
    file_size = _file_size(path)
    slices = []
    for index, header in enumerate(macho.headers):
        slice_offset = int(header.offset)
        slice_size = int(header.size)
        slice_info = _ObservedSlice(
            index,
            header.header,
            slice_offset,
            slice_size,
            slice_offset + header.total_size,
            path,
        )
        if file_size is not None and slice_info.slice_end > file_size:
            slice_info.issues.append("slice extends past the end of the file")
        if slice_size <= 0 or slice_offset < 0:
            slice_info.issues.append("slice has an invalid file range")
        if slice_info.header_end > slice_info.slice_end:
            slice_info.issues.append("load commands extend past the containing slice")
        order = 0
        for load_command, cmd, data in header.commands:
            if load_command.cmd not in (LC_SEGMENT, LC_SEGMENT_64):
                continue
            if not isinstance(data, (list, tuple)):
                continue
            segment = _text(cmd.segname)
            writable = bool(int(cmd.initprot) & VM_PROT_WRITE)
            if int(cmd.filesize):
                if int(cmd.fileoff) + int(cmd.filesize) > slice_size:
                    slice_info.issues.append(
                        "segment %s extends past the containing slice" % (segment,)
                    )
            for sec in data:
                section = _text(sec.sectname)
                flags = int(sec.flags)
                section_type = flags & 0xFF
                zero_fill = section_type in (S_ZEROFILL, S_GB_ZEROFILL)
                if not include_writable and writable and not zero_fill:
                    continue
                section_data = None
                if not zero_fill and int(sec.size) > 0:
                    section_data = _read_range(
                        path, slice_offset + int(sec.offset), int(sec.size)
                    )
                observed = _ObservedSection(
                    slice_info, segment, section, order, sec, cmd, section_data
                )
                slice_info.sections.append(observed)
                order += 1
        slices.append(slice_info)
    for index, left in enumerate(slices):
        for right in slices[index + 1 :]:
            if (
                left.slice_offset < right.slice_end
                and right.slice_offset < left.slice_end
            ):
                left.issues.append(
                    "slice range overlaps slice %d (%s)" % (right.index, right.arch)
                )
    return slices


class ReleaseNote(object):
    """Approved section locations plus explicit change approvals."""

    FORMAT = "macholib.release-note"
    VERSION = 1

    def __init__(self, sections=None, approvals=None, include_writable=False):
        self.sections = list(sections or ())
        self.approvals = list(approvals or ())
        self.include_writable = bool(include_writable)
        self.source = None

    @classmethod
    def from_mapping(cls, value):
        if isinstance(value, (list, tuple)):
            value = {"sections": value}
        if value.get("format") not in (None, cls.FORMAT):
            raise ValueError(
                "unsupported release note format: %r" % (value.get("format"),)
            )
        sections = [
            ApprovedSection.from_mapping(item) for item in value.get("sections", ())
        ]
        approvals = [
            Approval.from_mapping(item, index)
            for index, item in enumerate(value.get("approvals", ()))
        ]
        note = cls(
            sections=sections,
            approvals=approvals,
            include_writable=value.get("include_writable", False),
        )
        note.source = value.get("source")
        return note

    @classmethod
    def load(cls, path):
        with open(path, "r") as fp:
            return cls.from_mapping(json.load(fp))

    @classmethod
    def from_macho(cls, target, include_writable=False):
        sections = []
        for slice_info in snapshot_macho(target, include_writable=include_writable):
            for order, section in enumerate(slice_info.sections):
                sections.append(
                    ApprovedSection(
                        segment=section.segment,
                        section=section.section,
                        offset=section.offset,
                        size=section.size,
                        digests=(section.digest,) if section.digest else (),
                        slice_index=slice_info.index,
                        cpu_type=slice_info.cpu_type,
                        cpu_subtype=slice_info.cpu_subtype,
                        zero_fill=section.zero_fill,
                        fruits={
                            "arch": slice_info.arch,
                            "addr": section.addr,
                            "writable": section.writable,
                            "segment_offset": section.segment_offset,
                            "segment_size": section.segment_size,
                            "order": order,
                        },
                        data=section.data,
                        arch=slice_info.arch,
                    )
                )
        note = cls(sections=sections, include_writable=include_writable)
        note.source = str(getattr(target, "filename", target))
        return note

    def add_approval(self, approval=None, **kwargs):
        if isinstance(approval, Approval):
            self.approvals.append(approval)
            return approval
        if approval is not None:
            kwargs.setdefault("identifier", approval)
        if "identifier" not in kwargs and "id" in kwargs:
            kwargs["identifier"] = kwargs.pop("id")
        created = Approval(**kwargs)
        self.approvals.append(created)
        return created

    def add_digest(self, arch, segment, section, digest):
        for item in self.sections:
            item_arch = item.arch or _arch_name(
                item.cpu_type or 0, item.cpu_subtype or 0
            )
            if (
                item_arch == arch
                and item.segment == segment
                and item.section == section
            ):
                if digest not in item.digests:
                    item.digests = item.digests + (digest,)
                return item
        raise KeyError((arch, segment, section))

    def approvals_for(self, slice_info, segment, section, kind):
        return [
            approval
            for approval in self.approvals
            if approval.covers(slice_info, segment, section, kind)
        ]

    def to_dict(self):
        value = {
            "format": self.FORMAT,
            "version": self.VERSION,
            "include_writable": self.include_writable,
            "sections": [item.to_dict() for item in self.sections],
            "approvals": [item.to_dict() for item in self.approvals],
        }
        if self.source:
            value["source"] = self.source
        return value

    def dump(self, path):
        with open(path, "w") as fp:
            json.dump(self.to_dict(), fp, indent=2, sort_keys=True)
            fp.write("\n")


class SectionCheck(object):
    """Per-section result with separate layout and content decisions."""

    def __init__(self, slice_info, baseline, observed=None):
        self.slice = slice_info
        self.baseline = baseline
        self.observed = observed
        self.layout = "pass"
        self.content = "pass"
        self.range = "pass"
        self.readback = "pass"
        self.issues = []
        self.layout_reasons = []
        self.content_diff = []
        self.approved_by = []
        self.classification = []

    @property
    def key(self):
        return "slice%d:%s,%s" % (
            self.slice.index,
            self.baseline.segment,
            self.baseline.section,
        )

    @property
    def zero_fill(self):
        return self.baseline.zero_fill

    @property
    def reference(self):
        if self.observed is None:
            return None
        return self.observed.to_ref()

    @property
    def layout_reopened(self):
        return self.layout in ("reopened", "missing", "invalid", "unexpected")

    @property
    def content_reopened(self):
        return (
            self.content in ("reopened", "missing", "unverified", "unexpected")
            or self.range == "fail"
            or self.readback == "fail"
        )

    def read(self, path=None):
        reference = self.reference
        return reference.read(path) if reference is not None else None

    def to_dict(self):
        value = {
            "key": self.key,
            "slice": self.slice.index,
            "arch": self.slice.arch,
            "segment": self.baseline.segment,
            "section": self.baseline.section,
            "layout": self.layout,
            "content": self.content,
            "range": self.range,
            "readback": self.readback,
            "zero_fill": self.zero_fill,
            "approved_by": [item.identifier for item in self.approved_by],
            "classification": list(self.classification),
            "layout_reasons": list(self.layout_reasons),
            "issues": list(self.issues),
            "content_diff": list(self.content_diff),
        }
        if self.observed is not None:
            value["observed"] = {
                "offset": self.observed.offset,
                "size": self.observed.size,
                "addr": self.observed.addr,
                "sha256": self.observed.digest,
                "reference": self.reference.to_dict() if self.reference else None,
            }
        value["approved"] = {
            "offset": self.baseline.offset,
            "size": self.baseline.size,
            "digests": list(self.baseline.digests),
        }
        return value


def _approvals(note, slice_info, segment, section, kind):
    return note.approvals_for(slice_info, segment, section, kind)


def _compare_section(note, slice_info, baseline, observed, order_index):
    check = SectionCheck(slice_info, baseline, observed)
    if observed is None:
        check.layout = "missing"
        check.content = "missing"
        check.range = "missing"
        check.readback = "missing"
        check.classification.append("missing")
        check.issues.append("approved section is not present in the candidate slice")
        return check

    if baseline.offset is None or observed.offset != baseline.offset:
        check.layout_reasons.append("offset moved")
    if baseline.size is None or observed.size != baseline.size:
        check.layout_reasons.append("size changed")
    if baseline.fruits.get("addr") is not None and observed.addr != baseline.fruits.get(
        "addr"
    ):
        check.layout_reasons.append("virtual address changed")
    if bool(baseline.zero_fill) != observed.zero_fill:
        check.layout_reasons.append("file-backed/zero-fill state changed")
    if baseline.fruits.get(
        "segment_offset"
    ) is not None and observed.segment_offset != baseline.fruits.get("segment_offset"):
        check.layout_reasons.append("containing segment moved")
    if baseline.fruits.get(
        "segment_size"
    ) is not None and observed.segment_size != baseline.fruits.get("segment_size"):
        check.layout_reasons.append("containing segment size changed")
    if order_index is not None and baseline.fruits.get("order") is not None:
        if int(order_index) != int(baseline.fruits["order"]):
            check.layout_reasons.append("section order changed")

    if observed.range_issues:
        check.range = "fail"
        check.issues.extend(observed.range_issues)
    if observed.readback_issues:
        check.readback = "fail"
        check.issues.extend(observed.readback_issues)

    if observed.zero_fill:
        check.content = "zero_fill"
        check.readback = "skipped"
        if (
            check.layout_reasons
            or baseline.offset != observed.offset
            or baseline.size != observed.size
        ):
            approvals = _approvals(
                note, slice_info, baseline.segment, baseline.section, "zero_fill"
            )
            check.approved_by.extend(approvals)
            check.layout = "approved" if approvals else "reopened"
            check.classification.append("zero_fill_change")
        return check

    if check.layout_reasons:
        approvals = _approvals(
            note, slice_info, baseline.segment, baseline.section, "layout"
        )
        check.approved_by.extend(approvals)
        check.layout = "approved" if approvals else "reopened"
        check.classification.append("layout_adjustment")

    if baseline.digests:
        if observed.digest == baseline.primary_digest:
            check.content = "pass"
        elif observed.digest in baseline.digests:
            check.content = "approved_change"
            check.classification.append("approved_content_change")
        else:
            approvals = _approvals(
                note, slice_info, baseline.segment, baseline.section, "content"
            )
            check.approved_by.extend(approvals)
            approval_ids = [item.identifier for item in approvals]
            if approvals:
                check.content = "approved_change"
                check.classification.append("approved_content_change")
            else:
                check.content = "reopened"
                check.classification.append("content_change")
            if baseline.data is not None and observed.data is not None:
                for start, size in _diff_ranges(baseline.data, observed.data):
                    check.content_diff.append(
                        _range_dict(
                            slice_info.path,
                            slice_info.slice_offset,
                            observed.offset + start,
                            size,
                            digest=_sha256(observed.data[start : start + size]),
                            approved_by=approval_ids,
                        )
                    )
            elif observed.size:
                check.content_diff.append(
                    _range_dict(
                        slice_info.path,
                        slice_info.slice_offset,
                        observed.offset,
                        observed.size,
                        digest=observed.digest,
                        approved_by=approval_ids,
                    )
                )
    else:
        check.content = "unverified"
        check.classification.append("no_approved_digest")

    if observed.digest is None and not observed.zero_fill:
        check.content = "unverified"
    return check


def _group_note_slices(note):
    grouped = {}
    order = []
    for item in note.sections:
        key = (item.cpu_type, item.cpu_subtype, item.slice_index)
        if key not in grouped:
            grouped[key] = []
            order.append(key)
        grouped[key].append(item)
    slices = []
    for key in order:
        cpu_type, cpu_subtype, index = key
        items = grouped[key]
        if index is None:
            index = len(slices)
        slices.append(
            {
                "index": index,
                "cpu_type": cpu_type,
                "cpu_subtype": cpu_subtype,
                "arch": _arch_name(cpu_type or 0, cpu_subtype or 0),
                "sections": items,
            }
        )
    return slices


def _match_slices(note_slices, observed_slices):
    matches = []
    used = set()
    for baseline in note_slices:
        key = (baseline["cpu_type"], baseline["cpu_subtype"])
        candidate = None
        for slice_info in observed_slices:
            if slice_info.index in used:
                continue
            if (slice_info.cpu_type, slice_info.cpu_subtype) == key:
                candidate = slice_info
                break
        if candidate is None:
            for slice_info in observed_slices:
                if (
                    slice_info.index not in used
                    and slice_info.index == baseline["index"]
                ):
                    candidate = slice_info
                    break
        if candidate is not None:
            used.add(candidate.index)
        matches.append((baseline, candidate))
    extras = [item for item in observed_slices if item.index not in used]
    return matches, extras


class ReleaseAuditReport(object):
    """Result of comparing a Mach-O against a release note."""

    def __init__(
        self, candidate, checks, slices, extras, issues, container_changes=None
    ):
        self.candidate = candidate
        self.checks = checks
        self.slices = slices
        self.extras = extras
        self.issues = list(issues or ())
        self.container_changes = list(container_changes or ())

    @property
    def reopened_layout(self):
        return [
            check.key
            for check in self.checks
            if check.layout in ("reopened", "missing", "invalid", "unexpected")
        ]

    @property
    def reopened(self):
        return {"layout": self.reopened_layout, "content": self.reopened_content}

    @property
    def layout_reopened(self):
        return self.reopened_layout

    @property
    def content_reopened(self):
        return self.reopened_content

    @property
    def next_checks(self):
        """The checks a reviewer still has to reopen."""
        return self.reopened

    @property
    def reopened_content(self):
        return [
            check.key
            for check in self.checks
            if check.content in ("reopened", "missing", "unverified", "unexpected")
            or check.range == "fail"
            or check.readback == "fail"
        ]

    @property
    def layout_adjustments(self):
        return [
            check.key
            for check in self.checks
            if "layout_adjustment" in check.classification
        ]

    @property
    def approved_content_changes(self):
        return [
            check.key
            for check in self.checks
            if "approved_content_change" in check.classification
        ]

    @property
    def content_changes(self):
        return [
            check.key
            for check in self.checks
            if "content_change" in check.classification
        ]

    @property
    def zero_fill_changes(self):
        return [
            check.key
            for check in self.checks
            if "zero_fill_change" in check.classification
        ]

    @property
    def ok(self):
        return not (
            self.reopened_layout
            or self.reopened_content
            or self.issues
            or self.extras
            or any(not item.get("approved_by") for item in self.container_changes)
        )

    @property
    def signable(self):
        return self.ok

    def to_dict(self):
        return {
            "ok": self.ok,
            "signable": self.signable,
            "candidate": self.candidate,
            "reopened": {
                "layout": self.reopened_layout,
                "content": self.reopened_content,
            },
            "reopened_layout": self.reopened_layout,
            "reopened_content": self.reopened_content,
            "layout_adjustments": self.layout_adjustments,
            "approved_content_changes": self.approved_content_changes,
            "content_changes": self.content_changes,
            "zero_fill_changes": self.zero_fill_changes,
            "slices": [item.to_dict() for item in self.slices],
            "sections": [item.to_dict() for item in self.checks],
            "container_changes": list(self.container_changes),
            "issues": list(self.issues),
        }

    def to_json(self, **kwargs):
        return json.dumps(self.to_dict(), **kwargs)

    def summary(self):
        lines = [
            "release audit: %s" % (self.candidate,),
            "result: %s" % ("ok" if self.ok else "reopened",),
        ]
        for slice_info in self.slices:
            lines.append(
                "slice %d %s: %d approved section(s)"
                % (slice_info.index, slice_info.arch, len(slice_info.sections))
            )
        for check in self.checks:
            if check.layout != "pass" or check.content not in ("pass", "zero_fill"):
                lines.append(
                    "  %s layout=%s content=%s range=%s readback=%s"
                    % (
                        check.key,
                        check.layout,
                        check.content,
                        check.range,
                        check.readback,
                    )
                )
                for reason in check.layout_reasons + check.issues:
                    lines.append("    - %s" % (reason,))
        if self.reopened_layout:
            lines.append(
                "layout checks to reopen: %s" % (", ".join(self.reopened_layout),)
            )
        if self.reopened_content:
            lines.append(
                "content checks to reopen: %s" % (", ".join(self.reopened_content),)
            )
        for change in self.container_changes:
            lines.append("container change: %s" % (change.get("kind"),))
        for issue in self.issues:
            lines.append("issue: %s" % (issue,))
        return "\n".join(lines)


def audit_release(target, note, strict=None):
    """Audit one Mach-O against a :class:`ReleaseNote` or note mapping/path."""
    if not isinstance(note, ReleaseNote):
        if isinstance(note, str):
            note = ReleaseNote.load(note)
        else:
            note = ReleaseNote.from_mapping(note)
    if not note.sections:
        raise ValueError("release note contains no approved section ranges")
    strict = True if strict is None else bool(strict)
    observed_slices = snapshot_macho(target, include_writable=note.include_writable)
    note_slices = _group_note_slices(note)
    matches, extras = _match_slices(note_slices, observed_slices)
    checks = []
    issues = []
    for slice_info in observed_slices:
        for issue in slice_info.issues:
            issues.append(
                "slice %d (%s): %s" % (slice_info.index, slice_info.arch, issue)
            )
    for baseline, slice_info in matches:
        if slice_info is None:
            issues.append(
                "slice %s is missing from the candidate" % (baseline["arch"],)
            )
            continue
        if slice_info.cpu_type != (baseline["cpu_type"] or slice_info.cpu_type):
            issues.append("slice %s matched a different CPU type" % (baseline["arch"],))
        observed_by_key = {}
        for observed in slice_info.sections:
            observed_by_key.setdefault(observed.selection_key, []).append(observed)
        occurrences = {}
        matched = set()
        for item in baseline["sections"]:
            selection_key = (item.segment, item.section)
            occurrence = occurrences.get(selection_key, 0)
            occurrences[selection_key] = occurrence + 1
            candidates = observed_by_key.get(selection_key, [])
            observed = candidates[occurrence] if occurrence < len(candidates) else None
            if observed is not None:
                matched.add(id(observed))
            order_index = (
                slice_info.sections.index(observed) if observed is not None else None
            )
            check = _compare_section(note, slice_info, item, observed, order_index)
            checks.append(check)
        if strict:
            for observed in slice_info.sections:
                if id(observed) in matched:
                    continue
                baseline = ApprovedSection(
                    observed.segment,
                    observed.section,
                    offset=observed.offset,
                    size=observed.size,
                    zero_fill=observed.zero_fill,
                )
                check = SectionCheck(slice_info, baseline, observed)
                check.layout = "unexpected"
                check.content = "zero_fill" if observed.zero_fill else "unexpected"
                check.classification.append("unexpected")
                check.issues.append("section is not covered by the release note")
                checks.append(check)
    for baseline in note_slices:
        if not any(item[0] is baseline and item[1] is not None for item in matches):
            for section in baseline["sections"]:
                fake_slice = _ObservedSlice(
                    baseline["index"],
                    _FakeHeader(baseline["cpu_type"], baseline["cpu_subtype"]),
                    0,
                    0,
                    0,
                    getattr(target, "filename", target),
                )
                check = _compare_section(note, fake_slice, section, None, None)
                checks.append(check)
    for extra in extras:
        issues.append("unexpected slice %s at index %d" % (extra.arch, extra.index))
    report_slices = [item for item in observed_slices]
    return ReleaseAuditReport(
        str(getattr(target, "filename", target)),
        checks,
        report_slices,
        extras,
        issues,
    )


class _FakeHeader(object):
    def __init__(self, cpu_type, cpu_subtype):
        self.cputype = cpu_type or 0
        self.cpusubtype = cpu_subtype or 0


def _slice_map(slices):
    result = {}
    counts = {}
    for slice_info in slices:
        key = (slice_info.cpu_type, slice_info.cpu_subtype)
        occurrence = counts.get(key, 0)
        counts[key] = occurrence + 1
        result[(key, occurrence)] = slice_info
    return result


def _slice_layout_signature(slice_info):
    return (
        slice_info.header_end - slice_info.slice_offset,
        tuple(
            (
                section.segment,
                section.section,
                section.offset,
                section.size,
                section.zero_fill,
            )
            for section in slice_info.sections
        ),
    )


def _slice_padding_ranges(slice_info):
    occupied = [(0, max(0, slice_info.header_end - slice_info.slice_offset))]
    for section in slice_info.sections:
        if not section.zero_fill and section.size > 0:
            occupied.append((section.offset, section.offset + section.size))
    occupied = _merge_ranges((start, end - start) for start, end in occupied)
    padding = []
    cursor = 0
    for start, size in occupied:
        if start > cursor:
            padding.append((cursor, start - cursor))
        cursor = max(cursor, start + size)
    if cursor < slice_info.size:
        padding.append((cursor, slice_info.size - cursor))
    return padding


def _padding_changes(before, after, approvals=None):
    approvals = approvals or ()
    changes = []
    before_map = _slice_map(snapshot_macho(before, include_writable=True))
    after_map = _slice_map(snapshot_macho(after, include_writable=True))
    for key, old in before_map.items():
        new = after_map.get(key)
        if new is None:
            continue
        if _slice_layout_signature(old) != _slice_layout_signature(new):
            continue
        approved_by = [
            approval.identifier
            for approval in approvals
            if approval.covers(old, None, None, "container")
        ]
        old_padding = _slice_padding_ranges(old)
        new_padding = _slice_padding_ranges(new)
        for (old_start, old_size), (new_start, new_size) in zip(
            old_padding, new_padding
        ):
            size = min(old_size, new_size)
            if not size:
                continue
            old_data = _read_range(old.path, old.slice_offset + old_start, size)
            new_data = _read_range(new.path, new.slice_offset + new_start, size)
            for offset, diff_size in _diff_ranges(old_data, new_data):
                changes.append(
                    {
                        "kind": "slice_padding",
                        "arch": new.arch,
                        "approved_by": approved_by,
                        "before": {
                            "file_offset": old.slice_offset + old_start + offset,
                            "offset": old_start + offset,
                            "size": diff_size,
                        },
                        "after": {
                            "file_offset": new.slice_offset + new_start + offset,
                            "offset": new_start + offset,
                            "size": diff_size,
                        },
                    }
                )
    return changes


def _container_changes(before, after, approvals=None):
    approvals = approvals or ()
    changes = []
    before_map = _slice_map(snapshot_macho(before, include_writable=True))
    after_map = _slice_map(snapshot_macho(after, include_writable=True))
    for key, old in before_map.items():
        new = after_map.get(key)
        if new is None:
            changes.append(
                {
                    "kind": "slice_missing",
                    "arch": old.arch,
                    "approved_by": [],
                    "before": old.to_dict(),
                    "after": None,
                }
            )
            continue
        if old.slice_offset == new.slice_offset and old.size == new.size:
            continue
        approved_by = []
        for approval in approvals:
            if approval.covers(old, None, None, "container"):
                approved_by.append(approval.identifier)
        changes.append(
            {
                "kind": "container_alignment",
                "arch": new.arch,
                "approved_by": approved_by,
                "before": {
                    "file_offset": old.slice_offset,
                    "size": old.size,
                },
                "after": {
                    "file_offset": new.slice_offset,
                    "size": new.size,
                },
            }
        )
    for key, new in after_map.items():
        if key not in before_map:
            changes.append(
                {
                    "kind": "slice_added",
                    "arch": new.arch,
                    "approved_by": [],
                    "before": None,
                    "after": new.to_dict(),
                }
            )
    return changes


def compare_releases(before, after, approvals=None, strict=True):
    """Compare two Mach-O files and explain section layout/content changes."""
    if isinstance(approvals, ReleaseNote):
        note = approvals
        if not note.sections:
            note = ReleaseNote.from_macho(
                before, include_writable=note.include_writable
            )
            note.approvals.extend(approvals.approvals)
    elif approvals is None:
        note = ReleaseNote.from_macho(before)
    elif isinstance(approvals, str):
        note = ReleaseNote.load(approvals)
    else:
        note = ReleaseNote.from_mapping({"approvals": approvals})
    if not note.sections:
        note = ReleaseNote.from_macho(before, include_writable=note.include_writable)
    for item in note.sections:
        item.fruits.setdefault("order", None)
    # Store the approved order so a reorder can be distinguished from a move.
    counters = {}
    for item in note.sections:
        key = (item.slice_index, item.cpu_type, item.cpu_subtype)
        index = counters.get(key, 0)
        counters[key] = index + 1
        if item.fruits.get("order") is None:
            item.fruits["order"] = index
    report = audit_release(after, note, strict=strict)
    report.container_changes = _container_changes(before, after, note.approvals)
    report.container_changes.extend(_padding_changes(before, after, note.approvals))
    report.candidate = str(getattr(after, "filename", after))
    report.before = str(getattr(before, "filename", before))
    return report


def _load_arg(value):
    if value is None:
        return None
    return ReleaseNote.load(value)


def main(argv=None):
    parser = argparse.ArgumentParser(
        prog="python -m macholib.release",
        description="Audit approved read-only Mach-O section ranges.",
    )
    subparsers = parser.add_subparsers(dest="command")

    snapshot = subparsers.add_parser("snapshot", help="write a release note")
    snapshot.add_argument("binary")
    snapshot.add_argument("-o", "--output")
    snapshot.add_argument("--include-writable", action="store_true")

    audit = subparsers.add_parser("audit", help="audit one binary")
    audit.add_argument("binary")
    audit.add_argument("note")
    audit.add_argument("--json", action="store_true")
    audit.add_argument("--no-strict", action="store_true")

    compare = subparsers.add_parser("compare", help="compare two binaries")
    compare.add_argument("before")
    compare.add_argument("after")
    compare.add_argument("--approvals")
    compare.add_argument("--json", action="store_true")
    compare.add_argument("--no-strict", action="store_true")

    args = parser.parse_args(argv)
    if args.command == "snapshot":
        note = ReleaseNote.from_macho(
            args.binary, include_writable=args.include_writable
        )
        if args.output:
            note.dump(args.output)
        else:
            json.dump(note.to_dict(), sys.stdout, indent=2, sort_keys=True)
            sys.stdout.write("\n")
        return 0
    if args.command == "audit":
        report = audit_release(args.binary, args.note, strict=not args.no_strict)
    elif args.command == "compare":
        report = compare_releases(
            args.before,
            args.after,
            approvals=_load_arg(args.approvals),
            strict=not args.no_strict,
        )
    else:
        parser.print_help()
        return 2
    if args.json:
        json.dump(report.to_dict(), sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
    else:
        print(report.summary())
    return 0 if report.ok else 1


if __name__ == "__main__":
    sys.exit(main())
