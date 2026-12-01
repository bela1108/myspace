"""
Read-only symbol observation and comparison helpers for Mach-O slices.

The helpers in this module deliberately do not modify the Mach-O file.  They
keep enough provenance (slice, symbol index, record offset and section) to
look a symbol observation up again in the original file, which is important
when one of the inputs is a stripped release artifact.
"""

from __future__ import absolute_import, print_function

import os

from macholib.mach_o import (
    CPU_TYPE_NAMES,
    LC_SEGMENT,
    LC_SEGMENT_64,
    MH_CIGAM,
    MH_CIGAM_64,
    MH_MAGIC,
    MH_MAGIC_64,
    N_EXT,
    N_STAB,
    N_TYPE,
    N_UNDF,
    get_cpu_subtype,
    nlist,
    nlist_64,
)

__all__ = [
    "SymbolComparison",
    "SymbolDiff",
    "SymbolObservation",
    "SymbolSlice",
    "CHANGED",
    "INCOMPLETE",
    "REMOVED",
    "STRIPPED",
    "UNCHANGED",
    "compare_symbol_observations",
    "compare_symbols",
    "compare",
    "diff_symbols",
    "find_symbols",
    "iter_symbols",
    "get_symbols",
    "lookup_symbol",
    "symbol_diff",
    "symbol_observations",
    "observe_symbols",
    "observe",
    "symbol_at_offset",
    "read_symbol_slices",
    "PROVENANCE_INCOMPLETE",
    "STATUS_ADDED",
    "STATUS_CHANGED",
    "STATUS_INCOMPLETE",
    "STATUS_REMOVED",
    "STATUS_PROVENANCE_INCOMPLETE",
    "STATUS_STRIPPED",
    "STATUS_STRIPPED_RECORD",
    "STATUS_UNCHANGED",
]

STATUS_UNCHANGED = "unchanged"
STATUS_CHANGED = "changed"
STATUS_ADDED = "added"
STATUS_REMOVED = "removed"
STATUS_STRIPPED = "stripped"
STATUS_INCOMPLETE = "incomplete"

# Friendly aliases for callers that do not want the ``STATUS_`` prefix.
CHANGED = STATUS_CHANGED
INCOMPLETE = STATUS_INCOMPLETE
REMOVED = STATUS_REMOVED
STRIPPED = STATUS_STRIPPED
UNCHANGED = STATUS_UNCHANGED

_STATUSES = (
    STATUS_UNCHANGED,
    STATUS_CHANGED,
    STATUS_ADDED,
    STATUS_REMOVED,
    STATUS_STRIPPED,
    STATUS_INCOMPLETE,
)

PROVENANCE_INCOMPLETE = "incomplete"
STATUS_PROVENANCE_INCOMPLETE = STATUS_INCOMPLETE
STATUS_STRIPPED_RECORD = STATUS_STRIPPED

_COMPARE_FIELDS = ("n_type", "n_sect", "n_desc", "n_value", "symbol_class")


class _AttributeDict(dict):
    """A small mapping that also exposes its keys as attributes."""

    def __getattr__(self, name):
        try:
            return self[name]
        except KeyError:
            raise AttributeError(name)

    def __setattr__(self, name, value):
        self[name] = value


class SymbolObservation(_AttributeDict):
    """One read-only symbol table record and its location in the file."""

    @classmethod
    def create(cls, **kwargs):
        return cls(kwargs)


class SymbolSlice(_AttributeDict):
    """Symbol observations for one Mach-O slice/header."""

    @property
    def provenance_ok(self):
        return not self.get("provenance_issues")

    @property
    def stripped(self):
        return bool(self.get("is_stripped"))

    @property
    def symbols(self):
        return list(self.get("observations", ()))

    def to_dict(self):
        result = {}
        for key, value in self.items():
            if key == "header":
                continue
            result[key] = value
        result["observations"] = [
            _plain_value(dict(obs)) for obs in self.get("observations", ())
        ]
        result.pop("header", None)
        return result


class SymbolComparison(_AttributeDict):
    """Result of :func:`compare_symbols`, grouped by status and slice."""

    def __init__(self, entries=None, slices=None, old=None, new=None):
        dict.__init__(
            self,
            entries=list(entries or ()),
            slices=list(slices or ()),
            old=old,
            new=new,
        )
        dict.__setitem__(self, "results", self["entries"])
        for status in _STATUSES:
            dict.__setitem__(self, status, self.by_status(status))
        dict.__setitem__(self, "summary", self.summary)

    def __iter__(self):
        return iter(self["entries"])

    def __len__(self):
        return len(self["entries"])

    def __getitem__(self, key):
        if isinstance(key, int):
            return self["entries"][key]
        if key in _STATUSES:
            return self.by_status(key)
        return dict.__getitem__(self, key)

    @property
    def results(self):
        return self["entries"]

    @property
    def all(self):
        return self["entries"]

    @property
    def changed(self):
        return self.by_status(STATUS_CHANGED)

    @property
    def stripped(self):
        return self.by_status(STATUS_STRIPPED)

    @property
    def incomplete(self):
        return self.by_status(STATUS_INCOMPLETE)

    @property
    def unchanged(self):
        return self.by_status(STATUS_UNCHANGED)

    @property
    def added(self):
        return self.by_status(STATUS_ADDED)

    @property
    def removed(self):
        return self.by_status(STATUS_REMOVED)

    @property
    def summary(self):
        counts = {status: 0 for status in _STATUSES}
        for entry in self["entries"]:
            status = entry["status"]
            counts[status] = counts.get(status, 0) + 1
        return counts

    def by_status(self, status):
        aliases = {
            "provenance_incomplete": STATUS_INCOMPLETE,
            "stripped_record": STATUS_STRIPPED,
            "missing": STATUS_INCOMPLETE,
        }
        status = aliases.get(status, status)
        return [entry for entry in self["entries"] if entry["status"] == status]

    def to_dict(self):
        slices = []
        for slice_ in self["slices"]:
            if isinstance(slice_, dict):
                old_slice = slice_.get("old")
                new_slice = slice_.get("new")
                slices.append(
                    {
                        "old": old_slice.to_dict() if old_slice is not None else None,
                        "new": new_slice.to_dict() if new_slice is not None else None,
                    }
                )
            elif isinstance(slice_, tuple):
                slices.append(
                    {"old": slice_[0].to_dict(), "new": slice_[1].to_dict()}
                )
            else:
                slices.append(slice_.to_dict())
        result = {
            "entries": [_plain_entry(entry) for entry in self["entries"]],
            "slices": slices,
            "summary": self.summary,
            "old": [slice_.to_dict() for slice_ in self["old"]],
            "new": [slice_.to_dict() for slice_ in self["new"]],
        }
        for status in _STATUSES:
            result[status] = [
                _plain_entry(entry) for entry in self.by_status(status)
            ]
        return result


def _plain_entry(entry):
    result = {}
    for key, value in entry.items():
        if key in ("old", "new"):
            result[key] = _plain_value(dict(value)) if value is not None else None
        elif key == "changes":
            result[key] = _plain_value(value)
        else:
            result[key] = _plain_value(value)
    return result


def _plain_value(value):
    if isinstance(value, bytes):
        return value.decode("utf-8", "replace")
    if isinstance(value, dict):
        return {key: _plain_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain_value(item) for item in value]
    return value


def _decode_name(raw_name):
    if raw_name is None:
        return None
    try:
        return raw_name.decode("utf-8")
    except UnicodeDecodeError:
        return raw_name.decode("latin-1")


def _int(value):
    return int(value)


def _u32(value):
    return int(value) & 0xFFFFFFFF


def _slice_key(header):
    hdr = header.header
    return (_int(hdr.cputype), _int(hdr.cpusubtype) & 0x00FFFFFF)


def _slice_arch(header):
    hdr = header.header
    arch = CPU_TYPE_NAMES.get(_int(hdr.cputype), str(_int(hdr.cputype)))
    subarch = get_cpu_subtype(_int(hdr.cputype), _int(hdr.cpusubtype))
    return arch, subarch


def _is_64_bit(header):
    return header.MH_MAGIC in (MH_MAGIC_64, MH_CIGAM_64)


def _nlist_class(header):
    if _is_64_bit(header):
        return nlist_64
    return nlist


def _section_names(header):
    sections = []
    for lc, _cmd, data in header.commands:
        if lc.cmd in (LC_SEGMENT, LC_SEGMENT_64) and isinstance(data, list):
            for section in data:
                segname = getattr(section, "segname", b"")
                sectname = getattr(section, "sectname", b"")
                if isinstance(segname, bytes):
                    segname = segname.rstrip(b"\x00").decode("latin-1")
                else:
                    segname = str(segname).rstrip("\x00")
                if isinstance(sectname, bytes):
                    sectname = sectname.rstrip(b"\x00").decode("latin-1")
                else:
                    sectname = str(sectname).rstrip("\x00")
                sections.append((segname, sectname))
    return sections


def _symbol_ranges(header):
    dysymtab = header.getDynamicSymbolTableCommand()
    if dysymtab is None:
        return None
    return {
        "local": (_int(dysymtab.ilocalsym), _int(dysymtab.nlocalsym)),
        "external_defined": (_int(dysymtab.iextdefsym), _int(dysymtab.nextdefsym)),
        "undefined": (_int(dysymtab.iundefsym), _int(dysymtab.nundefsym)),
    }


def _symbol_class(n_type, symbol_index, ranges):
    if n_type & N_STAB:
        return "debug"
    if ranges is not None:
        for name, (start, count) in ranges.items():
            if start <= symbol_index < start + count:
                return name
    if (n_type & N_TYPE) == N_UNDF:
        return "undefined"
    if n_type & N_EXT:
        return "external_defined"
    return "local"


def _read_region(fh, start, size, limit):
    """Read a region without crossing the containing Mach-O slice."""
    if start < 0 or size < 0:
        return b""
    available = max(0, limit - start)
    fh.seek(start)
    return fh.read(min(size, available))


def _file_size(fh):
    current = fh.tell()
    fh.seek(0, os.SEEK_END)
    size = fh.tell()
    fh.seek(current)
    return size


def _build_slice(header, openfile=None):
    if openfile is None:
        openfile = open

    filename = header.parent.filename
    arch, subarch = _slice_arch(header)
    slice_info = SymbolSlice(
        filename=filename,
        slice_index=getattr(header, "slice_index", None),
        offset=_int(header.offset),
        size=_int(header.size),
        arch=arch,
        architecture=arch,
        subarch=subarch,
        cputype=_int(header.header.cputype),
        cpusubtype=_int(header.header.cpusubtype),
        endian=header.endian,
        is_64_bit=_is_64_bit(header),
        header=header,
        observations=[],
        provenance_issues=[],
        provenance_ok=True,
        has_symtab=False,
        declared_symbol_count=0,
        symbol_count=0,
        local_symbol_count=0,
        is_stripped=False,
        strip_reason=None,
    )

    symtab = header.getSymbolTableCommand()
    if symtab is None:
        slice_info["is_stripped"] = True
        slice_info["strip_reason"] = "no LC_SYMTAB command"
        return slice_info

    nsyms = _int(symtab.nsyms)
    slice_info["has_symtab"] = True
    slice_info["declared_symbol_count"] = nsyms
    if nsyms == 0:
        slice_info["is_stripped"] = True
        slice_info["strip_reason"] = "LC_SYMTAB declares zero symbols"
        return slice_info

    ranges = _symbol_ranges(header)
    if ranges is not None:
        slice_info["local_symbol_count"] = ranges["local"][1]

    cls = _nlist_class(header)
    entry_size = cls._size_
    slice_start = _int(header.offset)
    slice_end = slice_start + _int(header.size)

    with openfile(filename, "rb") as fh:
        file_size = _file_size(fh)
        slice_end = min(slice_end, file_size)

        symoff = slice_start + _int(symtab.symoff)
        declared_size = nsyms * entry_size
        raw_symbols = _read_region(fh, symoff, declared_size, slice_end)
        if len(raw_symbols) < declared_size:
            slice_info["provenance_issues"].append(
                "symbol table is truncated: declared %d records, read %d bytes"
                % (nsyms, len(raw_symbols))
            )
        count = len(raw_symbols) // entry_size
        slice_info["symbol_count"] = count

        stroff = slice_start + _int(symtab.stroff)
        strsize = _int(symtab.strsize)
        strtab = _read_region(fh, stroff, strsize, slice_end)
        if len(strtab) < strsize:
            slice_info["provenance_issues"].append(
                "string table is truncated: declared %d bytes, read %d bytes"
                % (strsize, len(strtab))
            )

        sections = _section_names(header)
        for index in range(count):
            record = raw_symbols[index * entry_size : (index + 1) * entry_size]
            nlist_obj = cls.from_str(record, _endian_=header.endian)
            n_un = _u32(nlist_obj.n_un)
            n_type = _int(nlist_obj.n_type)
            n_sect = _int(nlist_obj.n_sect)
            issues = []

            if n_un == 0:
                raw_name = b""
            elif n_un >= len(strtab):
                raw_name = None
                issues.append(
                    "symbol name offset %d is outside the string table" % n_un
                )
            else:
                end = strtab.find(b"\x00", n_un)
                if end < 0:
                    raw_name = None
                    issues.append("symbol name is not NUL terminated")
                else:
                    raw_name = strtab[n_un:end]

            section_name = None
            segment_name = None
            if n_sect == 0:
                pass
            elif n_sect <= len(sections):
                segment_name, section_name = sections[n_sect - 1]
            else:
                issues.append(
                    "section index %d is outside the %d section(s) of this slice"
                    % (n_sect, len(sections))
                )

            symbol_class = _symbol_class(n_type, index, ranges)
            record_offset = symoff + index * entry_size
            name_offset = stroff + n_un if n_un < len(strtab) else None
            observation = SymbolObservation(
                filename=filename,
                name=_decode_name(raw_name),
                raw_name=raw_name,
                slice_index=slice_info["slice_index"],
                slice=slice_info["slice_index"],
                slice_offset=slice_start,
                slice_size=_int(header.size),
                arch=arch,
                architecture=arch,
                subarch=subarch,
                cputype=_int(header.header.cputype),
                cpusubtype=_int(header.header.cpusubtype),
                endian=header.endian,
                is_64_bit=_is_64_bit(header),
                symbol_index=index,
                index=index,
                symbol_class=symbol_class,
                is_debug=symbol_class == "debug",
                is_external=bool(n_type & N_EXT),
                is_undefined=(n_type & N_TYPE) == N_UNDF,
                record_offset=record_offset,
                record_size=entry_size,
                offset=record_offset,
                file_offset=record_offset,
                name_offset=name_offset,
                n_un=n_un,
                n_type=n_type,
                type=n_type,
                n_sect=n_sect,
                sect=n_sect,
                n_desc=_int(nlist_obj.n_desc),
                desc=_int(nlist_obj.n_desc),
                n_value=_int(nlist_obj.n_value),
                value=_int(nlist_obj.n_value),
                section_index=n_sect or None,
                section=section_name,
                section_name=section_name,
                segment=segment_name,
                provenance_ok=not issues,
                provenance_issues=issues,
                location={
                    "slice_offset": slice_start,
                    "record_offset": record_offset,
                    "record_size": entry_size,
                    "name_offset": name_offset,
                    "symbol_index": index,
                },
            )
            slice_info["observations"].append(observation)

    observed_locals = sum(
        1
        for observation in slice_info["observations"]
        if observation["symbol_class"] in ("local", "debug")
    )
    slice_info["local_symbol_count"] = max(
        slice_info["local_symbol_count"], observed_locals
    )
    slice_info["provenance_ok"] = not slice_info["provenance_issues"]
    return slice_info


def _coerce_source(source, openfile=None):
    """Return a list of :class:`SymbolSlice` for a path or Mach-O object."""
    if isinstance(source, SymbolSlice):
        return [source]
    if isinstance(source, SymbolObservation):
        raise TypeError("expected a Mach-O object or path, not a symbol observation")

    if hasattr(source, "observations") and hasattr(source, "arch"):
        return [source]

    if hasattr(source, "commands") and hasattr(source, "header"):
        headers = [source]
    elif hasattr(source, "macho_header"):
        headers = [source.macho_header]
    elif hasattr(source, "headers"):
        headers = list(source.headers)
    elif isinstance(source, (str, bytes)) or hasattr(source, "__fspath__"):
        from macholib.MachO import MachO

        path = source.__fspath__() if hasattr(source, "__fspath__") else source
        headers = MachO(path, allow_unknown_load_commands=True).headers
    else:
        raise TypeError(
            "expected a Mach-O path, MachO, MachOHeader or SymbolTable, got %r"
            % (type(source),)
        )

    result = []
    for index, header in enumerate(headers):
        if getattr(header, "slice_index", None) is None:
            try:
                header.slice_index = index
            except AttributeError:
                pass
        result.append(_build_slice(header, openfile=openfile))
    return result


def read_symbol_slices(source, openfile=None):
    """Read symbol observations for every slice in *source*."""
    return _coerce_source(source, openfile=openfile)


def iter_symbols(source, header=None, openfile=None):
    """Yield :class:`SymbolObservation` objects without changing the file."""
    slices = _coerce_source(source, openfile=openfile)
    if header is not None:
        key = _slice_key(header)
        slices = [slice_ for slice_ in slices if _slice_key(slice_["header"]) == key]
    for slice_ in slices:
        for observation in slice_["observations"]:
            yield observation


def observe_symbols(source, header=None, openfile=None):
    """Return a list of symbol observations for *source*."""
    return list(iter_symbols(source, header=header, openfile=openfile))


get_symbols = observe_symbols
symbol_observations = observe_symbols
observe = observe_symbols


def find_symbols(
    source,
    name=None,
    record_offset=None,
    symbol_index=None,
    slice_index=None,
    slice=None,
    arch=None,
    architecture=None,
    openfile=None,
):
    """Query observations by name, record offset, index, slice or arch."""
    if slice_index is None:
        slice_index = slice
    if arch is None:
        arch = architecture
    matches = []
    for observation in observe_symbols(source, openfile=openfile):
        if name is not None:
            if isinstance(name, bytes):
                if observation["raw_name"] != name:
                    continue
            elif observation["name"] != name:
                continue
        if record_offset is not None and observation["record_offset"] != record_offset:
            continue
        if symbol_index is not None and observation["symbol_index"] != symbol_index:
            continue
        if slice_index is not None and observation["slice_index"] != slice_index:
            continue
        if arch is not None:
            if str(observation["arch"]).lower() != str(arch).lower():
                continue
        matches.append(observation)
    return matches


def lookup_symbol(source, **kwargs):
    """Return the first matching observation, or ``None``."""
    matches = find_symbols(source, **kwargs)
    return matches[0] if matches else None


def symbol_at_offset(source, record_offset, openfile=None):
    """Look a symbol observation up by its ``record_offset``."""
    return lookup_symbol(
        source, record_offset=record_offset, openfile=openfile
    )


def _compare_pair(old_observation, new_observation):
    changes = {}
    for field in _COMPARE_FIELDS:
        old_value = old_observation[field]
        new_value = new_observation[field]
        if old_value != new_value:
            changes[field] = {"old": old_value, "new": new_value}

    if not old_observation["provenance_ok"] or not new_observation["provenance_ok"]:
        return STATUS_INCOMPLETE, changes, "symbol provenance is incomplete"
    if changes:
        return STATUS_CHANGED, changes, "symbol fields differ"
    return STATUS_UNCHANGED, changes, "symbol fields match"


def _result_entry(
    status, reason, old_observation=None, new_observation=None, changes=None
):
    observation = new_observation or old_observation
    old_slice = old_observation["slice_index"] if old_observation is not None else None
    new_slice = new_observation["slice_index"] if new_observation is not None else None
    return {
        "status": status,
        "name": observation["name"],
        "symbol": observation["name"],
        "raw_name": observation["raw_name"],
        "arch": observation["arch"],
        "architecture": observation["arch"],
        "subarch": observation["subarch"],
        "slice_index": old_slice if old_slice is not None else new_slice,
        "slice": old_slice if old_slice is not None else new_slice,
        "old_slice_index": old_slice,
        "new_slice_index": new_slice,
        "old": old_observation,
        "new": new_observation,
        "old_location": (
            old_observation["location"] if old_observation is not None else None
        ),
        "new_location": (
            new_observation["location"] if new_observation is not None else None
        ),
        "old_record_offset": (
            old_observation["record_offset"] if old_observation is not None else None
        ),
        "new_record_offset": (
            new_observation["record_offset"] if new_observation is not None else None
        ),
        "old_name_offset": (
            old_observation["name_offset"] if old_observation is not None else None
        ),
        "new_name_offset": (
            new_observation["name_offset"] if new_observation is not None else None
        ),
        "old_symbol_index": (
            old_observation["symbol_index"] if old_observation is not None else None
        ),
        "new_symbol_index": (
            new_observation["symbol_index"] if new_observation is not None else None
        ),
        "changes": changes or {},
        "reason": reason,
    }


def _new_slice_lost_local_symbols(new_slice):
    local_count = new_slice.get("local_symbol_count", 0)
    symbol_count = new_slice.get("symbol_count", 0)
    return bool(symbol_count) and not local_count


def _compare_slice(old_slice, new_slice):
    entries = []
    old_observations = old_slice["observations"]
    new_observations = new_slice["observations"]

    if not old_slice["has_symtab"] or old_slice["is_stripped"]:
        for observation in new_observations:
            entries.append(
                _result_entry(
                    STATUS_INCOMPLETE,
                    "the original slice has no usable symbol table",
                    new_observation=observation,
                )
            )
        return entries

    if not old_slice.provenance_ok:
        for observation in old_observations:
            entries.append(
                _result_entry(
                    STATUS_INCOMPLETE,
                    "the original slice provenance is incomplete",
                    old_observation=observation,
                )
            )
        for observation in new_observations:
            entries.append(
                _result_entry(
                    STATUS_INCOMPLETE,
                    "the original slice provenance is incomplete",
                    new_observation=observation,
                )
            )
        return entries

    if not new_slice.provenance_ok:
        for observation in old_observations:
            entries.append(
                _result_entry(
                    STATUS_INCOMPLETE,
                    "the other slice provenance is incomplete",
                    old_observation=observation,
                )
            )
        for observation in new_observations:
            entries.append(
                _result_entry(
                    STATUS_INCOMPLETE,
                    "the other slice provenance is incomplete",
                    new_observation=observation,
                )
            )
        return entries

    old_by_name = {}
    for observation in old_observations:
        old_by_name.setdefault(observation["raw_name"], []).append(observation)

    new_by_name = {}
    for observation in new_observations:
        new_by_name.setdefault(observation["raw_name"], []).append(observation)

    names = []
    seen = set()
    for name in list(old_by_name) + list(new_by_name):
        if name not in seen:
            seen.add(name)
            names.append(name)

    for name in names:
        old_items = old_by_name.get(name, [])
        new_items = new_by_name.get(name, [])
        pairs, unmatched_old, unmatched_new = _pair_occurrences(old_items, new_items)
        for old_observation, new_observation in pairs:
            status, changes, reason = _compare_pair(
                old_observation, new_observation
            )
            entries.append(
                _result_entry(
                    status,
                    reason,
                    old_observation=old_observation,
                    new_observation=new_observation,
                    changes=changes,
                )
            )

        for observation in unmatched_old:
            if not observation["provenance_ok"]:
                status = STATUS_INCOMPLETE
                reason = "the original symbol provenance is incomplete"
            elif new_slice["is_stripped"] or (
                observation["symbol_class"] in ("local", "debug")
                and _new_slice_lost_local_symbols(new_slice)
            ):
                status = STATUS_STRIPPED
                reason = "the release slice has no usable record for this symbol"
            else:
                status = STATUS_REMOVED
                reason = "symbol is absent from the other slice"
            entries.append(
                _result_entry(status, reason, old_observation=observation)
            )

        for observation in unmatched_new:
            if observation["provenance_ok"]:
                entries.append(
                    _result_entry(
                        STATUS_ADDED,
                        "symbol is absent from the original slice",
                        new_observation=observation,
                    )
                )
            else:
                entries.append(
                    _result_entry(
                        STATUS_INCOMPLETE,
                        "the other symbol provenance is incomplete",
                        new_observation=observation,
                    )
                )

    return entries


def _pair_occurrences(old_items, new_items):
    """Pair same-named records without letting one occurrence stand in for another."""
    unmatched_old = list(old_items)
    unmatched_new = list(new_items)
    pairs = []

    for new_observation in list(unmatched_new):
        for old_observation in unmatched_old:
            if (
                old_observation["n_type"] == new_observation["n_type"]
                and old_observation["n_sect"] == new_observation["n_sect"]
                and old_observation["symbol_class"]
                == new_observation["symbol_class"]
            ):
                pairs.append((old_observation, new_observation))
                unmatched_old.remove(old_observation)
                unmatched_new.remove(new_observation)
                break

    while unmatched_old and unmatched_new:
        pairs.append((unmatched_old.pop(0), unmatched_new.pop(0)))
    return pairs, unmatched_old, unmatched_new


def _slices_by_key(slices):
    result = {}
    for slice_ in slices:
        result.setdefault(_slice_key(slice_["header"]), []).append(slice_)
    return result


def _slice_summary(slice_):
    return {
        "slice_index": slice_.get("slice_index"),
        "offset": slice_.get("offset"),
        "size": slice_.get("size"),
        "arch": slice_.get("arch"),
        "subarch": slice_.get("subarch"),
        "has_symtab": slice_.get("has_symtab"),
        "is_stripped": slice_.get("is_stripped"),
        "symbol_count": slice_.get("symbol_count"),
        "declared_symbol_count": slice_.get("declared_symbol_count"),
        "provenance_issues": list(slice_.get("provenance_issues", ())),
        "provenance_ok": not slice_.get("provenance_issues"),
    }


def compare_symbols(old, new, openfile=None):
    """Compare symbol observations between two Mach-O files or headers.

    Slices are matched by CPU type/subtype.  A symbol in one slice is never
    used as evidence for a same-named symbol in a different slice.
    """
    old_slices = _coerce_source(old, openfile=openfile)
    new_slices = _coerce_source(new, openfile=openfile)
    old_by_key = _slices_by_key(old_slices)
    new_by_key = _slices_by_key(new_slices)

    entries = []
    slice_pairs = []
    keys = []
    seen = set()
    for key in list(old_by_key) + list(new_by_key):
        if key not in seen:
            seen.add(key)
            keys.append(key)

    for key in keys:
        old_group = old_by_key.get(key, [])
        new_group = new_by_key.get(key, [])
        for index in range(min(len(old_group), len(new_group))):
            old_slice = old_group[index]
            new_slice = new_group[index]
            slice_pairs.append({"old": old_slice, "new": new_slice})
            entries.extend(_compare_slice(old_slice, new_slice))

        for old_slice in old_group[len(new_group) :]:  # noqa: E203
            slice_pairs.append({"old": old_slice, "new": None})
            for observation in old_slice["observations"]:
                entries.append(
                    _result_entry(
                        STATUS_INCOMPLETE,
                        "no corresponding slice in the other artifact",
                        old_observation=observation,
                    )
                )

        for new_slice in new_group[len(old_group) :]:  # noqa: E203
            slice_pairs.append({"old": None, "new": new_slice})
            for observation in new_slice["observations"]:
                entries.append(
                    _result_entry(
                        STATUS_INCOMPLETE,
                        "no corresponding slice in the original artifact",
                        new_observation=observation,
                    )
                )

    return SymbolComparison(
        entries=entries, slices=slice_pairs, old=old_slices, new=new_slices
    )


def compare_symbol_observations(old, new, openfile=None):
    """Alias for :func:`compare_symbols`."""
    return compare_symbols(old, new, openfile=openfile)


def diff_symbols(old, new, openfile=None):
    """Alias for :func:`compare_symbols`."""
    return compare_symbols(old, new, openfile=openfile)


symbol_diff = compare_symbols
compare = compare_symbols
SymbolDiff = SymbolComparison


def format_comparison(comparison):
    """Format a comparison as stable, line-oriented text."""
    lines = []
    for entry in comparison:
        old_location = entry.get("old_location") or {}
        new_location = entry.get("new_location") or {}
        old_record = old_location.get("record_offset")
        new_record = new_location.get("record_offset")
        lines.append(
            "%s\t%s\t%s\t%s\told=%s\tnew=%s"
            % (
                entry["status"],
                entry.get("arch"),
                entry.get("name"),
                entry.get("reason"),
                "-" if old_record is None else old_record,
                "-" if new_record is None else new_record,
            )
        )
    return "\n".join(lines)
