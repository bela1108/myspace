"""Aggregate ELF symbol and debug-address evidence for build review.

The comparison in this module deliberately ignores absolute symbol placement.
Two builds can be laid out differently by the linker and still have the same
symbol ranges.  A symbol is reported as changed only when both builds expose
range evidence for it and the normalized ranges differ.

Observation sources are kept separate:

* static and dynamic symbol tables (aggregated by name);
* debug ranges attached to named DWARF DIEs; and
* ``.debug_aranges`` entries, used when a DIE or symbol size is unavailable.

This makes partial stripping visible instead of turning every stripped symbol
into a false change.  Symbols that occur in only one build are reported under
``missing``; symbols that occur in both but lack a common range observation are
reported under ``insufficient``.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from elftools.common.exceptions import DWARFError, ELFError
from elftools.dwarf.descriptions import describe_form_class
from elftools.dwarf.ranges import BaseAddressEntry
from elftools.elf.dynamic import DynamicSection
from elftools.elf.elffile import ELFFile
from elftools.elf.sections import NoteSection, SymbolTableSection


SCHEMA = 'elf-build-review/v1'
_SYMBOL_TABLE_TYPES = frozenset(('SHT_SYMTAB', 'SHT_DYNSYM'))
_SKIP_SYMBOL_TYPES = frozenset(('STT_SECTION', 'STT_FILE'))
_RANGE_DIE_TAGS = frozenset((
    'DW_TAG_subprogram',
    'DW_TAG_entry_point',
    'DW_TAG_variable',
))
_NAME_ATTRIBUTES = (
    'DW_AT_linkage_name',
    'DW_AT_MIPS_linkage_name',
    'DW_AT_name',
)

Interval = tuple[int, int]


def _short(value: str | None, length: int = 12) -> str | None:
    """Return a stable, compact form of a hexadecimal digest."""
    if value is None:
        return None
    return value[:length]


def _sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, 'rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def _as_text(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, bytes):
        return value.decode('utf-8', errors='replace')
    return str(value)


def _canonical_intervals(intervals: Iterable[Sequence[int]]) -> list[Interval]:
    """Sort, drop empty ranges, and merge overlapping/adjacent intervals."""
    normalized = sorted(
        (int(interval[0]), int(interval[1]))
        for interval in intervals
        if int(interval[1]) > int(interval[0])
    )
    merged: list[list[int]] = []
    for begin, end in normalized:
        if not merged or begin > merged[-1][1]:
            merged.append([begin, end])
        elif end > merged[-1][1]:
            merged[-1][1] = end
    return [(begin, end) for begin, end in merged]


def _normalized_fingerprint(intervals: Iterable[Sequence[int]]) -> tuple[Interval, ...] | None:
    canonical = _canonical_intervals(intervals)
    if not canonical:
        return None
    base = canonical[0][0]
    return tuple((begin - base, end - base) for begin, end in canonical)


def _symbol_size_intervals(record: Mapping[str, Any]) -> list[Interval]:
    size = int(record.get('size') or 0)
    if size <= 0:
        return []
    value = int(record.get('value') or 0)
    return [(value, value + size)]


def _build_identity(path: str, elf: ELFFile, sha256: str) -> dict[str, Any]:
    build_id = None
    for section in elf.iter_sections():
        if not isinstance(section, NoteSection):
            continue
        try:
            for note in section.iter_notes():
                if note.get('n_type') != 'NT_GNU_BUILD_ID':
                    continue
                description = note.get('n_desc')
                if isinstance(description, bytes):
                    build_id = bytes(description).hex()
                elif description is not None:
                    build_id = str(description)
                break
        except ELFError:
            continue

    soname = None
    for section in elf.iter_sections():
        if not isinstance(section, DynamicSection):
            continue
        try:
            for tag in section.iter_tags('DT_SONAME'):
                soname = _as_text(getattr(tag, 'soname', None))
                if soname:
                    break
        except ELFError:
            continue

    return {
        'path': path,
        'size': os.path.getsize(path),
        'sha256': _short(sha256),
        'build_id': _short(build_id, 16),
        'elf_class': elf.elfclass,
        'little_endian': elf.little_endian,
        'type': str(elf['e_type']),
        'machine': str(elf['e_machine']),
        'soname': soname,
    }


def _symbol_record(table_name: str, symbol: Any) -> dict[str, Any] | None:
    name = symbol.name
    shndx = symbol['st_shndx']
    if not name or shndx == 'SHN_UNDEF' or (isinstance(shndx, int) and shndx == 0):
        return None
    symbol_type = symbol['st_info']['type']
    if symbol_type in _SKIP_SYMBOL_TYPES:
        return None

    if not isinstance(shndx, int):
        shndx = str(shndx)
    return {
        'name': name,
        'value': int(symbol['st_value']),
        'size': int(symbol['st_size']),
        'type': symbol_type,
        'bind': symbol['st_info']['bind'],
        'visibility': str(symbol['st_other']['visibility']),
        'shndx': shndx,
        'tables': [table_name],
        'aliases': [],
    }


def _symbol_quality(record: Mapping[str, Any]) -> tuple[int, int, int]:
    return (
        int(int(record['size']) > 0),
        int(record['type'] in ('STT_FUNC', 'STT_GNU_IFUNC')),
        int(bool(record['tables'])),
    )


def _merge_symbol(aggregated: dict[str, dict[str, Any]],
                  record: dict[str, Any]) -> None:
    name = record['name']
    current = aggregated.get(name)
    if current is None:
        aggregated[name] = record
        return

    tables = sorted(set(current['tables']) | set(record['tables']))
    if record['value'] == current['value']:
        current['size'] = max(current['size'], record['size'])
        current['tables'] = tables
        return

    if _symbol_quality(record) > _symbol_quality(current):
        record['tables'] = tables
        aggregated[name] = record
    else:
        current['tables'] = tables


def _collect_symbols(elf: ELFFile) -> tuple[dict[str, dict[str, Any]], list[str]]:
    aggregated: dict[str, dict[str, Any]] = {}
    table_names: list[str] = []
    for section in elf.iter_sections():
        if not isinstance(section, SymbolTableSection):
            continue
        if section['sh_type'] not in _SYMBOL_TABLE_TYPES:
            continue
        table_names.append(section.name)
        for symbol in section.iter_symbols():
            record = _symbol_record(section.name, symbol)
            if record is not None:
                _merge_symbol(aggregated, record)
    return aggregated, sorted(set(table_names))


def _die_names(die: Any, seen: set[int] | None = None) -> list[str]:
    """Return names for a DIE, following specification/origin links if needed."""
    if seen is None:
        seen = set()
    if die.offset in seen:
        return []
    seen.add(die.offset)

    names: list[str] = []
    for attribute_name in _NAME_ATTRIBUTES:
        attribute = die.attributes.get(attribute_name)
        if attribute is None:
            continue
        name = _as_text(attribute.value)
        if name and name not in names:
            names.append(name)

    if names:
        return names

    for attribute_name in ('DW_AT_abstract_origin', 'DW_AT_specification'):
        if attribute_name not in die.attributes:
            continue
        try:
            referenced = die.get_DIE_from_attribute(attribute_name)
        except (ELFError, KeyError, AttributeError):
            continue
        names.extend(_die_names(referenced, seen))
    return names


def _resolve_range_list(range_list: Any, cu_base: int | None) -> list[Interval]:
    intervals: list[Interval] = []
    base = cu_base
    for entry in range_list:
        if isinstance(entry, BaseAddressEntry):
            base = int(entry.base_address)
        elif entry.is_absolute:
            intervals.append((int(entry.begin_offset), int(entry.end_offset)))
        elif base is not None:
            intervals.append((base + int(entry.begin_offset),
                              base + int(entry.end_offset)))
    return _canonical_intervals(intervals)


def _die_intervals(die: Any, range_lists: Any, cu: Any,
                   cu_base: int | None) -> list[Interval]:
    ranges_attribute = die.attributes.get('DW_AT_ranges')
    if ranges_attribute is not None and range_lists is not None:
        try:
            range_list = range_lists.get_range_list_at_offset(
                ranges_attribute.value, cu)
            intervals = _resolve_range_list(range_list, cu_base)
            if intervals:
                return intervals
        except (ELFError, DWARFError, ValueError, KeyError):
            pass

    low_pc = die.attributes.get('DW_AT_low_pc')
    high_pc = die.attributes.get('DW_AT_high_pc')
    if low_pc is None or high_pc is None:
        return []

    begin = int(low_pc.value)
    form_class = describe_form_class(high_pc.form)
    if form_class == 'constant':
        end = begin + int(high_pc.value)
    else:
        end = int(high_pc.value)
    return _canonical_intervals([(begin, end)])


def _collect_debug(elf: ELFFile) -> dict[str, Any]:
    result: dict[str, Any] = {
        'available': False,
        'aranges': [],
        'by_name': {},
        'by_start': {},
        'groups': [],
        'range_dies': 0,
    }
    try:
        dwarf = elf.get_dwarf_info()
    except (ELFError, DWARFError, ValueError, KeyError):
        return result

    result['available'] = True
    try:
        aranges = dwarf.get_aranges()
        if aranges is not None:
            result['aranges'] = [
                (int(entry.begin_addr), int(entry.begin_addr + entry.length))
                for entry in aranges.entries
            ]
    except (ELFError, DWARFError, ValueError, KeyError):
        pass

    try:
        range_lists = dwarf.range_lists()
    except (ELFError, DWARFError, ValueError, KeyError):
        range_lists = None

    by_name: dict[str, list[Interval]] = defaultdict(list)
    by_start: dict[int, list[Interval]] = defaultdict(list)
    groups: list[dict[str, Any]] = []

    try:
        for cu in dwarf.iter_CUs():
            top_die = cu.get_top_DIE()
            top_low_pc = top_die.attributes.get('DW_AT_low_pc')
            cu_base = int(top_low_pc.value) if top_low_pc is not None else None
            for die in cu.iter_DIEs():
                if die.tag not in _RANGE_DIE_TAGS:
                    continue
                intervals = _die_intervals(die, range_lists, cu, cu_base)
                if not intervals:
                    continue

                names = _die_names(die)
                result['range_dies'] += 1
                if names:
                    groups.append({'names': names, 'ranges': intervals})
                    for name in names:
                        by_name[name].extend(intervals)
                by_start[min(begin for begin, _ in intervals)].extend(intervals)
    except (ELFError, DWARFError, ValueError, KeyError):
        pass

    result['by_name'] = {
        name: _canonical_intervals(intervals)
        for name, intervals in by_name.items()
    }
    result['by_start'] = {
        start: _canonical_intervals(intervals)
        for start, intervals in by_start.items()
    }
    result['groups'] = groups
    return result


def _attach_range_evidence(symbols: dict[str, dict[str, Any]],
                           debug: Mapping[str, Any]) -> None:
    aranges = debug['aranges']
    for record in symbols.values():
        intervals = debug['by_name'].get(record['name'])
        if not intervals:
            intervals = debug['by_start'].get(record['value'])
        record['debug_ranges'] = list(intervals or [])
        record['aranges'] = [
            (begin, end) for begin, end in aranges
            if begin == record['value']
        ]
        record['range'] = []
        record['range_source'] = None
        _set_best_observation(record)

    # DWARF can name functions that are absent from both symbol tables after a
    # partial strip.  Keep those observations instead of treating them as
    # unavailable symbols.
    for group in debug['groups']:
        names = group['names']
        if any(name in symbols and not symbols[name].get('debug_only')
               for name in names):
            continue
        existing = next((symbols[name] for name in names
                         if name in symbols and symbols[name].get('debug_only')),
                        None)
        if existing is not None:
            existing['debug_ranges'] = _canonical_intervals(
                list(existing['debug_ranges']) + group['ranges'])
            existing['aliases'] = sorted(set(existing['aliases']) | set(names))
            existing['value'] = min(begin for begin, _ in existing['debug_ranges'])
            _set_best_observation(existing)
            continue

        preferred = names[0]
        intervals = _canonical_intervals(group['ranges'])
        record = {
            'name': preferred,
            'value': min(begin for begin, _ in intervals),
            'size': 0,
            'type': 'DWARF',
            'bind': None,
            'visibility': None,
            'shndx': None,
            'tables': [],
            'aliases': names[1:],
            'debug_only': True,
            'debug_ranges': intervals,
            'aranges': [],
            'range': [],
            'range_source': None,
        }
        symbols[preferred] = record
        _set_best_observation(record)


def _set_best_observation(record: dict[str, Any]) -> None:
    """Expose the strongest single-source range on the evidence record."""
    if record.get('debug_ranges'):
        record['range'] = list(record['debug_ranges'])
        record['range_source'] = 'debug_ranges'
    elif record.get('size'):
        record['range'] = _symbol_size_intervals(record)
        record['range_source'] = 'symbol_size'
    elif record.get('aranges'):
        record['range'] = list(record['aranges'])
        record['range_source'] = 'debug_aranges'
    else:
        record['range'] = []
        record['range_source'] = None


def collect_elf_evidence(path: str | os.PathLike[str]) -> dict[str, Any]:
    """Collect symbol, DWARF range, and build-identity evidence from one ELF."""
    filename = os.fspath(path)
    digest = _sha256(filename)
    with open(filename, 'rb') as stream:
        elf = ELFFile(stream)
        symbols, table_names = _collect_symbols(elf)
        debug = _collect_debug(elf)
        _attach_range_evidence(symbols, debug)
        identity = _build_identity(filename, elf, digest)

    has_symtab = '.symtab' in table_names
    has_dynsym = '.dynsym' in table_names
    observations = {
        'symbol_tables': table_names,
        'defined_symbols': len(symbols),
        'debug_info': bool(debug['available']),
        'debug_aranges': bool(debug['aranges']),
        'debug_range_dies': int(debug['range_dies']),
        'symbols_stripped': not bool(table_names),
        'partial_strip': (not has_symtab and bool(has_dynsym or debug['available'])),
        'debug_stripped': bool(table_names) and not bool(debug['available']),
    }
    return {
        'identity': identity,
        'observations': observations,
        'symbols': symbols,
    }


def _result_observation(record: Mapping[str, Any], intervals: Sequence[Interval],
                        source: str | None,
                        normalized: tuple[Interval, ...] | None) -> dict[str, Any]:
    return {
        'address': int(record.get('value') or 0),
        'size': int(record.get('size') or 0),
        'tables': list(record.get('tables') or []),
        'type': record.get('type'),
        'aliases': list(record.get('aliases') or []),
        'source': source,
        'ranges': [[int(begin), int(end)] for begin, end in intervals],
        'normalized': (
            [[int(begin), int(end)] for begin, end in normalized]
            if normalized is not None else []
        ),
    }


def _select_common_ranges(left: Mapping[str, Any],
                          right: Mapping[str, Any]) -> tuple[str, list[Interval],
                                                           list[Interval],
                                                           tuple[Interval, ...] | None,
                                                           tuple[Interval, ...] | None] | None:
    """Select a source that both observations provide.

    Only like-for-like observations are compared.  If one build has DWARF
    ranges and the other has only symbol sizes, the sizes are compared rather
    than turning the missing debug data into a range change.
    """
    candidates = (
        ('debug_ranges', left.get('debug_ranges'), right.get('debug_ranges')),
        ('symbol_size', _symbol_size_intervals(left),
         _symbol_size_intervals(right)),
        ('debug_aranges', left.get('aranges'), right.get('aranges')),
    )
    for source, left_intervals, right_intervals in candidates:
        left_canonical = _canonical_intervals(left_intervals or [])
        right_canonical = _canonical_intervals(right_intervals or [])
        if not left_canonical or not right_canonical:
            continue
        left_normalized = _normalized_fingerprint(left_canonical)
        right_normalized = _normalized_fingerprint(right_canonical)
        return (source, left_canonical, right_canonical,
                left_normalized, right_normalized)
    return None


def _compare_symbol(name: str, left: Mapping[str, Any],
                    right: Mapping[str, Any]) -> dict[str, Any]:
    selected = _select_common_ranges(left, right)
    if selected is None:
        return {
            'name': name,
            'status': 'insufficient',
            'left': _result_observation(left, [], None, None),
            'right': _result_observation(right, [], None, None),
            'reason': 'no common range observation',
        }

    source, left_ranges, right_ranges, left_normalized, right_normalized = selected
    status = 'unchanged' if left_normalized == right_normalized else 'changed'
    return {
        'name': name,
        'status': status,
        'left': _result_observation(left, left_ranges, source, left_normalized),
        'right': _result_observation(right, right_ranges, source, right_normalized),
    }


def _missing_entry(name: str, present_in: str, record: Mapping[str, Any],
                   absent_observations: Mapping[str, Any]) -> dict[str, Any]:
    observation = _result_observation(record, [], None, None)
    stripped = (absent_observations.get('partial_strip') or
                absent_observations.get('symbols_stripped'))
    return {
        'name': name,
        'status': 'missing',
        'present_in': present_in,
        'absent_in': 'right' if present_in == 'left' else 'left',
        'reason': ('absent_after_symbol_strip' if stripped
                   else 'absent_from_build'),
        'observation': observation,
        'absent_observations': dict(absent_observations),
    }


def compare_elf_evidence(left: Mapping[str, Any], right: Mapping[str, Any],
                         include_unchanged: bool = False) -> dict[str, Any]:
    """Compare two evidence dictionaries returned by collect_elf_evidence."""
    left_symbols = left.get('symbols')
    right_symbols = right.get('symbols')
    if not isinstance(left_symbols, Mapping) or not isinstance(right_symbols, Mapping):
        raise ValueError('evidence must contain a symbols mapping')

    changed: list[dict[str, Any]] = []
    missing: list[dict[str, Any]] = []
    insufficient: list[dict[str, Any]] = []
    unchanged: list[dict[str, Any]] = []

    all_names = sorted(set(left_symbols) | set(right_symbols))
    for name in all_names:
        left_record = left_symbols.get(name)
        right_record = right_symbols.get(name)
        if left_record is None:
            missing.append(_missing_entry(
                name, 'right', right_record, left.get('observations', {})))
            continue
        if right_record is None:
            missing.append(_missing_entry(
                name, 'left', left_record, right.get('observations', {})))
            continue

        entry = _compare_symbol(name, left_record, right_record)
        if entry['status'] == 'changed':
            changed.append(entry)
        elif entry['status'] == 'insufficient':
            insufficient.append(entry)
        elif include_unchanged:
            unchanged.append(entry)

    summary = {
        'symbols': len(all_names),
        'present_in_both': len(all_names) - len(missing),
        'changed': len(changed),
        'missing': len(missing),
        'insufficient': len(insufficient),
        'unchanged': summary_unchanged_count(
            left_symbols, right_symbols, changed, insufficient),
    }
    return {
        'schema': SCHEMA,
        'left': left,
        'right': right,
        'summary': summary,
        'changed': changed,
        'missing': missing,
        'insufficient': insufficient,
        'unchanged': unchanged,
    }


def summary_unchanged_count(left_symbols: Mapping[str, Any],
                            right_symbols: Mapping[str, Any],
                            changed: Sequence[Mapping[str, Any]],
                            insufficient: Sequence[Mapping[str, Any]]) -> int:
    """Count symbols present in both whose ranges compare equal."""
    both = len(set(left_symbols) & set(right_symbols))
    return both - len(changed) - len(insufficient)


def compare_elf_files(left_path: str | os.PathLike[str],
                      right_path: str | os.PathLike[str],
                      include_unchanged: bool = False) -> dict[str, Any]:
    """Collect evidence for two ELF files and return a review report."""
    left = collect_elf_evidence(left_path)
    right = collect_elf_evidence(right_path)
    return compare_elf_evidence(left, right, include_unchanged=include_unchanged)


def _format_ranges(ranges: Sequence[Sequence[int]]) -> str:
    if not ranges:
        return '-'
    return ','.join(f'[{int(begin):#x},{int(end):#x})' for begin, end in ranges)


def _identity_line(label: str, evidence: Mapping[str, Any]) -> str:
    identity = evidence.get('identity', {})
    observations = evidence.get('observations', {})
    tables = ','.join(observations.get('symbol_tables') or []) or '-'
    return (
        f'{label:>5}: {identity.get("path", "?")} '
        f'[sha256:{identity.get("sha256") or "-"} '
        f'build-id:{identity.get("build_id") or "-"} '
        f'{identity.get("type") or "?"}/{identity.get("machine") or "?"} '
        f'symbols:{tables}]'
    )


def format_text_report(report: Mapping[str, Any]) -> str:
    lines = [
        'ELF build review',
        _identity_line('left', report['left']),
        _identity_line('right', report['right']),
        '',
    ]
    summary = report['summary']
    lines.append(
        'symbols {symbols} | changed {changed} | missing {missing} | '
        'insufficient {insufficient} | unchanged {unchanged}'.format(**summary))

    for status in ('changed', 'missing', 'insufficient', 'unchanged'):
        entries = report.get(status) or []
        if not entries:
            continue
        lines.extend(('', f'{status.upper()} ({len(entries)})'))
        for entry in entries:
            if status == 'missing':
                observation = entry['observation']
                lines.append(
                    f'  {entry["name"]}  present in {entry["present_in"]}  '
                    f'{entry["reason"]}  '
                    f'[{_format_ranges(observation["ranges"])}]')
            else:
                left = entry['left']
                right = entry['right']
                source = left.get('source') or right.get('source') or '-'
                lines.append(
                    f'  {entry["name"]}  {_format_ranges(left["ranges"])}  '
                    f'-> {_format_ranges(right["ranges"])}  ({source})')
    return '\n'.join(lines)


def _fail_requested(report: Mapping[str, Any], fail_on: str) -> bool:
    summary = report['summary']
    if fail_on == 'any':
        return bool(summary['changed'] or summary['missing'] or summary['insufficient'])
    return bool(summary.get(fail_on, 0))


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description='Compare symbol ranges between two ELF builds.')
    parser.add_argument('left', help='baseline ELF file')
    parser.add_argument('right', help='candidate ELF file')
    parser.add_argument('--json', action='store_true',
                        help='emit the review report as JSON')
    parser.add_argument('--include-unchanged', action='store_true',
                        help='include unchanged symbols in the report')
    parser.add_argument('--output', metavar='PATH',
                        help='write the report to a file instead of stdout')
    parser.add_argument('--fail-on', choices=('changed', 'missing', 'insufficient', 'any'),
                        help='return exit status 1 when the selected category is present')
    args = parser.parse_args(argv)

    try:
        report = compare_elf_files(
            args.left, args.right, include_unchanged=args.include_unchanged)
    except (OSError, ELFError) as error:
        print(f'error: {error}', file=sys.stderr)
        return 2

    output = json.dumps(report, indent=2) if args.json else format_text_report(report)
    if args.output:
        with open(args.output, 'w', encoding='utf-8') as stream:
            stream.write(output + '\n')
    else:
        print(output)

    if args.fail_on and _fail_requested(report, args.fail_on):
        return 1
    return 0


# Concise aliases for callers that prefer a diff-oriented name.
collect_evidence = collect_elf_evidence
compare_builds = compare_elf_files
diff_elf_files = compare_elf_files


__all__ = [
    'SCHEMA',
    'collect_elf_evidence',
    'collect_evidence',
    'compare_elf_evidence',
    'compare_elf_files',
    'compare_builds',
    'diff_elf_files',
    'format_text_report',
    'main',
]


if __name__ == '__main__':
    sys.exit(main())
