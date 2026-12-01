"""Compatibility aliases for :mod:`elftools.elf.builddiff`."""

from .builddiff import (
    SCHEMA,
    collect_elf_evidence,
    collect_evidence,
    compare_builds,
    compare_elf_evidence,
    compare_elf_files,
    diff_elf_files,
    format_text_report,
    main,
)

diff_files = compare_elf_files
compare = compare_elf_files

__all__ = [
    'SCHEMA',
    'collect_elf_evidence',
    'collect_evidence',
    'compare_elf_evidence',
    'compare_elf_files',
    'compare_builds',
    'diff_elf_files',
    'diff_files',
    'compare',
    'format_text_report',
    'main',
]
