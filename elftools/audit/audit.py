from __future__ import annotations

import io
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO

from ..common.exceptions import ELFError
from ..common.exceptions import DWARFError
from ..dwarf.die import DIE
from ..elf.elffile import ELFFile
from .archive import ArchiveMember, iter_archive_members
from .registry import Registry, RegistryEntry, load_registry


REFERENCE_ATTRIBUTE = "DW_AT_abstract_origin"
INLINED_SUBROUTINE_TAG = "DW_TAG_inlined_subroutine"


@dataclass(frozen=True)
class SourceIdentity:
    name: str
    compilation_directory: str = ""
    die_offset: int = 0
    compile_unit_offset: int = 0

    @property
    def has_identity(self) -> bool:
        return bool(self.name)

    def matches_registry(self, identity: str) -> bool:
        return identity == self.name or identity == self.compilation_path

    @property
    def compilation_path(self) -> str:
        if not self.compilation_directory:
            return self.name
        if self.name.startswith("/"):
            return self.name
        return f"{self.compilation_directory}/{self.name}"


@dataclass(frozen=True)
class ReferencePath:
    member_occurrence: int
    member_name: str
    member_offset: int
    reference_name: str
    reference_die_offset: int
    reference_form: str
    reference_value: int
    origin_compile_unit_offset: int
    origin_die_offset: int
    target_compile_unit_offset: int | None
    target_die_offset: int | None
    target_identity: SourceIdentity | None
    role: str | None
    parseable_elf: bool
    allowed: bool
    certified: bool
    reasons: tuple[str, ...] = field(default_factory=tuple)


def certified_paths(paths: list[ReferencePath]) -> list[ReferencePath]:
    return [path for path in paths if path.certified]


def _die_name(die: DIE) -> str:
    attribute = die.attributes.get("DW_AT_name")
    if attribute is None:
        return f"<unnamed DIE @0x{die.offset:x}>"
    value = attribute.value
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return str(value)


def _source_identity(die: DIE) -> SourceIdentity:
    top_die = die.cu.get_top_DIE()
    name_attribute = top_die.attributes.get("DW_AT_name")
    directory_attribute = top_die.attributes.get("DW_AT_comp_dir")

    name = (
        name_attribute.value.decode("utf-8", errors="replace")
        if isinstance(name_attribute.value, bytes)
        else str(name_attribute.value)
    ) if name_attribute else ""
    directory = (
        directory_attribute.value.decode("utf-8", errors="replace")
        if isinstance(directory_attribute.value, bytes)
        else str(directory_attribute.value)
    ) if directory_attribute else ""

    return SourceIdentity(
        name=name,
        compilation_directory=directory,
        die_offset=die.offset,
        compile_unit_offset=die.cu.cu_offset,
    )


def _registry_decision(
    entry: RegistryEntry | None,
    reference_name: str,
    identity: SourceIdentity,
) -> tuple[str | None, bool, tuple[str, ...]]:
    if entry is None:
        return None, False, ("debug artifact is not registered",)

    reasons: list[str] = []
    if entry.role == "replacement" and not entry.permits(reference_name):
        reasons.append("replacement artifact may not provide this reference")

    if not identity.has_identity:
        reasons.append("debug artifact lacks source identity material")
    elif entry.source_identity is None:
        reasons.append("registry entry lacks source identity material")
    elif not identity.matches_registry(entry.source_identity):
        reasons.append("resolved source identity does not match registry")

    return entry.role, not reasons, tuple(reasons)


def _audit_member(
    archive_path: str,
    member: ArchiveMember,
    registry: Registry,
) -> list[ReferencePath]:
    stream = io.BytesIO(member.data)
    try:
        elf = ELFFile(stream)
    except ELFError:
        entry = registry.get(archive_path, member.name, member.occurrence)
        return [ReferencePath(
            member_occurrence=member.occurrence,
            member_name=member.name,
            member_offset=member.offset,
            reference_name="<non-ELF archive member>",
            reference_die_offset=0,
            reference_form="",
            reference_value=0,
            origin_compile_unit_offset=0,
            origin_die_offset=0,
            target_compile_unit_offset=None,
            target_die_offset=None,
            target_identity=None,
            role=entry.role if entry else None,
            parseable_elf=False,
            allowed=False,
            certified=False,
            reasons=(
                *(("debug artifact is not registered",) if entry is None else ()),
                "archive member is not a parseable ELF file",
            ),
        )]

    if not elf.has_dwarf_info():
        entry = registry.get(archive_path, member.name, member.occurrence)
        return [ReferencePath(
            member_occurrence=member.occurrence,
            member_name=member.name,
            member_offset=member.offset,
            reference_name="<member without DWARF info>",
            reference_die_offset=0,
            reference_form="",
            reference_value=0,
            origin_compile_unit_offset=0,
            origin_die_offset=0,
            target_compile_unit_offset=None,
            target_die_offset=None,
            target_identity=None,
            role=entry.role if entry else None,
            parseable_elf=True,
            allowed=False,
            certified=False,
            reasons=(
                *(("debug artifact is not registered",) if entry is None else ()),
                "archive member has no DWARF information",
            ),
        )]

    dwarf_info = elf.get_dwarf_info(follow_links=False)
    entry = registry.get(archive_path, member.name, member.occurrence)
    paths: list[ReferencePath] = []

    def _registration_reasons() -> tuple[str, ...]:
        if entry is None:
            return ("debug artifact is not registered",)
        return ()

    for compile_unit in dwarf_info.iter_CUs():
        for die in compile_unit.iter_DIEs():
            if die.tag != INLINED_SUBROUTINE_TAG:
                continue
            attribute = die.attributes.get(REFERENCE_ATTRIBUTE)
            if attribute is None:
                continue

            try:
                target = die.get_DIE_from_attribute(REFERENCE_ATTRIBUTE)
            except (DWARFError, KeyError, ValueError) as error:
                paths.append(ReferencePath(
                    member_occurrence=member.occurrence,
                    member_name=member.name,
                    member_offset=member.offset,
                    reference_name=f"<unresolved DIE @0x{attribute.raw_value:x}>",
                    reference_die_offset=die.offset,
                    reference_form=attribute.form,
                    reference_value=attribute.raw_value,
                    origin_compile_unit_offset=compile_unit.cu_offset,
                    origin_die_offset=die.offset,
                    target_compile_unit_offset=None,
                    target_die_offset=None,
                    target_identity=None,
                    role=entry.role if entry else None,
                    parseable_elf=True,
                    allowed=False,
                    certified=False,
                    reasons=(
                        *_registration_reasons(),
                        f"unresolvable cross-unit reference: {error}",
                    ),
                ))
                continue

            identity = _source_identity(target)
            role, allowed, reasons = _registry_decision(
                entry, _die_name(target), identity)

            paths.append(ReferencePath(
                member_occurrence=member.occurrence,
                member_name=member.name,
                member_offset=member.offset,
                reference_name=_die_name(target),
                reference_die_offset=die.offset,
                reference_form=attribute.form,
                reference_value=attribute.raw_value,
                origin_compile_unit_offset=compile_unit.cu_offset,
                origin_die_offset=die.offset,
                target_compile_unit_offset=target.cu.cu_offset,
                target_die_offset=target.offset,
                target_identity=identity,
                role=role,
                parseable_elf=True,
                allowed=allowed,
                certified=allowed,
                reasons=reasons,
            ))

    return paths


def audit_archive(
    archive: str | Path | IO[bytes],
    registry: str | Path | Registry,
) -> list[ReferencePath]:
    if isinstance(registry, Registry):
        loaded_registry = registry
    else:
        loaded_registry = load_registry(registry)

    if isinstance(archive, (str, Path)):
        archive_path = str(archive)
        stream = Path(archive_path).open("rb")
        close_stream = True
    else:
        archive_path = getattr(archive, "name", "<stream>")
        if not isinstance(archive_path, str):
            archive_path = str(archive_path)
        stream = archive
        close_stream = False

    try:
        members = iter_archive_members(stream)
        paths: list[ReferencePath] = []
        for member in members:
            paths.extend(_audit_member(archive_path, member, loaded_registry))
        return paths
    finally:
        if close_stream:
            stream.close()
