from __future__ import annotations

from dataclasses import dataclass
from typing import IO


AR_GLOBAL_MAGIC = b"!<arch>\n"
AR_THIN_MAGIC = b"!<thin>\n"
AR_HEADER_SIZE = 60
AR_LONG_NAMES_MEMBER = b"//"
AR_BSD_LONG_NAME_PREFIX = b"#1/"


class ArchiveError(ValueError):
    pass


@dataclass(frozen=True)
class ArchiveMember:
    name: str
    data: bytes
    offset: int
    header_offset: int
    occurrence: int


def _decode_name(raw_name: bytes, long_names: bytes | None) -> str:
    name = raw_name.strip()
    if name == AR_LONG_NAMES_MEMBER:
        return "//"
    if name in (b"/", b"/SYM64/"):
        return name.decode("ascii")
    if name.endswith(b"/"):
        return name[:-1].decode("utf-8", errors="surrogateescape")
    if name.startswith(b"/") and long_names is not None:
        try:
            name_offset = int(name[1:])
        except ValueError:
            return name.decode("utf-8", errors="surrogateescape")
        end = long_names.find(b"/\n", name_offset)
        if end == -1:
            raise ArchiveError("unterminated long archive member name")
        return long_names[name_offset:end].rstrip(b"/").decode(
            "utf-8", errors="surrogateescape")
    return name.decode("utf-8", errors="surrogateescape")


def _bsd_long_name_length(raw_name: bytes) -> int | None:
    name = raw_name.strip()
    if not name.startswith(AR_BSD_LONG_NAME_PREFIX):
        return None
    try:
        return int(name[len(AR_BSD_LONG_NAME_PREFIX):])
    except ValueError as exc:
        raise ArchiveError("invalid BSD long member name") from exc


def iter_archive_members(stream: IO[bytes]) -> list[ArchiveMember]:
    magic = stream.read(len(AR_GLOBAL_MAGIC))
    if magic == AR_THIN_MAGIC:
        raise ArchiveError("thin archives are not supported")
    if magic != AR_GLOBAL_MAGIC:
        raise ArchiveError("not an ar archive")

    members: list[ArchiveMember] = []
    long_names: bytes | None = None
    occurrences: dict[str, int] = {}
    header_offset = stream.tell()

    while True:
        header = stream.read(AR_HEADER_SIZE)
        if not header:
            return members
        if len(header) != AR_HEADER_SIZE:
            raise ArchiveError("truncated archive member header")

        raw_name = header[:16]
        try:
            size = int(header[48:58].decode("ascii"))
        except ValueError as exc:
            raise ArchiveError("invalid archive member size") from exc

        data_offset = stream.tell()
        data = stream.read(size)
        if len(data) != size:
            raise ArchiveError("truncated archive member data")

        bsd_name_length = _bsd_long_name_length(raw_name)
        member_data = data
        if bsd_name_length is not None:
            if bsd_name_length > size:
                raise ArchiveError("BSD long member name exceeds member size")
            name = data[:bsd_name_length].rstrip(b"/\0").decode(
                "utf-8", errors="surrogateescape")
            member_data = data[bsd_name_length:]
            data_offset += bsd_name_length
        else:
            name = _decode_name(raw_name, long_names)

        if raw_name.strip() == AR_LONG_NAMES_MEMBER:
            long_names = data
        elif name not in ("/", "/SYM64/"):
            occurrence = occurrences.get(name, 0)
            occurrences[name] = occurrence + 1
            members.append(ArchiveMember(
                name=name,
                data=member_data,
                offset=data_offset,
                header_offset=header_offset,
                occurrence=occurrence,
            ))

        if size % 2:
            padding = stream.read(1)
            if padding != b"\n":
                raise ArchiveError("missing archive member padding")
        header_offset = stream.tell()
