from __future__ import annotations

import json
import struct
import unicodedata
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping, Sequence
    from typing import Any


class NameKind(str, Enum):
    """The on-disk representation a name came from."""

    SHORT = "short"
    LONG = "long"


class ComparisonBasis(str, Enum):
    """Why two names were (or were not) considered equivalent."""

    RAW_BYTES = "raw-bytes"
    SHORT_RAW = "short-name-raw"
    SHORT_OEM_UPCASE = "short-name-oem-upcase"
    LONG_UTF16_EXACT = "long-name-utf16-exact"
    LONG_UNICODE_CASEFOLD = "long-name-unicode-casefold"
    LONG_UNICODE_NORMALIZATION = "long-name-unicode-normalization"
    EXFAT_UPCASE = "exfat-volume-upcase-table"
    SHORT_LONG_ALIAS = "fat-short-long-alias"
    DISPLAY_SKELETON = "display-nfkc-skeleton"
    DISPLAY_LOSSY = "display-lossy-skeleton"
    UNKNOWN_CODEPAGE_RAW = "unknown-codepage-raw-only"
    NO_UPCASE_TABLE_RAW = "no-upcase-table-raw-only"
    INVALID_UPCASE_TABLE_RAW = "invalid-upcase-table-raw-only"


def _escape_bytes(data: bytes) -> str:
    """Render bytes without losing information or making distinct bytes look alike."""
    out = []
    for byte in data:
        if byte == 0x5C:
            out.append("\\\\")
        elif 0x20 <= byte < 0x7F:
            out.append(chr(byte))
        else:
            out.append(f"\\x{byte:02x}")
    return "".join(out)


def _visible_text(text: str) -> str:
    """Escape lone surrogates and controls so the result is always printable."""
    out = []
    for char in text:
        codepoint = ord(char)
        if 0xD800 <= codepoint <= 0xDFFF or codepoint < 0x20 or codepoint == 0x7F:
            out.append(f"\\u{codepoint:04x}")
        else:
            out.append(char)
    return "".join(out)


def normalize_short_raw(raw: bytes) -> bytes:
    """Return the comparison form of an 11-byte FAT short-name field."""
    data = bytearray(raw[:11])
    if len(data) < 11:
        data.extend(b" " * (11 - len(data)))
    # 0x05 in the first byte is an escaped 0xE5 (a valid DBCS lead byte).
    if data[0] == 0x05:
        data[0] = 0xE5
    return bytes(data).rstrip(b" \x00")


def normalize_long_raw(raw: bytes) -> bytes:
    """Strip exFAT/FAT UTF-16 padding from a long-name byte sequence."""
    data = raw
    if len(data) % 2:
        data = data[:-1]
    for offset in range(0, len(data), 2):
        if data[offset : offset + 2] == b"\x00\x00":
            data = data[:offset]
            break
    while len(data) >= 2 and data[-2:] in (b"\x00\x00", b"\xff\xff"):
        data = data[:-2]
    return data


def _utf16_units(text: str) -> tuple[int, ...]:
    data = text.encode("utf-16-le", "surrogatepass")
    return struct.unpack(f"<{len(data) // 2}H", data)


def _units_to_utf16(units: Iterable[int]) -> bytes:
    return b"".join(unit.to_bytes(2, "little") for unit in units)


def _upcase_checksum(data: bytes) -> int:
    checksum = 0
    for byte in data:
        checksum = ((checksum >> 1) | ((checksum & 1) << 31)) + byte
        checksum &= 0xFFFFFFFF
    return checksum


@dataclass(frozen=True)
class UpcaseTable:
    """A volume-specific exFAT up-case table.

    exFAT stores the up-case mapping on the volume.  It is therefore unsafe to
    use the host's Unicode database when resolving names on an arbitrary image:
    the stored table is the comparison rule that the volume actually uses.
    """

    entries: tuple[int, ...]
    checksum: int | None = None
    source: str = "volume"
    valid: bool | None = None
    computed_checksum: int | None = field(default=None, init=False, compare=False)

    def __post_init__(self) -> None:
        entries = tuple(int(entry) & 0xFFFF for entry in self.entries)
        object.__setattr__(self, "entries", entries)
        computed = _upcase_checksum(_units_to_utf16(entries))
        object.__setattr__(self, "computed_checksum", computed)
        if self.valid is None and self.checksum is not None:
            object.__setattr__(self, "valid", computed == self.checksum)

    @classmethod
    def from_bytes(cls, data: bytes, *, checksum: int | None = None, source: str = "volume") -> UpcaseTable:
        """Create a table from the little-endian bytes stored on disk."""
        usable = data[: len(data) // 2 * 2]
        entries = struct.unpack(f"<{len(usable) // 2}H", usable) if usable else ()
        return cls(entries, checksum=checksum, source=source)

    @classmethod
    def from_mapping(
        cls,
        mapping: Mapping[int, int],
        *,
        size: int = 0x10000,
        source: str = "synthetic",
        with_checksum: bool = True,
    ) -> UpcaseTable:
        """Build a complete table, useful for tests and for comparing policies."""
        entries = list(range(size))
        for codepoint, folded in mapping.items():
            if 0 <= codepoint < size:
                entries[codepoint] = folded
        checksum = _upcase_checksum(_units_to_utf16(entries)) if with_checksum else None
        return cls(tuple(entries), checksum=checksum, source=source)

    @classmethod
    def identity(cls, *, size: int = 0x10000, source: str = "identity") -> UpcaseTable:
        """Build an explicit no-fold table."""
        return cls.from_mapping({}, size=size, source=source)

    def fold_unit(self, unit: int) -> int:
        """Fold one UTF-16 code unit using the stored table."""
        if not 0 <= unit < len(self.entries):
            return unit
        folded = self.entries[unit]
        # 0xFFFF is the exFAT "no mapping" marker, including entry zero.
        return unit if folded == 0xFFFF else folded

    def fold_units(self, units: Iterable[int]) -> tuple[int, ...]:
        """Fold a sequence of UTF-16 code units."""
        return tuple(self.fold_unit(unit) for unit in units)

    def fold_text(self, text: str) -> bytes:
        """Fold text and return the canonical UTF-16LE key bytes."""
        return _units_to_utf16(self.fold_units(_utf16_units(text)))

    def as_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "entry_count": len(self.entries),
            "checksum": None if self.checksum is None else f"{self.checksum:08x}",
            "computed_checksum": None if self.computed_checksum is None else f"{self.computed_checksum:08x}",
            "valid": self.valid,
        }


@dataclass(frozen=True)
class VolumeNameRules:
    """The name comparison rules that apply to one volume."""

    fs_type: str = "fat"
    encoding: str | None = "ibm437"
    oem_upcase: tuple[int, ...] | bytes | None = None
    upcase: UpcaseTable | None = None
    long_casefold: bool = True
    unicode_normalization: str | None = None
    volume_id: str | None = None
    upcase_checksum: int | None = None
    upcase_checksum_valid: bool | None = None
    warnings: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        fs_type = self.fs_type.lower()
        if fs_type not in ("fat", "exfat"):
            raise ValueError(f"Unsupported file system type: {self.fs_type}")
        object.__setattr__(self, "fs_type", fs_type)
        object.__setattr__(self, "warnings", tuple(self.warnings))
        if self.oem_upcase is not None:
            table = tuple(int(value) & 0xFF for value in self.oem_upcase)
            if len(table) < 256:
                raise ValueError("An OEM up-case table must contain at least 256 entries")
            object.__setattr__(self, "oem_upcase", table)

    def as_dict(self) -> dict[str, Any]:
        return {
            "fs_type": self.fs_type,
            "encoding": self.encoding,
            "oem_upcase_supplied": self.oem_upcase is not None,
            "long_casefold": self.long_casefold,
            "unicode_normalization": self.unicode_normalization,
            "volume_id": self.volume_id,
            "upcase": None if self.upcase is None else self.upcase.as_dict(),
            "upcase_checksum": None if self.upcase_checksum is None else f"{self.upcase_checksum:08x}",
            "upcase_checksum_valid": self.upcase_checksum_valid,
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True)
class RawName:
    """A name exactly as stored, plus a lossless display rendering."""

    kind: NameKind | str
    raw: bytes
    encoding: str | None = None
    text: str | None = None
    codepage_known: bool | None = None
    identity: str | None = None
    source: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict, compare=False, hash=False, repr=False)

    def __post_init__(self) -> None:
        kind = NameKind(self.kind)
        object.__setattr__(self, "kind", kind)
        raw = bytes(self.raw)
        object.__setattr__(self, "raw", raw)
        if kind is NameKind.LONG and self.encoding is None:
            object.__setattr__(self, "encoding", "utf-16-le")
        if kind is NameKind.SHORT and self.codepage_known is None:
            object.__setattr__(self, "codepage_known", self.encoding is not None)
        if self.text is None:
            object.__setattr__(self, "text", self._decode(raw, kind))

    @classmethod
    def from_text(
        cls,
        text: str,
        kind: NameKind | str = NameKind.LONG,
        *,
        encoding: str | None = None,
        identity: str | None = None,
        source: str | None = None,
    ) -> RawName:
        """Create a raw record from human-readable text."""
        kind = NameKind(kind)
        if kind is NameKind.LONG:
            raw = text.encode("utf-16-le", "surrogatepass")
            encoding = "utf-16-le"
        else:
            if encoding is None:
                raise ValueError("A short-name encoding is required")
            base, dot, extension = text.rpartition(".")
            if not dot or len(base.encode(encoding)) > 8 or len(extension.encode(encoding)) > 3:
                base, extension = text, ""
            raw = base.encode(encoding)[:8].ljust(8, b" ") + extension.encode(encoding)[:3].ljust(3, b" ")
        return cls(
            kind,
            raw,
            encoding=encoding,
            text=text,
            codepage_known=encoding is not None,
            identity=identity,
            source=source,
        )

    def _decode(self, raw: bytes, kind: NameKind) -> str:
        if kind is NameKind.LONG:
            data = normalize_long_raw(raw)
            try:
                return _visible_text(data.decode("utf-16-le", "surrogatepass"))
            except UnicodeDecodeError:
                return _escape_bytes(data)

        data = normalize_short_raw(raw)
        if not self.encoding or self.codepage_known is False:
            return _escape_bytes(data)
        try:
            return _visible_text(data.decode(self.encoding, "surrogateescape"))
        except LookupError:
            return _escape_bytes(data)

    @property
    def display(self) -> str:
        return self.text or ""

    @property
    def display_lossy(self) -> str:
        """A rendering suitable for matching an inventory that used replacement characters."""
        if not self.raw and self.text is not None:
            return self.text
        if self.kind is NameKind.LONG:
            data = normalize_long_raw(self.raw)
            try:
                return _visible_text(data.decode("utf-16-le", "replace"))
            except UnicodeDecodeError:
                return _escape_bytes(data)
        codec = self.encoding if self.codepage_known is not False else None
        codec = codec or "ascii"
        try:
            return _visible_text(normalize_short_raw(self.raw).decode(codec, "replace"))
        except LookupError:
            return _escape_bytes(normalize_short_raw(self.raw))

    @property
    def raw_hex(self) -> str:
        return self.raw.hex()

    def as_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind.value,
            "raw_hex": self.raw.hex(),
            "raw_len": len(self.raw),
            "encoding": self.encoding,
            "text": self.display,
            "codepoints": [f"U+{ord(char):04X}" for char in self.display],
            "display_lossy": self.display_lossy,
            "codepage_known": self.codepage_known,
            "identity": self.identity,
            "source": self.source,
        }


@dataclass(frozen=True)
class NameKey:
    """One canonical key that can establish name equivalence."""

    kind: NameKind
    mode: str
    value: bytes
    basis: ComparisonBasis
    detail: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind.value,
            "mode": self.mode,
            "key_hex": self.value.hex(),
            "basis": self.basis.value,
            "detail": self.detail,
        }


@dataclass(frozen=True)
class NameMatch:
    """How one query reached one candidate."""

    basis: ComparisonBasis
    mode: str
    key_hex: str
    detail: str
    query_form: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "basis": self.basis.value,
            "mode": self.mode,
            "key_hex": self.key_hex,
            "detail": self.detail,
            "query_form": self.query_form,
        }


@dataclass
class _PreparedName:
    name: RawName
    display_key: str
    display_fold_key: str
    lossy_display_key: str
    keys: tuple[NameKey, ...]
    warnings: tuple[str, ...]


_MODE_PRIORITY = {"upcase": 0, "fold": 1, "casefold": 2, "normalize": 3, "raw": 4}


def _best_key(prepared: _PreparedName) -> NameKey:
    raw_values = {key.value for key in prepared.keys if key.mode == "raw"}
    return min(
        prepared.keys,
        key=lambda key: (
            4 if key.mode != "raw" and key.value in raw_values else _MODE_PRIORITY.get(key.mode, 9),
            0 if key.mode == "raw" else 1,
            key.basis.value,
        ),
    )


def _short_fold(data: bytes, rules: VolumeNameRules) -> tuple[bytes | None, str, tuple[str, ...]]:
    if rules.oem_upcase is not None:
        folded = bytes(rules.oem_upcase[byte] for byte in data)
        return folded, "OEM up-case table supplied by the volume profile", ()
    if not rules.encoding:
        return None, "", ("Short-name code page is unknown; comparison is byte-exact only",)
    try:
        text = data.decode(rules.encoding, "surrogateescape")
        folded = text.upper().encode(rules.encoding, "surrogateescape")
    except (LookupError, UnicodeError) as error:
        warning = f"Short-name code page {rules.encoding!r} cannot be applied: {error}"
        return None, "", (warning,)
    detail = f"OEM code page {rules.encoding} uppercase fold"
    return folded, detail, ()


def _long_casefold(data: bytes) -> bytes:
    text = data.decode("utf-16-le", "surrogatepass")
    return text.casefold().encode("utf-16-le", "surrogatepass")


def _prepare(name: RawName, rules: VolumeNameRules) -> _PreparedName:
    warnings: list[str] = []
    keys: list[NameKey] = []

    if name.kind is NameKind.SHORT:
        raw = normalize_short_raw(name.raw)
        if name.codepage_known is False or not rules.encoding:
            raw_basis = ComparisonBasis.UNKNOWN_CODEPAGE_RAW
            warnings.append("Short-name code page is unknown; only raw bytes are compared")
        else:
            raw_basis = ComparisonBasis.SHORT_RAW
        keys.append(NameKey(name.kind, "raw", raw, raw_basis, "11-byte 8.3 field, trimmed"))

        folded, detail, fold_warnings = _short_fold(raw, rules)
        warnings.extend(fold_warnings)
        if folded is not None:
            keys.append(NameKey(name.kind, "fold", folded, ComparisonBasis.SHORT_OEM_UPCASE, detail))
    else:
        raw = normalize_long_raw(name.raw)
        keys.append(NameKey(name.kind, "raw", raw, ComparisonBasis.LONG_UTF16_EXACT, "UTF-16LE code units"))

        if rules.fs_type == "exfat":
            if rules.upcase is None:
                warnings.append("No exFAT up-case table is available; only exact UTF-16 comparison is safe")
            elif rules.upcase.valid is False:
                warnings.append("exFAT up-case table checksum is invalid; folding was not applied")
            else:
                units = struct.unpack(f"<{len(raw) // 2}H", raw)
                folded = _units_to_utf16(rules.upcase.fold_units(units))
                keys.append(
                    NameKey(
                        name.kind,
                        "upcase",
                        folded,
                        ComparisonBasis.EXFAT_UPCASE,
                        f"exFAT up-case table ({rules.upcase.source})",
                    )
                )
        elif rules.long_casefold:
            folded = _long_casefold(raw)
            keys.append(
                NameKey(
                    name.kind,
                    "casefold",
                    folded,
                    ComparisonBasis.LONG_UNICODE_CASEFOLD,
                    "Unicode case folding (FAT long-name lookup)",
                )
            )

        if rules.unicode_normalization:
            text = raw.decode("utf-16-le", "surrogatepass")
            normalized = unicodedata.normalize(rules.unicode_normalization, text)
            keys.append(
                NameKey(
                    name.kind,
                    "normalize",
                    normalized.encode("utf-16-le", "surrogatepass"),
                    ComparisonBasis.LONG_UNICODE_NORMALIZATION,
                    f"Unicode {rules.unicode_normalization} normalization",
                )
            )

    display = name.display
    display_key = unicodedata.normalize("NFKC", display)
    lossy_key = unicodedata.normalize("NFKC", name.display_lossy)
    return _PreparedName(
        name=name,
        display_key=display_key,
        display_fold_key=display_key.casefold(),
        lossy_display_key=lossy_key.casefold(),
        keys=tuple(dict.fromkeys(keys)),
        warnings=tuple(dict.fromkeys(warnings)),
    )


class _DisjointSet:
    def __init__(self, size: int) -> None:
        self.parent = list(range(size))

    def find(self, item: int) -> int:
        while self.parent[item] != item:
            self.parent[item] = self.parent[self.parent[item]]
            item = self.parent[item]
        return item

    def union(self, left: int, right: int) -> None:
        left_root = self.find(left)
        right_root = self.find(right)
        if left_root != right_root:
            self.parent[right_root] = left_root


@dataclass
class NameCandidate:
    """One on-disk entry, with every stored alias and its raw bytes."""

    identity: str
    display: str
    names: list[RawName]
    matches: list[NameMatch] = field(default_factory=list)
    group_key: NameKey | None = None
    warnings: list[str] = field(default_factory=list)

    @property
    def raw_hexes(self) -> list[str]:
        return [name.raw.hex() for name in self.names]

    def as_dict(self) -> dict[str, Any]:
        return {
            "identity": self.identity,
            "display": self.display,
            "raw_hexes": self.raw_hexes,
            "names": [name.as_dict() for name in self.names],
            "matches": [match.as_dict() for match in self.matches],
            "group_key_hex": None if self.group_key is None else self.group_key.value.hex(),
            "group_basis": None if self.group_key is None else self.group_key.basis.value,
            "warnings": self.warnings,
        }


@dataclass
class NameGroup:
    """An equivalence class under one volume's comparison rules."""

    key: NameKey
    candidates: list[NameCandidate]
    basis: tuple[ComparisonBasis, ...]

    @property
    def candidate_count(self) -> int:
        return len(self.candidates)

    def as_dict(self) -> dict[str, Any]:
        return {
            "canonical_key_hex": self.key.value.hex(),
            "canonical_mode": self.key.mode,
            "basis": [item.value for item in self.basis],
            "candidate_count": self.candidate_count,
            "candidates": [candidate.as_dict() for candidate in self.candidates],
        }


def _candidate_from_names(names: Sequence[RawName], matches: list[NameMatch] | None = None) -> NameCandidate:
    ordered = sorted(names, key=lambda name: name.kind is not NameKind.LONG)
    long_name = next((name for name in ordered if name.kind is NameKind.LONG), None)
    display = long_name.display if long_name is not None else ordered[0].display
    identity = ordered[0].identity or ordered[0].source or display
    return NameCandidate(
        identity=identity,
        display=display,
        names=list(ordered),
        matches=matches or [],
    )


def _common_keys(group: Sequence[_PreparedName]) -> list[NameKey]:
    return [
        key
        for key in group[0].keys
        if all(
            any(other.mode == key.mode and other.value == key.value for other in prepared.keys)
            for prepared in group[1:]
        )
    ]


def _group_basis(group: Sequence[_PreparedName]) -> tuple[ComparisonBasis, ...]:
    if len(group) == 1:
        return (_canonical_key(group).basis,)
    common = _common_keys(group)
    if common:
        return tuple(dict.fromkeys(key.basis for key in common))
    identities = {prepared.name.identity for prepared in group}
    kinds = {prepared.name.kind for prepared in group}
    if len(identities) == 1 and None not in identities and len(kinds) > 1:
        return (ComparisonBasis.SHORT_LONG_ALIAS,)
    return (_canonical_key(group).basis,)


def _canonical_key(group: Sequence[_PreparedName]) -> NameKey:
    priority = {
        "upcase": 0,
        "fold": 1,
        "casefold": 2,
        "normalize": 3,
        "raw": 4,
    }
    if len(group) == 1:
        raw_key = next((key for key in group[0].keys if key.mode == "raw"), None)
        if raw_key is not None:
            return raw_key
    candidates = [key for prepared in group for key in prepared.keys]
    common = _common_keys(group)
    if not common:
        identities = {prepared.name.identity for prepared in group}
        kinds = {prepared.name.kind for prepared in group}
        if len(identities) == 1 and None not in identities and len(kinds) > 1:
            short = next((prepared.name for prepared in group if prepared.name.kind is NameKind.SHORT), group[0].name)
            value = normalize_short_raw(short.raw) if short.kind is NameKind.SHORT else normalize_long_raw(short.raw)
            return NameKey(short.kind, "alias", value, ComparisonBasis.SHORT_LONG_ALIAS, "same FAT entry")
    pool = common or candidates

    def rank(key: NameKey) -> tuple[int, int, str]:
        identity_fold = key.mode != "raw" and all(
            any(other.mode == "raw" and other.value == key.value for other in prepared.keys) for prepared in group
        )
        return (4 if identity_fold else priority.get(key.mode, 99), 0 if key.mode == "raw" else 1, key.basis.value)

    return min(pool, key=rank)


@dataclass
class NameGrouping:
    """The result of grouping a set of names under one volume profile."""

    rules: VolumeNameRules
    groups: list[NameGroup]
    warnings: list[str]

    @property
    def group_count(self) -> int:
        return len(self.groups)

    @property
    def candidate_count(self) -> int:
        return sum(group.candidate_count for group in self.groups)

    @property
    def candidates(self) -> list[NameCandidate]:
        return [candidate for group in self.groups for candidate in group.candidates]

    @property
    def equivalent(self) -> bool:
        return self.group_count == 1

    def as_dict(self) -> dict[str, Any]:
        return {
            "volume": self.rules.as_dict(),
            "group_count": self.group_count,
            "candidate_count": self.candidate_count,
            "groups": [group.as_dict() for group in self.groups],
            "warnings": self.warnings,
        }

    def to_json(self, *, indent: int = 2) -> str:
        return json.dumps(self.as_dict(), indent=indent, ensure_ascii=False)


def group_names(names: Iterable[RawName], rules: VolumeNameRules) -> NameGrouping:
    """Group names into equivalence classes under ``rules``.

    Only keys justified by the volume rule are used for grouping.  Display
    similarity is deliberately not an equivalence key; it can widen candidates
    in a lookup, but it may not merge them.
    """
    raw_names = list(names)
    prepared = [_prepare(name, rules) for name in raw_names]
    disjoint = _DisjointSet(len(prepared))
    buckets: dict[tuple[NameKind, str, bytes], int] = {}
    warnings: list[str] = list(rules.warnings)

    identities: dict[str, int] = {}
    for index, item in enumerate(prepared):
        warnings.extend(item.warnings)
        identity = item.name.identity
        if identity is not None:
            if identity in identities:
                disjoint.union(identities[identity], index)
            else:
                identities[identity] = index
        for key in item.keys:
            bucket_key = (key.kind, key.mode, key.value)
            if bucket_key in buckets:
                disjoint.union(buckets[bucket_key], index)
            else:
                buckets[bucket_key] = index

    grouped: dict[int, list[int]] = {}
    for index in range(len(prepared)):
        grouped.setdefault(disjoint.find(index), []).append(index)

    groups: list[NameGroup] = []
    for indexes in grouped.values():
        members = [prepared[index] for index in indexes]
        by_identity: dict[str, list[RawName]] = {}
        for member_index, member in enumerate(members):
            identity = member.name.identity or f"__name_{member_index}__"
            by_identity.setdefault(identity, []).append(member.name)
        canonical = _canonical_key(members)
        candidates = [_candidate_from_names(names_) for names_ in by_identity.values()]
        for candidate in candidates:
            candidate.group_key = canonical
            candidate.matches.append(
                NameMatch(
                    canonical.basis,
                    canonical.mode,
                    canonical.value.hex(),
                    "volume comparison key used to group this candidate",
                    "volume",
                )
            )
        groups.append(NameGroup(canonical, candidates, _group_basis(members)))

    return NameGrouping(rules, groups, list(dict.fromkeys(warnings)))


@dataclass
class NameQueryResult:
    """A query result that keeps candidates separate when the volume does not fold them."""

    query: dict[str, Any]
    rules: VolumeNameRules
    groups: list[NameGroup]
    warnings: list[str]
    widen_display: bool

    @property
    def group_count(self) -> int:
        return len(self.groups)

    @property
    def candidates(self) -> list[NameCandidate]:
        return [candidate for group in self.groups for candidate in group.candidates]

    @property
    def candidate_count(self) -> int:
        return len(self.candidates)

    def as_dict(self) -> dict[str, Any]:
        return {
            "query": self.query,
            "volume": self.rules.as_dict(),
            "widen_display": self.widen_display,
            "group_count": self.group_count,
            "candidate_count": self.candidate_count,
            "groups": [group.as_dict() for group in self.groups],
            "warnings": self.warnings,
        }

    def to_json(self, *, indent: int = 2) -> str:
        return json.dumps(self.as_dict(), indent=indent, ensure_ascii=False)


def _exfat_raw_filename(file_: Any) -> bytes:
    chunks = [bytes(entry.dumps())[2:32] for entry in getattr(file_, "fn_entries", ())]
    raw = b"".join(chunks)
    length = int(getattr(getattr(file_, "stream", None), "filename_length", 0) or 0) * 2
    return raw[:length] if length else raw


def _walk_fat(entry: Any, names: list[RawName], encoding: str | None, seen: set[str], counter: list[int]) -> None:
    for child in entry.iterdir():
        if child.name in (".", ".."):
            continue
        path = child.path
        identity = f"{path}\x00{counter[0]}"
        counter[0] += 1
        names.append(
            RawName(
                NameKind.SHORT,
                child.short_name_raw,
                encoding=encoding,
                identity=identity,
                source=path,
            )
        )
        long_raw = getattr(child, "long_name_raw", None)
        if long_raw:
            names.append(RawName(NameKind.LONG, long_raw, encoding="utf-16-le", identity=identity, source=path))
        if child.is_directory() and path.casefold() not in seen:
            seen.add(path.casefold())
            _walk_fat(child, names, encoding, seen, counter)


def _walk_exfat(
    entries: Mapping[str, Any], names: list[RawName], prefix: str, seen: set[str], counter: list[int]
) -> None:
    for display, value in entries.items():
        file_, children = value
        name = display.strip("/")
        if not name or name in (".", ".."):
            continue
        path = f"{prefix}/{name}" if prefix else name
        identity = f"{path}\x00{counter[0]}"
        counter[0] += 1
        raw = _exfat_raw_filename(file_)
        if raw:
            names.append(RawName(NameKind.LONG, raw, encoding="utf-16-le", identity=identity, source=path))
        if children and path.casefold() not in seen:
            seen.add(path.casefold())
            _walk_exfat(children, names, path, seen, counter)


class NameIndex:
    """An on-disk name index keyed by a volume's own comparison rules."""

    def __init__(self, names: Iterable[RawName], rules: VolumeNameRules) -> None:
        self.rules = rules
        self.names = tuple(names)
        self._prepared = tuple(_prepare(name, rules) for name in self.names)
        self._by_identity: dict[str, list[_PreparedName]] = {}
        self._identities: dict[int, str] = {}
        for index, prepared in enumerate(self._prepared):
            identity = prepared.name.identity or f"__name_{index}__"
            self._identities[id(prepared)] = identity
            self._by_identity.setdefault(identity, []).append(prepared)
        self.warnings = tuple(dict.fromkeys(warning for prepared in self._prepared for warning in prepared.warnings))

    @classmethod
    def from_fat(cls, fs: Any) -> NameIndex:
        """Build an index by walking a :class:`dissect.fat.fat.FATFS` tree."""
        names: list[RawName] = []
        _walk_fat(fs.root, names, fs.encoding, set(), [0])
        return cls(names, fs.name_rules)

    @classmethod
    def from_exfat(cls, fs: Any) -> NameIndex:
        """Build an index by walking an :class:`dissect.fat.exfat.ExFAT` tree."""
        names: list[RawName] = []
        root = fs.files.get("/")
        if root is not None:
            _walk_exfat(root[1], names, "", set(), [0])
        return cls(names, fs.name_rules)

    def _query_keys(self, query: RawName) -> tuple[NameKey, ...]:
        return _prepare(query, self.rules).keys

    def lookup(
        self,
        query: str | bytes | RawName,
        *,
        kind: NameKind | str | None = None,
        widen_display: bool = True,
    ) -> NameQueryResult:
        """Find candidates for a human-readable name or a raw stored name.

        ``widen_display`` uses an NFKC display skeleton only to *discover*
        candidates that an archive rendered identically.  The volume's own
        equivalence keys still decide whether those candidates are grouped or
        retained as separate groups.
        """
        query_name: RawName
        strict_queries: list[RawName] = []
        if isinstance(query, RawName):
            query_name = query
        elif isinstance(query, bytes):
            kind = NameKind(kind or NameKind.LONG)
            query_name = RawName(kind, query, encoding=self.rules.encoding if kind is NameKind.SHORT else "utf-16-le")
        else:
            query_name = RawName(
                NameKind(kind or NameKind.LONG),
                b"",
                encoding="utf-16-le",
                text=query,
                codepage_known=True,
            )
            if not widen_display:
                if kind is None or NameKind(kind) is NameKind.LONG:
                    strict_queries.append(RawName.from_text(query, NameKind.LONG))
                if (kind is None or NameKind(kind) is NameKind.SHORT) and self.rules.encoding:
                    try:
                        strict_queries.append(RawName.from_text(query, NameKind.SHORT, encoding=self.rules.encoding))
                    except (LookupError, UnicodeError):
                        pass

        query_prepared = _prepare(query_name, self.rules)
        raw_query = isinstance(query, (bytes, RawName))
        match_by_keys = raw_query or bool(strict_queries)
        query_keys: set[NameKey] = set()
        if match_by_keys:
            for item in [query_name, *strict_queries]:
                query_keys.update(_prepare(item, self.rules).keys)
        has_raw = match_by_keys

        entries: dict[str, dict[int, list[NameMatch]]] = {}
        warnings: list[str] = [*self.rules.warnings, *self.warnings]
        for prepared in self._prepared:
            matches: list[NameMatch] = []
            if has_raw:
                matches.extend(
                    NameMatch(
                        key.basis,
                        key.mode,
                        key.value.hex(),
                        key.detail,
                        "raw",
                    )
                    for key in prepared.keys
                    for query_key in query_keys
                    if key.kind is query_key.kind and key.value == query_key.value
                )
            if widen_display and not raw_query:
                if (
                    prepared.display_key == query_prepared.display_key
                    or prepared.display_fold_key == query_prepared.display_fold_key
                ):
                    matches.append(
                        NameMatch(
                            ComparisonBasis.DISPLAY_SKELETON,
                            "display",
                            prepared.display_key,
                            "NFKC display skeleton matched; equivalence is decided by the volume rule",
                            "text",
                        )
                    )
                elif prepared.lossy_display_key == query_prepared.lossy_display_key:
                    matches.append(
                        NameMatch(
                            ComparisonBasis.DISPLAY_LOSSY,
                            "display-lossy",
                            prepared.lossy_display_key,
                            "Lossy display skeleton matched; raw bytes must be reviewed",
                            "text",
                        )
                    )
            if not matches:
                continue
            warnings.extend(prepared.warnings)
            identity = self._identities[id(prepared)]
            entries.setdefault(identity, {})[id(prepared)] = matches

        grouped: dict[tuple[NameKind, bytes], list[tuple[str, list[tuple[_PreparedName, list[NameMatch]]]]]] = {}
        group_keys: dict[tuple[NameKind, bytes], NameKey] = {}
        for identity, matched in entries.items():
            aliases = [(prepared, matched.get(id(prepared), [])) for prepared in self._by_identity[identity]]
            warnings.extend(warning for prepared, _ in aliases for warning in prepared.warnings)
            matched_aliases = [item for item in aliases if item[1]] or aliases
            long_aliases = [item for item in matched_aliases if item[0].name.kind is NameKind.LONG]
            chosen = long_aliases or matched_aliases
            key = min(
                (_best_key(item[0]) for item in chosen),
                key=lambda item: (_MODE_PRIORITY.get(item.mode, 9), item.basis.value),
            )
            group_key = (key.kind, key.value)
            grouped.setdefault(group_key, []).append((identity, aliases))
            group_keys.setdefault(group_key, key)

        groups: list[NameGroup] = []
        for key_value, members in grouped.items():
            candidates: list[NameCandidate] = []
            bases: list[ComparisonBasis] = []
            for identity, aliases in members:
                candidate = _candidate_from_names(
                    [prepared.name for prepared, _ in aliases],
                    [match for _, matches in aliases for match in matches],
                )
                candidate.identity = identity
                candidates.append(candidate)
            chosen_key = group_keys[key_value]
            if len(members) == 1:
                aliases = members[0][1]
                matched_aliases = [item for item in aliases if item[1]] or aliases
                chosen_key = next(
                    (key for prepared, _ in matched_aliases for key in prepared.keys if key.mode == "raw"),
                    chosen_key,
                )
            bases.append(chosen_key.basis)
            group_key = NameKey(
                NameKind(key_value[0]),
                chosen_key.mode,
                key_value[1],
                chosen_key.basis,
                chosen_key.detail,
            )
            for candidate in candidates:
                candidate.group_key = group_key
                candidate.matches.append(
                    NameMatch(
                        group_key.basis,
                        group_key.mode,
                        group_key.value.hex(),
                        "volume comparison key used to group this candidate",
                        "volume",
                    )
                )
            groups.append(NameGroup(group_key, candidates, tuple(dict.fromkeys(bases))))

        if len(groups) > 1:
            group_displays = [
                {
                    _prepare(name, self.rules).display_fold_key
                    for candidate in group.candidates
                    for name in candidate.names
                }
                for group in groups
            ]
            if any(
                group_displays[left] & group_displays[right]
                for left in range(len(group_displays))
                for right in range(left + 1, len(group_displays))
            ):
                warnings.append("Candidates share a display skeleton but the volume rules keep them in separate groups")

        query_dict = {
            "text": query_name.display,
            "raw_hex": query_name.raw.hex() if query_name.raw else None,
            "kind": query_name.kind.value,
            "form": "raw" if raw_query else "text",
        }
        return NameQueryResult(
            query_dict,
            self.rules,
            groups,
            list(dict.fromkeys(warnings)),
            widen_display,
        )


def query_names(
    names: Iterable[RawName],
    query: str | bytes | RawName,
    rules: VolumeNameRules,
    *,
    kind: NameKind | str | None = None,
    widen_display: bool = True,
) -> NameQueryResult:
    """Query candidate names under one volume profile."""
    return NameIndex(names, rules).lookup(query, kind=kind, widen_display=widen_display)


def compare_names(left: RawName, right: RawName, rules: VolumeNameRules) -> NameGrouping:
    """Compare two names under one volume profile."""
    return group_names([left, right], rules)


def acceptance_demo() -> dict[str, Any]:
    """Return the two-visually-identical-names acceptance scenario."""
    texts = ["\u212a.txt", "K.txt"]
    names = [
        RawName.from_text(text, NameKind.LONG, identity=f"candidate-{index}", source=f"candidate-{index}")
        for index, text in enumerate(texts)
    ]
    ascii_upper = {codepoint: codepoint - 32 for codepoint in range(ord("a"), ord("z") + 1)}
    volume_a_table = UpcaseTable.from_mapping({**ascii_upper, 0x212A: 0x004B}, source="volume-a-custom-upcase")
    volume_b_table = UpcaseTable.from_mapping(ascii_upper, source="volume-b-ascii-only")
    volume_a = VolumeNameRules(
        fs_type="exfat",
        encoding=None,
        upcase=volume_a_table,
        upcase_checksum=volume_a_table.checksum,
        upcase_checksum_valid=volume_a_table.valid,
        volume_id="volume-a",
    )
    volume_b = VolumeNameRules(
        fs_type="exfat",
        encoding=None,
        upcase=volume_b_table,
        upcase_checksum=volume_b_table.checksum,
        upcase_checksum_valid=volume_b_table.valid,
        volume_id="volume-b",
    )
    grouping_a = group_names(names, volume_a)
    grouping_b = group_names(names, volume_b)
    visual_a = unicodedata.normalize("NFKC", texts[0])
    visual_b = unicodedata.normalize("NFKC", texts[1])
    return {
        "case": "two visually identical exFAT long names, different raw bytes",
        "names": [name.as_dict() for name in names],
        "visual_skeleton_equal": visual_a == visual_b,
        "raw_equal": names[0].raw == names[1].raw,
        "volumes": {
            "volume-a-custom-upcase": grouping_a.as_dict(),
            "volume-b-ascii-only": grouping_b.as_dict(),
        },
        "conclusion": {
            "volume-a": "one group: the volume up-case table folds both names to the same key",
            "volume-b": "two groups: the volume up-case table keeps both raw names distinct",
        },
    }


if __name__ == "__main__":
    print(json.dumps(acceptance_demo(), indent=2, ensure_ascii=False))
