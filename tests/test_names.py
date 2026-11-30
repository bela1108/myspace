from __future__ import annotations

import json
import unicodedata
from contextlib import redirect_stdout
from io import StringIO
from types import SimpleNamespace

from dissect.fat.__main__ import main
from dissect.fat.names import (
    ComparisonBasis,
    NameIndex,
    NameKind,
    RawName,
    UpcaseTable,
    VolumeNameRules,
    acceptance_demo,
    compare_names,
    group_names,
    query_names,
)


def _ascii_upper() -> dict[int, int]:
    return {codepoint: codepoint - 32 for codepoint in range(ord("a"), ord("z") + 1)}


def _exfat_rules(*, fold_kelvin: bool, volume_id: str) -> VolumeNameRules:
    mapping = _ascii_upper()
    if fold_kelvin:
        mapping[0x212A] = 0x004B
    table = UpcaseTable.from_mapping(mapping, source=volume_id)
    return VolumeNameRules(
        fs_type="exfat",
        encoding=None,
        upcase=table,
        upcase_checksum=table.checksum,
        upcase_checksum_valid=table.valid,
        volume_id=volume_id,
    )


def _visually_identical_names() -> list[RawName]:
    texts = ["\u212a.txt", "K.txt"]
    return [
        RawName.from_text(text, NameKind.LONG, identity=f"candidate-{index}", source=f"candidate-{index}")
        for index, text in enumerate(texts)
    ]


def test_upcase_table_checksum_roundtrip() -> None:
    table = UpcaseTable.from_mapping({0x212A: 0x004B}, source="test")

    assert table.valid is True
    assert table.fold_unit(0x212A) == 0x004B
    assert table.fold_unit(0x0061) == 0x0061

    roundtrip = UpcaseTable.from_bytes(
        b"".join(entry.to_bytes(2, "little") for entry in table.entries),
        checksum=table.checksum,
        source="test",
    )
    assert roundtrip.valid is True

    damaged = UpcaseTable(roundtrip.entries, checksum=(roundtrip.checksum or 0) ^ 1, source="test")
    assert damaged.valid is False


def test_visually_identical_exfat_names_are_volume_dependent() -> None:
    demo = acceptance_demo()

    assert demo["visual_skeleton_equal"] is True
    assert demo["raw_equal"] is False

    volume_a = demo["volumes"]["volume-a-custom-upcase"]
    volume_b = demo["volumes"]["volume-b-ascii-only"]

    assert volume_a["group_count"] == 1
    assert volume_a["candidate_count"] == 2
    assert volume_a["groups"][0]["basis"] == [ComparisonBasis.EXFAT_UPCASE.value]
    assert {candidate["raw_hexes"][0] for candidate in volume_a["groups"][0]["candidates"]} == {
        "2a212e00740078007400",
        "4b002e00740078007400",
    }

    assert volume_b["group_count"] == 2
    assert volume_b["candidate_count"] == 2
    assert [group["candidate_count"] for group in volume_b["groups"]] == [1, 1]
    assert [group["candidates"][0]["raw_hexes"][0] for group in volume_b["groups"]] == [
        "2a212e00740078007400",
        "4b002e00740078007400",
    ]


def test_lookup_display_widening_keeps_both_candidates_on_non_folding_volume() -> None:
    names = _visually_identical_names()

    folding = NameIndex(names, _exfat_rules(fold_kelvin=True, volume_id="folding"))
    non_folding = NameIndex(names, _exfat_rules(fold_kelvin=False, volume_id="non-folding"))

    folding_result = folding.lookup("K.txt")
    non_folding_result = non_folding.lookup("K.txt")

    assert folding_result.group_count == 1
    assert folding_result.candidate_count == 2
    assert non_folding_result.group_count == 2
    assert non_folding_result.candidate_count == 2
    assert "share a display skeleton" in " ".join(non_folding_result.warnings)
    assert {match.basis for candidate in non_folding_result.candidates for match in candidate.matches} >= {
        ComparisonBasis.DISPLAY_SKELETON,
        ComparisonBasis.LONG_UTF16_EXACT,
    }


def test_short_names_use_oem_upcase_when_codepage_is_known() -> None:
    names = [
        RawName(NameKind.SHORT, b"CAF\x82.TXT", encoding="cp437", identity="lower"),
        RawName(NameKind.SHORT, b"CAF\x90.TXT", encoding="cp437", identity="upper"),
    ]

    grouping = group_names(names, VolumeNameRules(fs_type="fat", encoding="cp437"))

    assert grouping.group_count == 1
    assert grouping.groups[0].basis == (ComparisonBasis.SHORT_OEM_UPCASE,)
    assert grouping.groups[0].key.value == b"CAF\x90.TXT"
    assert {candidate.raw_hexes[0] for candidate in grouping.groups[0].candidates} == {
        "434146822e545854",
        "434146902e545854",
    }


def test_fat_oem_upcase_table_is_volume_specific() -> None:
    names = [
        RawName(NameKind.SHORT, b"CAF\x80.TXT", encoding="cp437", identity="byte-80"),
        RawName(NameKind.SHORT, b"CAF\x81.TXT", encoding="cp437", identity="byte-81"),
    ]
    default = group_names(names, VolumeNameRules(fs_type="fat", encoding="cp437"))

    mapping = list(range(256))
    mapping[0x80] = 0x90
    mapping[0x81] = 0x90
    custom = group_names(
        names,
        VolumeNameRules(fs_type="fat", encoding="cp437", oem_upcase=tuple(mapping)),
    )

    assert default.group_count == 2
    assert custom.group_count == 1
    assert custom.groups[0].basis == (ComparisonBasis.SHORT_OEM_UPCASE,)


def test_unknown_codepage_keeps_lossy_lookalikes_separate() -> None:
    names = [
        RawName(NameKind.SHORT, b"CAF\x80.TXT", encoding=None, identity="byte-80"),
        RawName(NameKind.SHORT, b"CAF\x81.TXT", encoding=None, identity="byte-81"),
    ]
    rules = VolumeNameRules(fs_type="fat", encoding=None)

    grouping = group_names(names, rules)

    assert {name.display_lossy for name in names} == {"CAF\ufffd.TXT"}
    assert grouping.group_count == 2
    assert grouping.candidate_count == 2
    assert any("unknown" in warning.lower() for warning in grouping.warnings)
    assert [group.candidates[0].raw_hexes[0] for group in grouping.groups] == [
        "434146802e545854",
        "434146812e545854",
    ]


def test_unknown_codepage_lookup_uses_lossy_display_only_for_discovery() -> None:
    names = [
        RawName(NameKind.SHORT, b"CAF\x80.TXT", encoding=None, identity="byte-80"),
        RawName(NameKind.SHORT, b"CAF\x81.TXT", encoding=None, identity="byte-81"),
    ]
    index = NameIndex(names, VolumeNameRules(fs_type="fat", encoding=None))

    result = index.lookup("CAF\ufffd.TXT")

    assert result.candidate_count == 2
    assert result.group_count == 2
    assert all(
        ComparisonBasis.DISPLAY_LOSSY in {match.basis for match in candidate.matches} for candidate in result.candidates
    )
    assert any("unknown" in warning.lower() for warning in result.warnings)


def test_short_and_long_alias_of_same_fat_entry_are_one_candidate() -> None:
    names = [
        RawName.from_text("Caf\u00e9.txt", NameKind.LONG, identity="Caf\u00e9.txt"),
        RawName(NameKind.SHORT, b"CAF\x82.TXT", encoding="cp437", identity="Caf\u00e9.txt"),
    ]

    grouping = group_names(names, VolumeNameRules(fs_type="fat", encoding="cp437"))

    assert grouping.group_count == 1
    assert grouping.groups[0].candidate_count == 1
    assert grouping.groups[0].basis == (ComparisonBasis.SHORT_LONG_ALIAS,)
    candidate = grouping.groups[0].candidates[0]
    assert [name.kind for name in candidate.names] == [NameKind.LONG, NameKind.SHORT]
    assert candidate.raw_hexes == [
        "430061006600e9002e00740078007400",
        "434146822e545854",
    ]


def test_short_name_query_returns_the_long_alias_and_raw_bytes() -> None:
    identity = "Caf\u00e9.txt"
    names = [
        RawName.from_text("Caf\u00e9.txt", NameKind.LONG, identity=identity),
        RawName(NameKind.SHORT, b"CAF\x82.TXT", encoding="cp437", identity=identity),
    ]
    index = NameIndex(names, VolumeNameRules(fs_type="fat", encoding="cp437"))

    result = index.lookup(b"CAF\x82.TXT", kind=NameKind.SHORT)

    assert result.group_count == 1
    candidate = result.candidates[0]
    assert [name.kind for name in candidate.names] == [NameKind.LONG, NameKind.SHORT]
    assert candidate.raw_hexes == [
        "430061006600e9002e00740078007400",
        "434146822e545854",
    ]


def test_fat_long_names_use_unicode_casefold() -> None:
    names = [
        RawName.from_text("Stra\u00dfe.txt", NameKind.LONG, identity="a"),
        RawName.from_text("STRASSE.txt", NameKind.LONG, identity="b"),
    ]

    grouping = group_names(names, VolumeNameRules(fs_type="fat", encoding="cp437"))

    assert grouping.group_count == 1
    assert grouping.groups[0].basis == (ComparisonBasis.LONG_UNICODE_CASEFOLD,)


def test_missing_upcase_table_does_not_guess() -> None:
    names = _visually_identical_names()
    grouping = group_names(names, VolumeNameRules(fs_type="exfat", encoding=None))

    assert grouping.group_count == 2
    assert any("up-case" in warning.lower() for warning in grouping.warnings)


def test_result_json_contains_raw_bytes_and_basis() -> None:
    names = _visually_identical_names()
    result = NameIndex(names, _exfat_rules(fold_kelvin=True, volume_id="folding")).lookup("K.txt")

    payload = json.loads(result.to_json())

    assert payload["volume"]["upcase"]["valid"] is True
    assert payload["groups"][0]["basis"] == [ComparisonBasis.EXFAT_UPCASE.value]
    assert {name["raw_hex"] for candidate in payload["groups"][0]["candidates"] for name in candidate["names"]} == {
        "2a212e00740078007400",
        "4b002e00740078007400",
    }


def test_nfkc_skeleton_is_not_used_as_equivalence() -> None:
    names = _visually_identical_names()
    assert unicodedata.normalize("NFKC", names[0].display) == unicodedata.normalize("NFKC", names[1].display)

    grouping = group_names(names, _exfat_rules(fold_kelvin=False, volume_id="non-folding"))
    assert grouping.group_count == 2


def test_two_distinct_entries_with_identical_raw_name_stay_two_candidates() -> None:
    names = [
        RawName.from_text("K.txt", NameKind.LONG),
        RawName.from_text("K.txt", NameKind.LONG),
    ]
    rules = _exfat_rules(fold_kelvin=True, volume_id="folding")

    result = query_names(names, "K.txt", rules)

    assert result.group_count == 1
    assert result.candidate_count == 2
    assert len({candidate.identity for candidate in result.candidates}) == 2


def test_compare_names_wrapper_is_volume_specific() -> None:
    names = _visually_identical_names()

    assert compare_names(names[0], names[1], _exfat_rules(fold_kelvin=True, volume_id="folding")).group_count == 1
    assert compare_names(names[0], names[1], _exfat_rules(fold_kelvin=False, volume_id="non-folding")).group_count == 2


def test_cli_demo_emits_acceptance_json() -> None:
    output = StringIO()

    with redirect_stdout(output):
        main(["--demo"])

    payload = json.loads(output.getvalue())
    assert payload["visual_skeleton_equal"] is True
    assert payload["volumes"]["volume-a-custom-upcase"]["group_count"] == 1
    assert payload["volumes"]["volume-b-ascii-only"]["group_count"] == 2


class _FakeFatChild:
    def __init__(self, name: str, path: str, short_raw: bytes, long_raw: bytes | None) -> None:
        self.name = name
        self.path = path
        self.short_name_raw = short_raw
        self.long_name_raw = long_raw

    def is_directory(self) -> bool:
        return False


class _FakeFatRoot:
    def __init__(self, children: list[_FakeFatChild]) -> None:
        self.children = children

    def iterdir(self) -> list[_FakeFatChild]:
        return self.children


class _FakeFatFS:
    encoding = "cp437"
    name_rules = VolumeNameRules(fs_type="fat", encoding="cp437")

    def __init__(self, children: list[_FakeFatChild]) -> None:
        self.root = _FakeFatRoot(children)


def test_fat_index_walk_keeps_long_and_short_raw_bytes() -> None:
    fs = _FakeFatFS(
        [
            _FakeFatChild(
                "Caf\u00e9.txt",
                "Caf\u00e9.txt",
                b"CAF\x82.TXT",
                "Caf\u00e9.txt".encode("utf-16-le"),
            )
        ]
    )

    result = NameIndex.from_fat(fs).lookup("Caf\u00e9.txt")

    assert result.group_count == 1
    assert result.candidate_count == 1
    assert result.candidates[0].raw_hexes == [
        "430061006600e9002e00740078007400",
        "434146822e545854",
    ]


class _FakeFilenameEntry:
    def __init__(self, raw: bytes) -> None:
        self.raw = raw

    def dumps(self) -> bytes:
        return b"\xc1\x00" + self.raw.ljust(30, b"\x00")


class _FakeExFile:
    def __init__(self, raw: bytes, units: int) -> None:
        self.fn_entries = [_FakeFilenameEntry(raw)]
        self.stream = SimpleNamespace(filename_length=units)


class _FakeExFAT:
    def __init__(self, files: dict[str, tuple[object, None]], rules: VolumeNameRules) -> None:
        self.files = {"/": (None, files)}
        self.name_rules = rules


def test_exfat_index_walk_reads_raw_filename_units() -> None:
    names = _visually_identical_names()
    files = {name.display: (_FakeExFile(name.raw, len(name.raw) // 2), None) for name in names}
    rules = _exfat_rules(fold_kelvin=True, volume_id="folding")

    result = NameIndex.from_exfat(_FakeExFAT(files, rules)).lookup("K.txt")

    assert result.group_count == 1
    assert result.candidate_count == 2
    assert {candidate.raw_hexes[0] for candidate in result.candidates} == {
        "2a212e00740078007400",
        "4b002e00740078007400",
    }
