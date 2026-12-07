from __future__ import annotations

from types import SimpleNamespace
from typing import TYPE_CHECKING

from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE, FILE_NUMBER_ROOT
from dissect.ntfs.exceptions import FileNotFoundError
from dissect.ntfs.mft import MftRecord
from dissect.ntfs.util import AttributeMap

if TYPE_CHECKING:
    from collections.abc import Iterator

    from dissect.ntfs.c_ntfs import c_ntfs


def _ref(segment: int, sequence: int = 1) -> c_ntfs._MFT_SEGMENT_REFERENCE:
    return SimpleNamespace(  # type: ignore[return-value]
        SegmentNumberLowPart=segment,
        SegmentNumberHighPart=0,
        SequenceNumber=sequence,
    )


class _Attribute:
    def __init__(self, name: str, parent: c_ntfs._MFT_SEGMENT_REFERENCE, flags: int = 1):
        self.file_name = name
        self.flags = flags
        self.header = SimpleNamespace(type=ATTRIBUTE_TYPE_CODE.FILE_NAME)
        self.attr = SimpleNamespace(ParentDirectory=parent)


class _Entry:
    def __init__(
        self,
        name: str,
        file_reference: c_ntfs._MFT_SEGMENT_REFERENCE,
        parent: c_ntfs._MFT_SEGMENT_REFERENCE,
    ):
        self.header = SimpleNamespace(FileReference=file_reference)
        self.attribute = SimpleNamespace(file_name=name, ParentDirectory=parent)


class _Index:
    def __init__(self, entries: list[_Entry]):
        self._entries = entries

    def entries(self) -> Iterator[_Entry]:
        return iter(self._entries)


class _Record(MftRecord):
    def __init__(
        self,
        segment: int,
        attributes: list[_Attribute],
        entries: list[_Entry] | None = None,
        sequence: int = 1,
    ):
        super().__init__()
        self.segment = segment
        self.header = SimpleNamespace(SequenceNumber=sequence, Flags=2)
        self.__dict__["attributes"] = AttributeMap()
        for attribute in attributes:
            self.attributes.add(attribute)
        self._entries = entries

    def index(self, name: str) -> _Index:
        if self._entries is None:
            raise FileNotFoundError
        return _Index(self._entries)


class _Mft:
    def __init__(self, records: dict[int, _Record]):
        self._records = records

    def get(self, reference: int) -> _Record:
        return self._records[reference]


def _build_tree(extra_child: bool = True) -> _Record:
    root = _Record(
        FILE_NUMBER_ROOT,
        [_Attribute("$MFT", _ref(FILE_NUMBER_ROOT))],
        [_Entry("Dir", _ref(10), _ref(FILE_NUMBER_ROOT))],
    )
    directory = _Record(
        10,
        [_Attribute("Dir", _ref(FILE_NUMBER_ROOT))],
        [_Entry("one.txt", _ref(11), _ref(10)), _Entry("two.txt", _ref(11), _ref(10))],
    )
    child = _Record(
        11,
        [_Attribute("one.txt", _ref(10)), _Attribute("two.txt", _ref(10))],
    )
    missing_parent = _Record(20, [_Attribute("Other", _ref(FILE_NUMBER_ROOT))])
    if extra_child:
        child.attributes.add(_Attribute("orphan.txt", _ref(20)))

    ntfs = SimpleNamespace(mft=_Mft({FILE_NUMBER_ROOT: root, 10: directory, 11: child, 20: missing_parent}))
    for record in (root, directory, child, missing_parent):
        record.ntfs = ntfs
    return child


def test_full_paths_lists_each_hard_link_with_one_content_identity() -> None:
    child = _build_tree(False)

    assert child.full_paths() == ["Dir\\one.txt", "Dir\\two.txt"]
    assert child.content_identity == (11, 1)
    assert {witness.content_identity for witness in child.path_witnesses()} == {(11, 1)}


def test_full_paths_only_reports_indexed_links() -> None:
    child = _build_tree()

    paths = child.full_paths()
    assert "Dir\\one.txt" in paths
    assert "Dir\\two.txt" in paths
    assert "Other\\orphan.txt" not in paths


def test_full_paths_rejects_stale_parent_sequence() -> None:
    child = _build_tree(False)
    parent = child.ntfs.mft.get(10)
    parent.header.SequenceNumber = 2

    assert child.full_paths() == []
