from __future__ import annotations

from types import SimpleNamespace
from typing import Any

from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE, FILE_NUMBER_ROOT, IO_REPARSE_TAG
from dissect.ntfs.path import PathProofStatus, RecordGeneration, resolve_path_proof
from dissect.ntfs.util import AttributeCollection


class FakeHeader:
    def __init__(self, sequence: int, flags: int = 0):
        self.SequenceNumber = sequence
        self.Flags = flags


class FakeReference:
    def __init__(self, segment: int, sequence: int):
        self.SegmentNumberLowPart = segment
        self.SegmentNumberHighPart = 0
        self.SequenceNumber = sequence


class FakeAttributes(dict):
    def __contains__(self, key: object) -> bool:
        return getattr(key, "value", key) in self

    def __getitem__(self, key: Any) -> AttributeCollection:
        return self.get(getattr(key, "value", key), AttributeCollection())


class FakeReparsePoint:
    def __init__(
        self,
        tag: IO_REPARSE_TAG,
        print_name: str | None,
        substitute_name: str | None = None,
        relative: bool = False,
    ):
        self.tag = tag
        self.print_name = print_name
        self.substitute_name = substitute_name or print_name
        self.relative = relative


class FakeIndexEntry:
    def __init__(self, record: FakeMftRecord):
        self.record = record
        self.header = SimpleNamespace(FileReference=FakeReference(record.segment, record.header.SequenceNumber))
        self.attribute = SimpleNamespace(flags=0)

    def dereference(self) -> FakeMftRecord:
        return self.record


class FakeIndex:
    def __init__(self, children: dict[str, FakeMftRecord]):
        self.children = children

    def search(self, name: str) -> FakeIndexEntry:
        if name not in self.children:
            raise KeyError(name)
        return FakeIndexEntry(self.children[name])


class FakeMftRecord:
    def __init__(
        self,
        segment: int,
        sequence: int,
        path: str,
        *,
        children: dict[str, FakeMftRecord] | None = None,
        reparse_point: FakeReparsePoint | None = None,
        is_dir: bool = False,
    ):
        self.segment = segment
        self.header = FakeHeader(sequence, 0x10000000 if is_dir else 0)
        self.path = path
        self.children = children or {}
        self.reparse_point = reparse_point
        self._is_dir = is_dir

        attributes = FakeAttributes()
        if is_dir:
            attributes[ATTRIBUTE_TYPE_CODE.FILE_NAME.value] = AttributeCollection(
                [SimpleNamespace(flags=0, attr=SimpleNamespace(ParentDirectory=FakeReference(FILE_NUMBER_ROOT, 1)))]
            )
        if reparse_point:
            attributes[ATTRIBUTE_TYPE_CODE.REPARSE_POINT.value] = AttributeCollection([reparse_point])
        self.attributes = attributes

    def __repr__(self) -> str:
        return f"<FakeMftRecord {self.segment}#{self.header.SequenceNumber} {self.path}>"

    def is_dir(self) -> bool:
        return self._is_dir

    def is_symlink(self) -> bool:
        return bool(self.reparse_point and self.reparse_point.tag == IO_REPARSE_TAG.SYMLINK)

    def is_mount_point(self) -> bool:
        return bool(self.reparse_point and self.reparse_point.tag == IO_REPARSE_TAG.MOUNT_POINT)

    def is_reparse_point(self) -> bool:
        return bool(self.reparse_point)

    def filename(self) -> str:
        return self.path.rsplit("\\", 1)[-1]

    def full_path(self) -> str:
        return self.path

    def index(self, name: str) -> FakeIndex:
        return FakeIndex(self.children)


class FakeNtfs:
    serial = 0x1234
    volume_name = "Evidence"


class FakeMft:
    def __init__(self, root: FakeMftRecord, records: dict[int, FakeMftRecord]):
        self.root = root
        self.records = records
        self.ntfs = FakeNtfs()
        self.path_lookups: list[str] = []

    def get(self, ref: int | str) -> FakeMftRecord:
        if isinstance(ref, str):
            self.path_lookups.append(ref)
            raise KeyError(ref)
        return self.records[ref]


def make_symlink(segment: int, sequence: int, path: str, target: str, *, relative: bool = True) -> FakeMftRecord:
    return FakeMftRecord(
        segment,
        sequence,
        path,
        reparse_point=FakeReparsePoint(IO_REPARSE_TAG.SYMLINK, target, target, relative),
    )


def test_path_proof_follows_same_volume_reparse() -> None:
    target = FakeMftRecord(10, 1, "Target.txt")
    link = make_symlink(11, 2, "Jump", "Target.txt")
    root = FakeMftRecord(5, 1, "", children={"Jump": link, "Target.txt": target}, is_dir=True)
    mft = FakeMft(root, {5: root, 10: target, 11: link})

    proof = resolve_path_proof(mft, "Jump", volume_id="C:")

    assert proof.status == PathProofStatus.RESOLVED
    assert proof.record is target
    assert proof.furthest is target
    assert proof.declaration is None
    assert [step.kind for step in proof.steps] == ["root", "lookup", "reparse", "target", "lookup"]
    assert all(step.volume.serial == 0x1234 for step in proof.steps)
    assert proof.steps[1].record_generation == RecordGeneration(11, 2)
    assert proof.steps[-1].record_generation == RecordGeneration(10, 1)


def test_path_proof_stops_at_uncollected_volume() -> None:
    external = FakeReparsePoint(
        IO_REPARSE_TAG.SYMLINK,
        "D:\\Outside\\file.txt",
        "\\??\\D:\\Outside\\file.txt",
        relative=False,
    )
    tail = FakeMftRecord(21, 3, "Tail", reparse_point=external)
    head = make_symlink(20, 2, "Head", "Tail")
    root = FakeMftRecord(5, 1, "", children={"Head": head, "Tail": tail}, is_dir=True)
    mft = FakeMft(root, {5: root, 20: head, 21: tail})

    proof = resolve_path_proof(mft, "Head", volume_id="C:")

    assert proof.status == PathProofStatus.EXTERNAL
    assert proof.record is tail
    assert proof.furthest is tail
    assert proof.declaration is not None
    assert proof.declaration.target == "\\??\\D:\\Outside\\file.txt"
    assert proof.declaration.volume_id == "D:"
    assert proof.declaration.source is tail
    assert not proof.resolved
    assert not mft.path_lookups


def test_path_proof_returns_local_proof_on_cycle() -> None:
    first = make_symlink(30, 1, "First", "Second")
    second = make_symlink(31, 1, "Second", "First")
    root = FakeMftRecord(5, 1, "", children={"First": first, "Second": second}, is_dir=True)
    mft = FakeMft(root, {5: root, 30: first, 31: second})

    proof = resolve_path_proof(mft, "First", volume_id="C:")

    assert proof.status == PathProofStatus.CYCLE
    assert proof.record is second
    assert proof.local
    assert proof.local_proof is proof
    assert proof.steps[-1].kind == "cycle"
