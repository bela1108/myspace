from __future__ import annotations

import json
from datetime import datetime
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE, FILE_RECORD_SEGMENT_IN_USE
from dissect.ntfs.evidence import (
    CAVEAT_ORDER_UNPROVEN,
    CAVEAT_REPLAYED_USN,
    CAVEAT_USN_CONFLICT,
    CollectionGap,
    CurrentRecord,
    DeleteEvent,
    EvidenceClaim,
    Generation,
    RestoreConclusion,
    build_evidence_table,
    collect_from_ntfs,
)
from dissect.ntfs.usnjrnl import UsnRecord

if TYPE_CHECKING:
    from collections.abc import Iterable


def _time(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None


def _load_sample(
    name: str,
) -> tuple[str, Iterable[DeleteEvent], Iterable[CurrentRecord], Iterable[CollectionGap], datetime | None]:
    with (Path(__file__).parent / "_data" / name).open() as fh:
        data: dict[str, Any] = json.load(fh)

    deletes = [
        DeleteEvent(
            identity=Generation(item["segment"], item["sequence"]),
            name=item["name"],
            usn=item.get("usn"),
            timestamp=_time(item.get("timestamp")),
            source=item.get("source", ""),
        )
        for item in data["deletes"]
    ]
    current = [
        CurrentRecord(
            identity=Generation(item["segment"], item["sequence"]),
            name=item["name"],
            in_use=item["in_use"],
            attributes_readable=item["attributes_readable"],
            source=item.get("source", ""),
            created_at=_time(item.get("created_at")),
        )
        for item in data["current"]
    ]
    gaps = [
        CollectionGap(
            start=_time(item.get("start")),
            end=_time(item.get("end")),
            reason=item.get("reason", ""),
            source=item["source"],
        )
        for item in data.get("gaps", [])
    ]
    return data["target"], deletes, current, gaps, _time(data.get("snapshot_time"))


def test_restore_is_proven_by_separate_claims() -> None:
    target, deletes, current, gaps, snapshot_time = _load_sample("evidence_restore.json")
    table = build_evidence_table(target, deletes=deletes, current=current, gaps=gaps, snapshot_time=snapshot_time)

    assert table.conclusion is RestoreConclusion.RESTORE_PROVEN
    assert {row.claim for row in table.rows} == {
        EvidenceClaim.DELETE_OBSERVED,
        EvidenceClaim.OLD_GENERATION_ABSENT,
        EvidenceClaim.CURRENT_SAME_NAME,
    }

    delete_rows = table.rows_for(EvidenceClaim.DELETE_OBSERVED)
    assert len(delete_rows) == 1
    assert f"{CAVEAT_REPLAYED_USN}=1" in delete_rows[0].caveats

    absent_row = table.rows_for(EvidenceClaim.OLD_GENERATION_ABSENT)[0]
    assert "generation 2" in absent_row.detail
    assert absent_row.identity == Generation(4, 1)

    current_row = table.rows_for(EvidenceClaim.CURRENT_SAME_NAME)[0]
    assert current_row.identity == Generation(4, 2)
    assert current_row.detail.startswith("in_use=true")

    assert table.gaps == tuple(gaps)
    report = table.render_markdown()
    assert "1. Delete action observed" in report
    assert "2. Old generation absence proven" in report
    assert "3. Current same-name object observed" in report
    assert "restore_proven" in report


def test_same_name_sample_cannot_prove_old_generation_disappeared() -> None:
    target, deletes, current, gaps, snapshot_time = _load_sample("evidence_same_name.json")
    table = build_evidence_table(target, deletes=deletes, current=current, gaps=gaps, snapshot_time=snapshot_time)

    assert table.conclusion is RestoreConclusion.CURRENT_SAME_NAME_ONLY
    assert {row.claim for row in table.rows} == {
        EvidenceClaim.DELETE_OBSERVED,
        EvidenceClaim.CURRENT_SAME_NAME,
    }
    assert not table.rows_for(EvidenceClaim.OLD_GENERATION_ABSENT)

    current_rows = table.rows_for(EvidenceClaim.CURRENT_SAME_NAME)
    assert [row.identity for row in current_rows] == [Generation(9, 3)]

    notes = " ".join(table.notes)
    assert "still contains the exact deleted generation" in notes
    assert "cannot prove" in notes
    assert "2. Old generation absence proven\n\n_not observed_" in table.render_markdown()


def test_cross_generation_same_number_is_not_ordered_without_timestamps() -> None:
    target, deletes, current, gaps, _ = _load_sample("evidence_restore.json")
    table = build_evidence_table(target, deletes=deletes, current=current, gaps=gaps, snapshot_time=None)

    assert table.conclusion is RestoreConclusion.CURRENT_SAME_NAME_ONLY
    assert table.rows_for(EvidenceClaim.OLD_GENERATION_ABSENT)
    assert any("order was not guessed" in note for note in table.notes)


def test_replay_is_coalesced_and_conflicting_replay_is_never_ordered() -> None:
    deletes = [
        DeleteEvent(Generation(4, 1), "case.docx", usn=77),
        DeleteEvent(Generation(4, 2), "case.docx", usn=77),
    ]
    current = [CurrentRecord(Generation(4, 3), "case.docx", in_use=True, attributes_readable=True)]
    table = build_evidence_table(
        "case.docx",
        deletes=deletes,
        current=current,
        snapshot_time=datetime.fromisoformat("2026-11-20T10:00:00+00:00"),
    )

    assert table.conclusion is RestoreConclusion.CURRENT_SAME_NAME_ONLY
    rows = table.rows_for(EvidenceClaim.DELETE_OBSERVED)
    assert len(rows) == 2
    for row in rows:
        assert CAVEAT_USN_CONFLICT in row.caveats
        assert CAVEAT_ORDER_UNPROVEN in row.caveats


def test_unreadable_mft_record_does_not_prove_absence() -> None:
    table = build_evidence_table(
        "case.docx",
        deletes=[
            DeleteEvent(
                Generation(4, 1),
                "case.docx",
                timestamp=datetime.fromisoformat("2026-11-20T08:00:00+00:00"),
            )
        ],
        current=[CurrentRecord(Generation(4, 2), None, in_use=True, attributes_readable=False)],
        snapshot_time=datetime.fromisoformat("2026-11-20T10:00:00+00:00"),
    )

    assert table.conclusion is RestoreConclusion.DELETE_OBSERVED_WITHOUT_CURRENT
    assert not table.rows_for(EvidenceClaim.OLD_GENERATION_ABSENT)
    assert any("unreadable" in note for note in table.notes)


def test_delete_without_clear_generation_cannot_prove_absence() -> None:
    table = build_evidence_table(
        "case.docx",
        deletes=[DeleteEvent(Generation(4, 0), "case.docx")],
        current=[CurrentRecord(Generation(4, 2), "case.docx", in_use=True, attributes_readable=True)],
        snapshot_time=datetime.fromisoformat("2026-11-20T10:00:00+00:00"),
    )

    assert table.conclusion is RestoreConclusion.CURRENT_SAME_NAME_ONLY
    assert not table.rows_for(EvidenceClaim.OLD_GENERATION_ABSENT)
    assert any("Generation 0 cannot be shown absent" in note for note in table.notes)


def test_gaps_are_only_what_the_caller_supplies() -> None:
    table = build_evidence_table(
        "case.docx",
        deletes=[
            DeleteEvent(Generation(4, 1), "case.docx", usn=1000),
            DeleteEvent(Generation(4, 1), "case.docx", usn=9000),
        ],
        current=[CurrentRecord(Generation(4, 2), "case.docx", in_use=True, attributes_readable=True)],
    )

    assert table.gaps == ()
    assert not any(caveat.startswith("inside_caller_attested_gap") for row in table.rows for caveat in row.caveats)


def test_delete_event_from_usn_record_keeps_explicit_generation() -> None:
    data = bytes.fromhex(
        "5800000002000000c100000000000100bf000000000001002003010000000000"
        "6252641a86a4d7010383008000000000000000002000000018003c0069007300"
        "2d00310035005000320036002e0074006d00700000000000"
    )
    record = UsnRecord(None, BytesIO(data), 0)
    event = DeleteEvent.from_usn_record(record)

    assert event is not None
    assert event.name == "is-15P26.tmp"
    assert event.identity == Generation(0xC1, 1)


def test_collect_from_ntfs_reads_journal_and_mft() -> None:
    usn_data = bytes.fromhex(
        "5800000002000000c100000000000100bf000000000001002003010000000000"
        "6252641a86a4d7010383008000000000000000002000000018003c0069007300"
        "2d00310035005000320036002e0074006d00700000000000"
    )
    usn_record = UsnRecord(None, BytesIO(usn_data), 0)

    mft_record = SimpleNamespace(
        segment=7,
        header=SimpleNamespace(SequenceNumber=4, Flags=FILE_RECORD_SEGMENT_IN_USE),
        attributes={ATTRIBUTE_TYPE_CODE.STANDARD_INFORMATION: []},
        filename="case.docx",
        full_paths=lambda: ["\\case.docx"],
    )
    ntfs = SimpleNamespace(
        usnjrnl=SimpleNamespace(records=lambda: iter([usn_record])),
        mft=SimpleNamespace(segments=lambda: iter([mft_record])),
    )

    deletes, current = collect_from_ntfs(ntfs)

    assert [event.name for event in deletes] == ["is-15P26.tmp"]
    assert [record.identity for record in current] == [Generation(7, 4)]
    assert current[0].name == "case.docx"
    assert current[0].attributes_readable
