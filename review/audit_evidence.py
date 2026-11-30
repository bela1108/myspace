from __future__ import annotations

import io
import json
import struct
from datetime import datetime, timedelta, timezone

from dissect.eventlog.bxml import BxmlSub
from dissect.eventlog.evt.c_evt import c_evt
from dissect.eventlog.evt.evt import DIRTY_NEEDLE, Evt, find_needle
from dissect.eventlog.evtx import Evtx
from dissect.eventlog.evtx.c_evtx import c_evtx

ROOT = __file__.rsplit("/review/", 1)[0]


def materialized(value):
    return value.get() if isinstance(value, BxmlSub) else value


def iso(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat()


def evtx_anchors(path: str):
    data = open(path, "rb").read()
    base = 0x1000
    chunk = data[base : base + 0x10000]
    header = c_evtx.EVTX_CHUNK(io.BytesIO(chunk))
    anchors = {}
    offset = 512
    while offset < header.free_space_offset:
        signature, size = struct.unpack("<II", chunk[offset : offset + 8])
        if signature != 0x2A2A:
            break
        record_id, time_written = struct.unpack("<QQ", chunk[offset + 8 : offset + 24])
        anchors[record_id] = {
            "file_offset": hex(base + offset),
            "size": size,
            "header_time_written": iso(
                datetime(1601, 1, 1, tzinfo=timezone.utc)
                + timedelta(microseconds=time_written / 10)
            ),
        }
        offset += size
    meta = {
        "chunk_offset": hex(base),
        "next_record_id": c_evtx.EVTX_HEADER(io.BytesIO(data)).next_record_id,
        "chunk_first_record_nr": header.first_record_nr,
        "chunk_last_record_nr": header.last_record_nr,
        "free_space_offset": hex(header.free_space_offset),
        "last_record_offset": hex(header.last_record_offset),
    }
    return anchors, meta


def audit_evtx(path: str):
    anchors, meta = evtx_anchors(path)
    with open(path, "rb") as handle:
        records = [
            {key: materialized(value) for key, value in record.items()}
            for record in Evtx(handle)
        ]
    rows = []
    previous = None
    for record in records:
        timestamp = record["TimeCreated_SystemTime"]
        anchor = anchors[record["EventRecordID"]]
        rows.append(
            {
                "record_id": record["EventRecordID"],
                "time": iso(timestamp),
                "provider": record["Provider_Name"],
                "channel": record["Channel"],
                "computer": record["Computer"],
                "event_id": record["EventID"],
                "level": record["Level"],
                "task": record["Task"],
                "opcode": record["Opcode"],
                "keywords": record["Keywords"],
                "delta_from_previous": None if previous is None else (timestamp - previous).total_seconds(),
                "anchor": anchor,
            }
        )
        previous = timestamp
    return {"file": path, "format": "EVTX", "meta": meta, "records": rows}


def evt_anchor_map(path: str, start_offset: int, end_offset: int):
    anchors = {}
    with open(path, "rb") as handle:
        handle.seek(start_offset)
        position = start_offset
        while position < end_offset:
            record = c_evt.EVENTLOGRECORD(handle)
            anchors[record.RecordNumber] = {
                "file_offset": hex(position),
                "size": record.Length,
            }
            position += record.Length
            handle.seek(position)
    return anchors


def audit_evt(path: str):
    with open(path, "rb") as handle:
        header = c_evt.EVENTLOGHEADER(handle)
        dirty = bool(header.Flags & c_evt.ELF_LOGFILE_HEADER_DIRTY)
        floating_eof = None
        if dirty:
            for offset in find_needle(handle, DIRTY_NEEDLE):
                handle.seek(offset)
                eof = c_evt.EVENTLOGEOF(handle)
                floating_eof = {
                    "offset": hex(offset),
                    "begin_record": eof.BeginRecord,
                    "end_record": eof.EndRecord,
                    "current_record_number": eof.CurrentRecordNumber,
                    "oldest_record_number": eof.OldestRecordNumber,
                }
                break
            start = floating_eof["begin_record"]
            end = floating_eof["end_record"]
        else:
            start = header.StartOffset
            end = header.EndOffset
        anchors = evt_anchor_map(path, start, end)
        handle.seek(0)
        parsed = list(Evt(handle))
    rows = []
    previous = None
    for record in parsed:
        timestamp = record.TimeGenerated
        rows.append(
            {
                "record_id": record.RecordNumber,
                "time": iso(timestamp),
                "provider": record.SourceName,
                "computer": record.Computername,
                "event_id": record.EventID,
                "event_type": record.EventType,
                "category": record.EventCategory,
                "delta_from_previous": None
                if previous is None
                else (timestamp - previous).total_seconds(),
                "anchor": anchors[record.RecordNumber],
            }
        )
        previous = timestamp
    meta = {
        "dirty": dirty,
        "header_start_offset": header.StartOffset,
        "header_end_offset": header.EndOffset,
        "header_current_record_number": header.CurrentRecordNumber,
        "header_oldest_record_number": header.OldestRecordNumber,
        "effective_start_offset": start,
        "effective_end_offset": end,
        "floating_eof": floating_eof,
    }
    return {"file": path, "format": "EVT", "meta": meta, "records": rows}


def main():
    result = {
        "evtx": audit_evtx(f"{ROOT}/tests/_data/TestLogX.evtx"),
        "evt_clean": audit_evt(f"{ROOT}/tests/_data/TestLog.evt"),
        "evt_dirty": audit_evt(f"{ROOT}/tests/_data/TestLog-dirty.evt"),
    }
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
