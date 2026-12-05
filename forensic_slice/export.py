"""Serialization and forensic artifact export for slice query results."""

from __future__ import annotations

import json
import struct
from pathlib import Path
from typing import Iterable, Optional

from forensic_slice.model import (
    SCHEMA_PROVENANCE_MAP,
    Slice,
    SliceReport,
    utc_iso,
)

PCAP_MAGIC_MICRO = 0xA1B2C3D4


def report_to_json(report: SliceReport) -> str:
    return json.dumps(report.to_dict(), ensure_ascii=False, indent=2) + "\n"


def write_report_json(report: SliceReport, path: str | Path) -> Path:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(report_to_json(report), encoding="utf-8")
    return target


def _endian_for_records(records: Iterable) -> str:
    for record in records:
        byteorder = record.location.byteorder
        if byteorder == "big":
            return ">"
        if byteorder == "little":
            return "<"
    return "<"


def write_records_pcap(records: list, path: str | Path) -> Path:
    """Write records back to a classic pcap, preserving record bytes.

    When a record carries its original 16-byte record header and its byte
    order matches the chosen file endianness, the original header bytes are
    copied verbatim together with the captured frame.  Otherwise the header is
    rebuilt with microsecond resolution.
    """
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    endian = _endian_for_records(records)
    linktype = 1
    for record in records:
        if record.location.linktype:
            linktype = int(record.location.linktype)
            break

    with target.open("wb") as handle:
        handle.write(struct.pack(endian + "I", PCAP_MAGIC_MICRO))
        handle.write(struct.pack(endian + "HHIIII", 2, 4, 0, 0, 65535, linktype))
        for record in records:
            frame = record.frame or b""
            header_raw = record.record_header_raw or b""
            record_endian = record.location.byteorder
            same_endian = (record_endian == "big" and endian == ">") or (
                record_endian == "little" and endian == "<"
            )
            if len(header_raw) == 16 and same_endian:
                handle.write(header_raw)
                handle.write(frame)
            else:
                sec = int(record.timestamp)
                frac = int(round((record.timestamp - sec) * 1_000_000))
                if frac >= 1_000_000:
                    sec += 1
                    frac -= 1_000_000
                handle.write(
                    struct.pack(endian + "IIII", sec, frac, len(frame), len(frame))
                )
                handle.write(frame)
    return target


def build_provenance_map(slice_item: Slice, pcap_name: str) -> dict:
    return {
        "schema": SCHEMA_PROVENANCE_MAP,
        "slice_id": slice_item.identity.slice_id,
        "output_pcap": pcap_name,
        "identity": slice_item.identity.to_dict(),
        "record_count": len(slice_item.records),
        "records": [
            {
                "output_index": index,
                "record_id": record.record_id,
                "timestamp": record.timestamp,
                "timestamp_iso": utc_iso(record.timestamp),
                "session_id": record.session_id,
                "session_extractor": record.session_extractor,
                "session_attribution": record.session_attribution,
                "frame_sha256": record.frame_sha256,
                "payload_sha256": record.payload_sha256,
                "selection_rank": record.selection_rank,
                "location": record.location.to_dict(),
                "provenance": record.provenance.to_dict(),
                "flow": record.flow.to_dict() if record.flow else None,
            }
            for index, record in enumerate(slice_item.records, start=1)
        ],
    }


def write_slice_artifacts(slice_item: Slice, out_dir: str | Path) -> dict[str, Path]:
    slices_dir = Path(out_dir) / "slices"
    slices_dir.mkdir(parents=True, exist_ok=True)
    pcap_path = slices_dir / f"{slice_item.identity.slice_id}.pcap"
    map_path = slices_dir / f"{slice_item.identity.slice_id}.provenance.json"
    write_records_pcap(slice_item.records, pcap_path)
    map_path.write_text(
        json.dumps(
            build_provenance_map(slice_item, pcap_path.name),
            ensure_ascii=False,
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    return {"pcap": pcap_path, "provenance": map_path}


def write_query_outputs(report: SliceReport, out_dir: str | Path) -> dict[str, Path]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    report_path = write_report_json(report, out / "slice_report.json")
    artifacts: dict[str, Path] = {"report": report_path}
    for slice_item in report.slices:
        written = write_slice_artifacts(slice_item, out)
        artifacts[slice_item.identity.slice_id] = written["pcap"]
        artifacts[f"{slice_item.identity.slice_id}.provenance"] = written["provenance"]
    return artifacts


def write_concat_artifacts(
    records: list, out_pcap: str | Path, provenance_path: str | Path
) -> tuple[Path, Path]:
    """Write a normalized merged pcap plus an output-order provenance map."""
    pcap_target = write_records_pcap(records, out_pcap)
    map_target = Path(provenance_path)
    map_target.parent.mkdir(parents=True, exist_ok=True)
    mapping = {
        "schema": SCHEMA_PROVENANCE_MAP,
        "output_pcap": pcap_target.name,
        "record_count": len(records),
        "note": "Merged/concatenated export; each output record maps back to its "
        "original source file, 1-based record index and byte offset.",
        "records": [
            {
                "output_index": index,
                "record_id": record.record_id,
                "timestamp": record.timestamp,
                "frame_sha256": record.frame_sha256,
                "location": record.location.to_dict(),
                "provenance": record.provenance.to_dict(),
            }
            for index, record in enumerate(records, start=1)
        ],
    }
    map_target.write_text(
        json.dumps(mapping, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return pcap_target, map_target
