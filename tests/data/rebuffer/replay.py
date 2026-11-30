#!/usr/bin/env python3
# ruff: noqa: E402, I001
from __future__ import annotations

import argparse
import hashlib
import io
import json
import struct
import sys
from pathlib import Path
from typing import Any
from uuid import UUID

_REPO_ROOT = Path(__file__).resolve().parents[3]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from dissect.etl.c_etl import c_etl
from dissect.etl.etl import ETL
from dissect.etl.exceptions import NoMoreEventsError


BUFFER_HEADER_SIZE = len(c_etl.BufferHeader)
COORDINATE_KEYS = (
    "buffer_index",
    "record_offset",
    "buffer_file_offset",
    "record_file_offset",
    "payload_file_offset",
)


def jsonable(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [jsonable(item) for item in value]
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).hex()
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def read_hex(path: Path) -> bytes:
    return bytes.fromhex("".join(path.read_text().split()))


def record_fields(record: Any) -> dict[str, Any]:
    header = record.header
    payload = bytes(header.payload)
    return {
        "seq": struct.unpack_from("<I", payload)[0],
        "header_type": int(header._marker.header_type),
        "marker": header.marker,
        "size": header.size,
        "version": header.version,
        "provider_id": str(header.provider_id),
        "timestamp": header.timestamp.isoformat(),
        "event_id": getattr(header.header, "Id", None),
        "opcode": getattr(header, "opcode", None),
        "additional": jsonable(header.additional_header_fields()),
        "payload_hex": payload.hex(),
    }


def parse_frame(data: bytes, expected_sequences: set[int]) -> list[dict[str, Any]]:
    etl = ETL(io.BytesIO(data))
    observations = []

    for buffer_index in range(etl.logfile_header.buffers_written):
        buffer = etl.buffer(buffer_index)
        offset = 0

        while offset < buffer.filled_bytes:
            try:
                record = buffer.read_record(offset)
            except (EOFError, NoMoreEventsError):
                break

            fields = record_fields(record)
            if fields["seq"] in expected_sequences:
                record_file_offset = buffer.offset + BUFFER_HEADER_SIZE + offset
                observations.append(
                    {
                        "seq": fields["seq"],
                        "fields": fields,
                        "buffer_index": buffer_index,
                        "record_offset": offset,
                        "buffer_file_offset": buffer.offset,
                        "record_file_offset": record_file_offset,
                        "payload_file_offset": record_file_offset + record.header.minimal_size,
                    }
                )

            offset += record.aligned_size

    return observations


def coordinate(observation: dict[str, Any]) -> tuple[int, ...]:
    return tuple(observation[key] for key in COORDINATE_KEYS)


def replay(manifest_path: Path, extract_dir: Path | None) -> str:
    manifest = json.loads(manifest_path.read_text())
    base_dir = manifest_path.parent
    expected_sequences = {record["seq"] for record in manifest["logical_records"]}
    parsed: dict[str, list[dict[str, Any]]] = {}

    for name in ("frame_a", "frame_b"):
        frame = manifest["frames"][name]
        data = read_hex(base_dir / f"{name}.etl.hex")
        if len(data) != frame["file_size"]:
            raise AssertionError(f"{name}: size mismatch")
        if hashlib.sha256(data).hexdigest() != frame["sha256"]:
            raise AssertionError(f"{name}: sha256 mismatch")

        if extract_dir is not None:
            extract_dir.mkdir(parents=True, exist_ok=True)
            (extract_dir / f"{name}.etl").write_bytes(data)

        observations = parse_frame(data, expected_sequences)
        if [observation["seq"] for observation in observations] != sorted(expected_sequences):
            raise AssertionError(f"{name}: event order mismatch")

        for observed, expected in zip(observations, frame["observations"], strict=True):
            if observed["seq"] != expected["seq"]:
                raise AssertionError(f"{name}: observation sequence mismatch")
            if observed["fields"] != expected["fields"]:
                raise AssertionError(f"{name}: event fields mismatch for record {observed['seq']}")
            if coordinate(observed) != coordinate(expected):
                raise AssertionError(f"{name}: evidence coordinate mismatch for record {observed['seq']}")

        parsed[name] = observations

    frame_a = manifest["frames"]["frame_a"]
    frame_b = manifest["frames"]["frame_b"]
    changed_coordinates = [
        observation_a["seq"]
        for observation_a, observation_b in zip(parsed["frame_a"], parsed["frame_b"], strict=True)
        if coordinate(observation_a) != coordinate(observation_b)
    ]

    if [observation["fields"] for observation in parsed["frame_a"]] != [
        observation["fields"] for observation in parsed["frame_b"]
    ]:
        raise AssertionError("logical event fields changed between framings")
    if changed_coordinates != manifest["pair_difference"]["changed_coordinates"]:
        raise AssertionError("changed-coordinate report mismatch")
    if not changed_coordinates:
        raise AssertionError("framing did not move any evidence coordinates")
    if [frame_a["buffer_size"], frame_b["buffer_size"]] != manifest["pair_difference"]["buffer_size"]:
        raise AssertionError("framing difference mismatch")

    return (
        f"replay ok: {frame_a['buffer_size']:#x} vs {frame_b['buffer_size']:#x} bytes, "
        f"{len(changed_coordinates)}/{len(expected_sequences)} evidence coordinates moved, "
        f"all {len(expected_sequences)} logical events identical"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Replay the ETL re-buffering regression pair")
    parser.add_argument("--manifest", type=Path, default=Path(__file__).with_name("manifest.json"))
    parser.add_argument("--extract", type=Path, help="write the decoded .etl sample pair to this directory")
    args = parser.parse_args()

    sys.stdout.write(replay(args.manifest, args.extract) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
