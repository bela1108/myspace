from __future__ import annotations

import argparse
import hashlib
import io
import json
import random
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any
from uuid import UUID

from dissect.etl import manifest
from dissect.etl.c_etl import c_etl
from dissect.etl.etl import ETL
from dissect.etl.exceptions import NoMoreEventsError

from .testutils import FIRST_BUFFER

if TYPE_CHECKING:
    from collections.abc import Sequence


DEFAULT_SEED = 20261201
DEFAULT_RECORD_COUNT = 5
ALIGNMENT = 8
TRAILING_FILL = 0xFF

BUFFER_HEADER_SIZE = len(c_etl.BufferHeader)
BUFFER_SIZE_OFFSET = 0x00
BUFFER_SAVED_OFFSET = 0x04
BUFFER_CURRENT_OFFSET = 0x08
BUFFER_FILLED_OFFSET = 0x30

LOGFILE_RECORD_SIZE = int.from_bytes(
    FIRST_BUFFER[BUFFER_HEADER_SIZE + 4 : BUFFER_HEADER_SIZE + 6],
    "little",
)
LOGFILE_PAYLOAD_OFFSET = 0x20
LOGFILE_BUFFER_SIZE_OFFSET = 0x00
LOGFILE_BUFFERS_WRITTEN_OFFSET = 0x24
LOGFILE_TIME_DELTA = int.from_bytes(
    FIRST_BUFFER[BUFFER_HEADER_SIZE + 0x10 : BUFFER_HEADER_SIZE + 0x18],
    "little",
)

EVENT_HEADER_MARKER = 0xC012
EVENT_HEADER_MINIMAL_SIZE = 0x50
EVENT_TRACE_HEADER_MARKER = 0xC00A
EVENT_TRACE_HEADER_MINIMAL_SIZE = 0x30

_BUFFER_HEADER_TEMPLATE = bytes(FIRST_BUFFER[:BUFFER_HEADER_SIZE])
_LOGFILE_RECORD_TEMPLATE = bytes(FIRST_BUFFER[BUFFER_HEADER_SIZE : BUFFER_HEADER_SIZE + LOGFILE_RECORD_SIZE])


def align_up(value: int) -> int:
    return (value + ALIGNMENT - 1) & ~(ALIGNMENT - 1)


@dataclass(frozen=True)
class LogicalRecord:
    seq: int
    kind: str
    provider_id: UUID
    event_id: int
    time_delta: int
    thread_id: int
    process_id: int
    payload: bytes
    raw: bytes

    @property
    def aligned_size(self) -> int:
        return align_up(len(self.raw))


@dataclass(frozen=True)
class Placement:
    seq: int
    record_offset: int
    raw_size: int
    aligned_size: int


@dataclass(frozen=True)
class Frame:
    name: str
    buffer_size: int
    placements: tuple[tuple[Placement, ...], ...]
    data: bytes


@dataclass(frozen=True)
class Observation:
    seq: int
    fields: dict[str, Any]
    buffer_index: int
    record_offset: int
    buffer_file_offset: int
    record_file_offset: int
    payload_file_offset: int


@dataclass(frozen=True)
class Pair:
    seed: int
    records: tuple[LogicalRecord, ...]
    frame_a: Frame
    frame_b: Frame

    @property
    def frames(self) -> tuple[Frame, Frame]:
        return self.frame_a, self.frame_b


def _unused_provider(rng: random.Random) -> UUID:
    while True:
        provider = UUID(int=rng.getrandbits(128), version=4)
        try:
            manifest.lookup(provider)
        except Exception:
            return provider


def generate_records(seed: int, count: int = DEFAULT_RECORD_COUNT) -> tuple[LogicalRecord, ...]:
    rng = random.Random(seed)
    records = []
    time_delta = LOGFILE_TIME_DELTA

    for seq in range(1, count + 1):
        kind = "event" if seq % 2 else "trace"
        provider = _unused_provider(rng)
        event_id = rng.randrange(1, 0x1000)
        thread_id = rng.randrange(1, 0x10000)
        process_id = rng.randrange(1, 0x10000)
        time_delta += rng.randrange(1, 512)

        payload = struct.pack("<I", seq) + rng.randbytes(rng.randrange(8, 41) - 4)

        if kind == "event":
            header = c_etl.EventHeader()
            header.Size = EVENT_HEADER_MINIMAL_SIZE + len(payload)
            header.Marker = EVENT_HEADER_MARKER
            header.Flags = 0
            header.EventProperty = 0
            header.ThreadId = thread_id
            header.ProcessId = process_id
            header.TimeDelta = time_delta
            header.ProviderId = provider.bytes
            header.Id = event_id
            header.Version = 1
            header.Channel = 0
            header.Level = rng.randrange(2, 6)
            header.OpCode = rng.randrange(1, 16)
            header.Task = 0
            header.Keywords = 0
            header.ProcessorTime = rng.randrange(0, 100_000)
            header.ActivityId = rng.randbytes(16)
        else:
            header = c_etl.EventTraceHeader()
            header.Size = EVENT_TRACE_HEADER_MINIMAL_SIZE + len(payload)
            header.Marker = EVENT_TRACE_HEADER_MARKER
            header.Version = rng.randrange(0, 3)
            header.ThreadId = thread_id
            header.ProcessId = process_id
            header.TimeDelta = time_delta
            header.ProviderId = provider.bytes_le
            header.KernelTime = rng.randrange(0, 10_000)
            header.UserTime = rng.randrange(0, 10_000)

        raw = bytes(header.dumps()) + payload
        records.append(
            LogicalRecord(
                seq=seq,
                kind=kind,
                provider_id=provider,
                event_id=event_id,
                time_delta=time_delta,
                thread_id=thread_id,
                process_id=process_id,
                payload=payload,
                raw=raw,
            )
        )

    return tuple(records)


def _buffer_header(buffer_size: int) -> bytes:
    header = bytearray(_BUFFER_HEADER_TEMPLATE)
    for offset in (BUFFER_SIZE_OFFSET, BUFFER_SAVED_OFFSET, BUFFER_CURRENT_OFFSET, BUFFER_FILLED_OFFSET):
        struct.pack_into("<I", header, offset, buffer_size)
    return bytes(header)


def _logfile_record(buffer_size: int, buffer_count: int) -> bytes:
    record = bytearray(_LOGFILE_RECORD_TEMPLATE)
    struct.pack_into(
        "<I",
        record,
        LOGFILE_PAYLOAD_OFFSET + LOGFILE_BUFFER_SIZE_OFFSET,
        buffer_size,
    )
    struct.pack_into(
        "<I",
        record,
        LOGFILE_PAYLOAD_OFFSET + LOGFILE_BUFFERS_WRITTEN_OFFSET,
        buffer_count,
    )
    return bytes(record)


def pack_frame(records: Sequence[LogicalRecord], buffer_size: int, name: str) -> Frame:
    data_capacity = buffer_size - BUFFER_HEADER_SIZE
    if data_capacity < LOGFILE_RECORD_SIZE:
        raise ValueError(f"buffer size {buffer_size:#x} cannot hold the logfile record")

    buffers: list[bytearray] = [bytearray(_logfile_record(buffer_size, 0))]
    placements: list[list[Placement]] = [[]]
    offset = LOGFILE_RECORD_SIZE

    for record in records:
        if record.aligned_size > data_capacity:
            raise ValueError(f"record {record.seq} does not fit in buffer size {buffer_size:#x}")

        if offset + record.aligned_size > data_capacity:
            buffers[-1].extend(bytes([TRAILING_FILL]) * (data_capacity - len(buffers[-1])))
            buffers.append(bytearray())
            placements.append([])
            offset = 0

        placements[-1].append(
            Placement(
                seq=record.seq,
                record_offset=offset,
                raw_size=len(record.raw),
                aligned_size=record.aligned_size,
            )
        )
        buffers[-1].extend(record.raw)
        buffers[-1].extend(bytes(record.aligned_size - len(record.raw)))
        offset += record.aligned_size

    buffers[-1].extend(bytes([TRAILING_FILL]) * (data_capacity - len(buffers[-1])))
    buffers[0][:LOGFILE_RECORD_SIZE] = _logfile_record(buffer_size, len(buffers))

    data = b"".join(_buffer_header(buffer_size) + bytes(buffer) for buffer in buffers)
    return Frame(
        name=name,
        buffer_size=buffer_size,
        placements=tuple(tuple(placements_for_buffer) for placements_for_buffer in placements),
        data=data,
    )


def _frame_signature(frame: Frame) -> tuple[tuple[int, ...], ...]:
    return tuple(tuple(placement.seq for placement in buffer) for buffer in frame.placements)


def find_minimal_framing_pair(records: Sequence[LogicalRecord]) -> tuple[int, int]:
    min_size = align_up(BUFFER_HEADER_SIZE + LOGFILE_RECORD_SIZE)
    max_size = align_up(BUFFER_HEADER_SIZE + LOGFILE_RECORD_SIZE + sum(record.aligned_size for record in records))
    sizes = list(range(min_size, max_size + 1, ALIGNMENT))
    frames = {size: pack_frame(records, size, f"frame_{size:#x}") for size in sizes}

    best: tuple[int, int] | None = None
    for index, frame_a in enumerate(sizes):
        if len(frames[frame_a].placements) < 2:
            continue

        signature_a = _frame_signature(frames[frame_a])
        for frame_b in sizes[index + 1 :]:
            if best is not None and frame_b - frame_a > best[1] - best[0]:
                break

            if len(frames[frame_b].placements) < 2:
                continue

            if signature_a != _frame_signature(frames[frame_b]):
                if best is None or frame_b - frame_a < best[1] - best[0]:
                    best = (frame_a, frame_b)
                break

    if best is None:
        raise ValueError("record stream does not produce two distinct multi-buffer framings")

    return best


def build_pair(seed: int = DEFAULT_SEED, count: int = DEFAULT_RECORD_COUNT) -> Pair:
    records = generate_records(seed, count)
    frame_a_size, frame_b_size = find_minimal_framing_pair(records)
    return Pair(
        seed=seed,
        records=records,
        frame_a=pack_frame(records, frame_a_size, "frame_a"),
        frame_b=pack_frame(records, frame_b_size, "frame_b"),
    )


def _jsonable(value: Any) -> Any:
    if isinstance(value, dict):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).hex()
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _record_fields(record: Any) -> dict[str, Any]:
    header = record.header
    payload = bytes(header.payload)
    seq = struct.unpack_from("<I", payload)[0]
    return {
        "seq": seq,
        "header_type": int(header._marker.header_type),
        "marker": header.marker,
        "size": header.size,
        "version": header.version,
        "provider_id": str(header.provider_id),
        "timestamp": header.timestamp.isoformat(),
        "event_id": getattr(header.header, "Id", None),
        "opcode": getattr(header, "opcode", None),
        "additional": _jsonable(header.additional_header_fields()),
        "payload_hex": payload.hex(),
    }


def parse_frame(frame: Frame) -> list[Observation]:
    expected_sequences = {placement.seq for buffer in frame.placements for placement in buffer}
    etl = ETL(io.BytesIO(frame.data))
    observations = []

    for buffer_index in range(etl.logfile_header.buffers_written):
        buffer = etl.buffer(buffer_index)
        offset = 0

        while offset < buffer.filled_bytes:
            try:
                record = buffer.read_record(offset)
            except (EOFError, NoMoreEventsError):
                break

            fields = _record_fields(record)
            if fields["seq"] in expected_sequences:
                record_file_offset = buffer.offset + BUFFER_HEADER_SIZE + offset
                observations.append(
                    Observation(
                        seq=fields["seq"],
                        fields=fields,
                        buffer_index=buffer_index,
                        record_offset=offset,
                        buffer_file_offset=buffer.offset,
                        record_file_offset=record_file_offset,
                        payload_file_offset=record_file_offset + record.header.minimal_size,
                    )
                )

            offset += record.aligned_size

    return observations


def _observation_dict(observation: Observation) -> dict[str, Any]:
    return {
        "seq": observation.seq,
        "fields": observation.fields,
        "buffer_index": observation.buffer_index,
        "record_offset": observation.record_offset,
        "buffer_file_offset": observation.buffer_file_offset,
        "record_file_offset": observation.record_file_offset,
        "payload_file_offset": observation.payload_file_offset,
    }


def _coordinate(observation: Observation) -> tuple[int, int, int, int]:
    return (
        observation.buffer_index,
        observation.record_offset,
        observation.record_file_offset,
        observation.payload_file_offset,
    )


def _frame_dict(frame: Frame, observations: list[Observation]) -> dict[str, Any]:
    return {
        "buffer_size": frame.buffer_size,
        "buffer_count": len(frame.placements),
        "file_size": len(frame.data),
        "sha256": hashlib.sha256(frame.data).hexdigest(),
        "layout": [
            [
                {
                    "seq": placement.seq,
                    "record_offset": placement.record_offset,
                    "raw_size": placement.raw_size,
                    "aligned_size": placement.aligned_size,
                }
                for placement in buffer
            ]
            for buffer in frame.placements
        ],
        "observations": [_observation_dict(observation) for observation in observations],
    }


def build_manifest(pair: Pair) -> dict[str, Any]:
    observations_a = parse_frame(pair.frame_a)
    observations_b = parse_frame(pair.frame_b)
    changed_coordinates = [
        observation_a.seq
        for observation_a, observation_b in zip(observations_a, observations_b, strict=True)
        if _coordinate(observation_a) != _coordinate(observation_b)
    ]

    return {
        "schema": "dissect.etl/rebuffer-regression/v1",
        "seed": pair.seed,
        "record_count": len(pair.records),
        "alignment": ALIGNMENT,
        "trailing_fill": TRAILING_FILL,
        "logical_records": [
            {
                "seq": record.seq,
                "kind": record.kind,
                "raw_size": len(record.raw),
                "aligned_size": record.aligned_size,
                "provider_id": str(record.provider_id),
                "event_id": record.event_id,
                "time_delta": record.time_delta,
                "thread_id": record.thread_id,
                "process_id": record.process_id,
                "payload_hex": record.payload.hex(),
            }
            for record in pair.records
        ],
        "frames": {
            pair.frame_a.name: _frame_dict(pair.frame_a, observations_a),
            pair.frame_b.name: _frame_dict(pair.frame_b, observations_b),
        },
        "pair_difference": {
            "buffer_size": [pair.frame_a.buffer_size, pair.frame_b.buffer_size],
            "buffer_size_delta": pair.frame_b.buffer_size - pair.frame_a.buffer_size,
            "changed_coordinates": changed_coordinates,
            "minimality": "smallest buffer-size delta with a different record-to-buffer layout",
        },
        "replay": "python tests/data/rebuffer/replay.py",
    }


def _format_hex(data: bytes) -> str:
    encoded = data.hex()
    return "\n".join(encoded[index : index + 64] for index in range(0, len(encoded), 64)) + "\n"


def write_samples(pair: Pair, output_dir: Path) -> dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)
    for frame in pair.frames:
        (output_dir / f"{frame.name}.etl.hex").write_text(_format_hex(frame.data))

    manifest_data = build_manifest(pair)
    (output_dir / "manifest.json").write_text(json.dumps(manifest_data, indent=2, sort_keys=True) + "\n")
    return manifest_data


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate the ETL re-buffering regression pair")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--records", type=int, default=DEFAULT_RECORD_COUNT)
    parser.add_argument("--output", type=Path, default=Path(__file__).parent / "data" / "rebuffer")
    args = parser.parse_args(argv)

    pair = build_pair(args.seed, args.records)
    manifest_data = write_samples(pair, args.output)
    sys.stdout.write(
        f"wrote {args.output} "
        f"(buffer sizes {pair.frame_a.buffer_size:#x} and {pair.frame_b.buffer_size:#x}, "
        f"moved {len(manifest_data['pair_difference']['changed_coordinates'])}/{len(pair.records)} records)\n"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
