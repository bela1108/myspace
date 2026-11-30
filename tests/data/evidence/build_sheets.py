"""Build the sealed virtual sampling sheets used by the evidence tests.

Run from the repository root:

    python tests/data/evidence/build_sheets.py

The generated sheets intentionally use a relative source path so the
provenance remains portable.  Each sheet is sealed over its canonical JSON
payload by :func:`Evtx.evidence.seal_sheet`.
"""

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.abspath(os.path.join(HERE, "..", "..", ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from Evtx.evidence import SourceIndex, seal_sheet  # noqa: E402

SOURCE_RELATIVE = "../security.evtx"
SOURCE_PATH = os.path.abspath(os.path.join(HERE, SOURCE_RELATIVE))
RULE = {
    "id": "SAME-PERIOD-SECURITY-20160708",
    "version": 1,
    "period": {"start": "2016-07-08T18:12:51Z", "end": "2016-07-08T18:15:51Z"},
    "selector": "Security/4624,4672,4738",
    "description": "Same-period Security log sampling rule used by both audit groups.",
}


def selection(source_index, selection_id, record_number, auditor):
    record = source_index.get(record_number)
    if record is None:
        raise RuntimeError("record {} not found".format(record_number))
    return {
        "selection_id": selection_id,
        "source": SOURCE_RELATIVE,
        "record_number": record_number,
        "chunk": {
            "index": record.chunk_index,
            "offset": record.chunk_offset,
            "first_record_number": record.chunk_first_record_number,
            "last_record_number": record.chunk_last_record_number,
            "header_checksum": record.chunk_header_checksum,
            "data_checksum": record.chunk_data_checksum,
            "confirmed": record.chunk_confirmed,
        },
        "record": {
            "number": record.record_number,
            "offset": record.record_offset,
            "relative_offset": record.record_relative_offset,
            "size": record.record_size,
            "sha256": record.record_sha256,
            "timestamp": record.timestamp,
            "structure_confirmed": record.record_hash_ok,
        },
        "responsibility": {
            "group": auditor["group"],
            "auditor": auditor["auditor"],
            "selected_at": auditor["selected_at"],
        },
    }


def sheet(sheet_id, group, auditor, selections):
    return {
        "schema": "evtx-sampling-sheet/v1",
        "sheet_id": sheet_id,
        "group": group,
        "auditor": auditor,
        "sampling_rule": RULE,
        "source": SOURCE_RELATIVE,
        "selections": selections,
    }


def write(name, payload):
    path = os.path.join(HERE, name)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(seal_sheet(payload), handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    return path


def main():
    source = SourceIndex(SOURCE_PATH)
    group_a = sheet(
        "AUDIT-A-SEALED-001",
        "A",
        "alice",
        [
            selection(source, "A-001", 22, {"group": "A", "auditor": "alice", "selected_at": "2026-07-08T10:00:00Z"}),
            selection(source, "A-002", 121, {"group": "A", "auditor": "alice", "selected_at": "2026-07-08T10:03:00Z"}),
        ],
    )
    group_b = sheet(
        "AUDIT-B-SEALED-001",
        "B",
        "bob",
        [
            selection(source, "B-001", 22, {"group": "B", "auditor": "bob", "selected_at": "2026-07-08T11:00:00Z"}),
            selection(source, "B-002", 122, {"group": "B", "auditor": "bob", "selected_at": "2026-07-08T11:04:00Z"}),
        ],
    )
    print(write("audit-a.sampling.json", group_a))
    print(write("audit-b.sampling.json", group_b))


if __name__ == "__main__":
    main()
