import datetime
import json
import os
import struct
import subprocess
import sys

from Evtx.Evtx import Evtx
from Evtx.Forensics import build_evidence_manifest, verify_manifest, write_evidence_bundle
from Evtx.Nodes import NameStringNode, RootNode, TemplateNode


CHUNK_OFFSET = 0x10000
TEMPLATE_ID = 0x11223344


class DummyChunk:
    def __init__(self, buf):
        self._buf = buf
        self._offset = CHUNK_OFFSET
        self._templates = {}

    def offset(self):
        return CHUNK_OFFSET

    def add_string(self, offset, parent=None):
        return NameStringNode(self._buf, self.offset() + offset, self, parent or self)

    def add_template(self, offset, parent=None):
        node = TemplateNode(self._buf, self.offset() + offset, self, parent or self)
        self._templates[offset] = node
        return node

    def templates(self):
        return self._templates


class DummyRecord:
    def __init__(self, buf, chunk, record_number, root_relative_offset, size):
        self._buf = buf
        self._chunk = chunk
        self._record_number = record_number
        self._root_relative_offset = root_relative_offset
        self._size = size

    def offset(self):
        return self._chunk.offset() + self._root_relative_offset

    def record_num(self):
        return self._record_number

    def timestamp(self):
        return datetime.datetime(2026, 12, 2, tzinfo=datetime.timezone.utc)

    def size(self):
        return self._size

    def root(self):
        return RootNode(self._buf, self.offset(), self._chunk, self)


def write_name_string(buf, relative_offset, value):
    encoded = value.encode("utf-16le")
    absolute_offset = CHUNK_OFFSET + relative_offset
    struct.pack_into("<IHH", buf, absolute_offset, 0, 0, len(value))
    buf[absolute_offset + 8 : absolute_offset + 8 + len(encoded)] = encoded


def write_template(buf, relative_offset, data, string_relative_offset):
    absolute_offset = CHUNK_OFFSET + relative_offset
    struct.pack_into("<II", buf, absolute_offset, 0, TEMPLATE_ID)
    buf[absolute_offset + 8 : absolute_offset + 24] = b"\x00" * 16
    struct.pack_into("<I", buf, absolute_offset + 20, len(data))
    struct.pack_into("<BHII", buf, absolute_offset + 24, 0x01, 0, len(data), string_relative_offset)
    buf[absolute_offset + 24 : absolute_offset + 24 + len(data)] = data
    struct.pack_into("<I", buf, absolute_offset + 31, string_relative_offset)


def write_record(buf, record_relative_offset, template_relative_offset):
    absolute_offset = CHUNK_OFFSET + record_relative_offset
    struct.pack_into("<BBII", buf, absolute_offset, 0x0C, 0, TEMPLATE_ID, template_relative_offset)
    buf[absolute_offset + 10] = 0x00
    struct.pack_into("<I", buf, absolute_offset + 11, 0)


def build_same_template_id_records():
    buf = bytearray(CHUNK_OFFSET + 0x1200)
    chunk = DummyChunk(buf)

    first_string_offset = 0x10
    second_string_offset = 0x22
    write_name_string(buf, first_string_offset, "Alpha")
    write_name_string(buf, second_string_offset, "Bravo")

    first_template_data = bytearray(
        b"\x01" + b"\x00" * 10 + bytes([0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
    )
    second_template_data = bytearray(
        b"\x01" + b"\x00" * 10 + bytes([0x00, 0x02, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
    )
    first_template_offset = 0x200
    second_template_offset = 0x280
    write_template(buf, first_template_offset, first_template_data, first_string_offset)
    write_template(buf, second_template_offset, second_template_data, second_string_offset)
    chunk.add_template(first_template_offset)
    chunk.add_template(second_template_offset)

    first_record_offset = 0x300
    second_record_offset = 0x400
    write_record(buf, first_record_offset, first_template_offset)
    write_record(buf, second_record_offset, second_template_offset)

    return [
        DummyRecord(buf, chunk, 1, first_record_offset, 15),
        DummyRecord(buf, chunk, 2, second_record_offset, 15),
    ]


def fragment_by_type(manifest, fragment_type, chunk_relative_offset):
    return next(
        fragment
        for fragment in manifest["fragments"]
        if fragment["type"] == fragment_type and fragment["chunk_relative_offset"] == chunk_relative_offset
    )


def test_same_template_id_keeps_separate_dependencies(tmp_path):
    source_path = tmp_path / "sample.evtx"
    source_path.write_bytes(bytes(build_same_template_id_records()[0]._buf))

    manifest = build_evidence_manifest(build_same_template_id_records())
    first_template = fragment_by_type(manifest, "template", 0x200)
    second_template = fragment_by_type(manifest, "template", 0x280)
    first_string = fragment_by_type(manifest, "name_string", 0x10)
    second_string = fragment_by_type(manifest, "name_string", 0x22)

    assert first_template["metadata"]["template_id"] == second_template["metadata"]["template_id"]
    assert first_template["sha256"] != second_template["sha256"]
    assert first_string["metadata"]["string"] == "Alpha"
    assert second_string["metadata"]["string"] == "Bravo"

    first_event, second_event = manifest["events"]
    assert set(first_event["required_fragments"]) == {
        "chunk-0-record-00000300",
        "chunk-0-template-00000200",
        "chunk-0-name_string-00000010",
    }
    assert set(second_event["required_fragments"]) == {
        "chunk-0-record-00000400",
        "chunk-0-template-00000280",
        "chunk-0-name_string-00000022",
    }

    source_result = verify_manifest(manifest, str(source_path))
    assert source_result == {"ok": True, "errors": []}

    bundle_dir = tmp_path / "bundle"
    manifest_path = write_evidence_bundle(manifest, str(bundle_dir), source_path=str(source_path))
    bundle_manifest = json.loads((bundle_dir / "evidence_manifest.json").read_text(encoding="utf-8"))
    bundle_result = verify_manifest(bundle_manifest, bundle_dir=str(bundle_dir))
    assert bundle_result == {"ok": True, "errors": []}
    assert os.path.exists(manifest_path)
    assert verify_manifest(manifest)["ok"] is False


def test_evidence_manifest_cli_builds_and_verifies(tmp_path):
    source_path = os.path.join(os.path.dirname(__file__), "data", "issue_38.evtx")
    bundle_dir = tmp_path / "bundle"

    build = subprocess.run(
        [
            sys.executable,
            "-m",
            "evtx_scripts.evtx_evidence_manifest",
            "build",
            str(source_path),
            "-r",
            "1",
            "-o",
            str(bundle_dir),
        ],
        cwd=os.getcwd(),
        capture_output=True,
        text=True,
        check=True,
    )
    assert build.stdout.strip() == str(bundle_dir / "evidence_manifest.json")

    verify = subprocess.run(
        [
            sys.executable,
            "-m",
            "evtx_scripts.evtx_evidence_manifest",
            "verify",
            str(bundle_dir / "evidence_manifest.json"),
            "--bundle-dir",
            str(bundle_dir),
        ],
        cwd=os.getcwd(),
        capture_output=True,
        text=True,
        check=True,
    )
    assert "verified 31 fragment(s)" in verify.stdout


def test_optional_metadata_can_be_omitted():
    manifest = build_evidence_manifest(build_same_template_id_records(), include_metadata=False)

    assert "sha256" not in manifest["source"]
    assert all("metadata" not in fragment for fragment in manifest["fragments"])
    assert all("metadata" not in event for event in manifest["events"])


def test_manifest_keeps_contained_logical_dependencies():
    source_path = os.path.join(os.path.dirname(__file__), "data", "issue_38.evtx")
    with Evtx(source_path) as log:
        manifest = build_evidence_manifest(log.records(), source_path)

    event = manifest["events"][0]
    assert len(event["required_fragments"]) == 31
    assert sum(1 for fragment in manifest["fragments"] if not fragment["contained_by_fragments"]) == 1
