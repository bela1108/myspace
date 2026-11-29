import hashlib
import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pefile
import pe_provenance_review as review


def _align(value, alignment=4):
    return (value + alignment - 1) & ~(alignment - 1)


def _word(value):
    return struct.pack("<H", value)


def _dword(value):
    return struct.pack("<I", value)


def _utf16(value):
    return value.encode("utf-16-le") + b"\0\0"


def _version_block(key, value, value_length, block_type, children=b""):
    body = _word(0) + _word(value_length) + _word(block_type) + _utf16(key)
    body = body.ljust(_align(len(body)), b"\0")
    body += value
    body = body.ljust(_align(len(body)), b"\0")
    body += children
    body = body.ljust(_align(len(body)), b"\0")
    return _word(len(body)) + body[2:]


def _fixed_file_info(file_version, product_version):
    file_ms = (file_version[0] << 16) | file_version[1]
    file_ls = (file_version[2] << 16) | file_version[3]
    product_ms = (product_version[0] << 16) | product_version[1]
    product_ls = (product_version[2] << 16) | product_version[3]
    return struct.pack(
        "<13I",
        0xFEEF04BD,
        0x00010000,
        file_ms,
        file_ls,
        product_ms,
        product_ls,
        0x3F,
        0,
        0x40004,
        1,
        0,
        0,
        0,
    )


def _version_blob(fields, file_version, product_version, language):
    strings = b""
    for key, value in fields:
        strings += _version_block(key, _utf16(value), len(value) + 1, 1)
    table = _version_block("%04X%04X" % (language, 0x04B0), b"", 0, 1, strings)
    string_file_info = _version_block("StringFileInfo", b"", 0, 1, table)
    return _version_block(
        "VS_VERSION_INFO",
        _fixed_file_info(file_version, product_version),
        52,
        0,
        string_file_info,
    )


def _resource_blob(entries):
    """Build a three-level resource tree from (type, name, language, data)."""
    tree = {}
    for type_id, name_id, language, data in entries:
        tree.setdefault(type_id, {}).setdefault(name_id, {})[language] = data

    buffer = bytearray()
    pending_data = []

    def make_directory(children):
        offset = len(buffer)
        buffer.extend(b"\0" * (16 + 8 * len(children)))
        struct.pack_into("<IIHHHH", buffer, offset, 0, 0, 0, 0, 0, len(children))
        for index, (entry_id, target) in enumerate(children):
            field = offset + 16 + index * 8
            if isinstance(target, bytes):
                data_entry = len(buffer)
                buffer.extend(b"\0" * 16)
                pending_data.append((data_entry, target))
                struct.pack_into("<II", buffer, field, entry_id, data_entry)
            else:
                child_offset = make_directory(target)
                struct.pack_into(
                    "<II", buffer, field, entry_id, child_offset | 0x80000000
                )
        return offset

    root_children = []
    for type_id in sorted(tree):
        name_children = []
        for name_id in sorted(tree[type_id]):
            language_children = [
                (language, data)
                for language, data in sorted(tree[type_id][name_id].items())
            ]
            name_children.append((name_id, language_children))
        root_children.append((type_id, name_children))

    make_directory(root_children)
    for data_entry, data in pending_data:
        blob_offset = _align(len(buffer), 4)
        buffer.extend(b"\0" * (blob_offset - len(buffer)))
        struct.pack_into("<IIII", buffer, data_entry, 0x2000 + blob_offset, len(data), 0x4B0, 0)
        buffer.extend(data)
    return bytes(buffer)


def make_pe(
    fields,
    extra_resources=(),
    file_version=(1, 2, 0, 0),
    product_version=(1, 2, 0, 0),
    timestamp=0,
    language=0x0409,
    version_name_id=1,
    padding=b"",
):
    """Build a small PE32+ with a normal .text section and a .rsrc tree."""
    version = _version_blob(fields, file_version, product_version, language)
    resources = [(16, version_name_id, language, version)]
    resources.extend(extra_resources)
    resource_data = _resource_blob(resources)
    resource_raw_size = _align(len(resource_data) + len(padding), 0x200)

    data = bytearray(0x400 + 0x200 + resource_raw_size)
    data[0:2] = b"MZ"
    struct.pack_into("<I", data, 0x3C, 0x80)
    data[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", data, 0x84, 0x8664, 2, timestamp, 0, 0, 0xF0, 0x22)

    optional = 0x98
    struct.pack_into("<H", data, optional, 0x20B)
    struct.pack_into("<I", data, optional + 16, 0x1000)
    struct.pack_into("<I", data, optional + 20, 0x1000)
    struct.pack_into("<Q", data, optional + 24, 0x140000000)
    struct.pack_into("<II", data, optional + 32, 0x1000, 0x200)
    struct.pack_into("<II", data, optional + 56, 0x3000, 0x400)
    struct.pack_into("<II", data, optional + 64, 0, 0x200)
    struct.pack_into("<H", data, optional + 68, 3)
    struct.pack_into("<QQQQ", data, optional + 72, 0x100000, 0x1000, 0x100000, 0x1000)
    struct.pack_into("<I", data, optional + 108, 16)
    struct.pack_into("<II", data, optional + 112 + 16, 0x2000, len(resource_data))

    text_header = optional + 0xF0
    data[text_header : text_header + 8] = b".text\0\0\0"
    struct.pack_into("<IIII", data, text_header + 8, 0x200, 0x1000, 0x200, 0x400)
    struct.pack_into("<I", data, text_header + 36, 0x60000020)

    rsrc_header = text_header + 40
    data[rsrc_header : rsrc_header + 8] = b".rsrc\0\0\0"
    struct.pack_into("<IIII", data, rsrc_header + 8, len(resource_data), 0x2000, resource_raw_size, 0x600)
    struct.pack_into("<I", data, rsrc_header + 36, 0x40000040)

    data[0x400] = 0xC3  # one RET, so the section is genuinely executable
    data[0x600 : 0x600 + len(resource_data)] = resource_data
    data[0x600 + len(resource_data) : 0x600 + len(resource_data) + len(padding)] = padding
    return bytes(data)


DEFAULT_FIELDS = [
    ("CompanyName", "Contoso"),
    ("FileDescription", "Widget Setup"),
    ("FileVersion", "1.2.0.0"),
    ("InternalName", "widget"),
    ("LegalCopyright", "Copyright (C) 2026 Contoso"),
    ("OriginalFilename", "widget.exe"),
    ("ProductName", "Widget"),
    ("ProductVersion", "1.2.0.0"),
]

MANIFEST_XML = (
    b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
    b'<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">\n'
    b'  <assemblyIdentity type="win32" name="Contoso.Widget" version="1.2.0.0" '
    b'processorArchitecture="amd64"/>\n'
    b'  <description>Widget</description>\n'
    b'</assembly>\n'
)


def _fields_with(description):
    return [
        (key, description if key == "FileDescription" else value)
        for key, value in DEFAULT_FIELDS
    ]


def _write_pair(tmp_path, old_data, new_data):
    old_path = tmp_path / "old" / "widget.exe"
    new_path = tmp_path / "new" / "widget.exe"
    old_path.parent.mkdir(parents=True)
    new_path.parent.mkdir(parents=True)
    old_path.write_bytes(old_data)
    new_path.write_bytes(new_data)
    return old_path, new_path


def _approvals(old_snapshot):
    version_resource = next(
        item for item in old_snapshot.resources if item.type_name == "RT_VERSION"
    )
    manifest_resource = next(
        item for item in old_snapshot.resources if item.type_name == "RT_MANIFEST"
    )
    component_source = next(
        item for item in old_snapshot.resources if item.type_name == "RT_RCDATA"
    )
    return [
        {
            "id": "ap-product-name",
            "item": "version:ProductName",
            "value": "Widget",
            "checks": {"version_value": "Widget"},
        },
        {
            "id": "ap-company-name",
            "item": "version:CompanyName",
            "value": "Contoso",
            "checks": {"version_value": "Contoso"},
        },
        {
            "id": "ap-file-identity",
            "item": "file",
            "value": old_snapshot.identity.sha256,
            "checks": {"file_sha256": old_snapshot.identity.sha256},
        },
        {
            "id": "ap-file-name-only",
            "item": "file",
            "value": "widget.exe",
            "checks": {"file_name": "widget.exe"},
        },
        {
            "id": "ap-version-resource",
            "item": "resource:%s" % version_resource.key,
            "value": version_resource.sha256,
            "checks": {"resource_sha256": version_resource.sha256},
        },
        {
            "id": "ap-manifest-resource",
            "item": "resource:%s" % manifest_resource.key,
            "value": manifest_resource.sha256,
            "checks": {"resource_sha256": manifest_resource.sha256},
        },
        {
            "id": "ap-component-source",
            "item": "resource:%s" % component_source.key,
            "value": component_source.sha256,
            "checks": {"resource_sha256": component_source.sha256},
        },
        {
            "id": "ap-file-description",
            "item": "version:FileDescription",
            "value": "Widget Setup",
            "checks": {"version_value": "Widget Setup"},
        },
    ]


def _display_pair():
    old_data = make_pe(
        _fields_with("Widget Setup"),
        [(24, 1, 0x0409, MANIFEST_XML), (10, 1, 0x0409, b"component=widget-core\n")],
    )
    new_data = make_pe(
        _fields_with("Widget Setup Wizard"),
        [(24, 1, 0x0409, MANIFEST_XML), (10, 1, 0x0409, b"component=widget-core\n")],
    )
    return old_data, new_data


def _conflict_pair():
    old_data = make_pe(
        _fields_with("Widget Setup"),
        [
            (24, 1, 0x0409, MANIFEST_XML),
            (10, 1, 0x0409, b"component=widget-core;source=old-line\n"),
        ],
    )
    new_data = make_pe(
        _fields_with("Widget Setup"),
        [
            (24, 1, 0x0409, MANIFEST_XML),
            (10, 1, 0x0409, b"component=widget-core;source=new-line\n"),
        ],
    )
    return old_data, new_data


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def test_display_name_only_receipt(tmp_path):
    old_data, new_data = _display_pair()
    old_path, new_path = _write_pair(tmp_path, old_data, new_data)
    old_digest = _sha(old_data)
    new_digest = _sha(new_data)

    old_snapshot = review.snapshot_file(old_path)
    report = review.offline_compare(old_path, new_path, approvals=_approvals(old_snapshot))

    assert report.kind == "display-name-only"
    assert report.confirmed is True
    assert report.changed_display_fields == ["FileDescription"]
    assert report.changed_non_display_items == []
    assert report.non_version_resource_changes == []
    assert not report.source_conflicts
    assert report.same_name is True
    assert report.same_identity is False

    transferred = {item.approval.approval_id for item in report.transferred()}
    retained = {item.approval.approval_id for item in report.retained()}
    rejected = {item.approval.approval_id for item in report.rejected()}
    assert transferred == {
        "ap-product-name",
        "ap-company-name",
        "ap-manifest-resource",
        "ap-component-source",
    }
    assert retained == {"ap-file-identity", "ap-version-resource", "ap-file-description"}
    assert rejected == {"ap-file-name-only"}

    receipt = report.as_dict()
    assert receipt["receipt"] == "display-name-only"
    assert receipt["confirmed"] is True
    assert receipt["display_name_only"]["changed_display_fields"] == ["FileDescription"]
    assert receipt["approvals"]["transferred"][0]["evidence"]["kind"] == "version"
    assert "name is not file identity" in receipt["file_identity"]["note"]

    text = review.render_receipt(report)
    assert "confirmed exactly one display-name-only change (FileDescription)" in text
    assert "same file name but different SHA-256" in text
    assert "RT_MANIFEST/1/0x0409" in text
    assert "ap-file-name-only" in text
    assert "rejected" in text

    # Reading and comparing must leave both artifacts byte-for-byte intact.
    assert _sha(old_path.read_bytes()) == old_digest
    assert _sha(new_path.read_bytes()) == new_digest


def test_source_conflict_receipt(tmp_path):
    old_data, new_data = _conflict_pair()
    old_path, new_path = _write_pair(tmp_path, old_data, new_data)
    old_digest = _sha(old_data)
    new_digest = _sha(new_data)
    old_snapshot = review.snapshot_file(old_path)
    source_resource = next(
        item for item in old_snapshot.resources if item.type_name == "RT_RCDATA"
    )
    claim = {
        "component": "Contoso.Widget",
        "artifact": "widget.exe",
        "source_artifact": "widget.exe",
        "source_sha256": old_snapshot.identity.sha256,
        "resource": source_resource.key,
        "resource_sha256": source_resource.sha256,
    }

    report = review.offline_compare(
        old_path,
        new_path,
        approvals=_approvals(old_snapshot),
        claims=[claim],
    )

    assert report.kind == "source-conflict"
    assert report.confirmed is False
    codes = {item.code for item in report.source_conflicts}
    assert {
        "same-name-different-file",
        "stale-source-identity",
        "resource-source-digest-mismatch",
        "resource-source-carried-over",
    }.issubset(codes)

    by_id = {
        item.approval.approval_id: item for item in report.approvals
    }
    assert by_id["ap-file-identity"].status == "retained-old"
    assert by_id["ap-file-name-only"].status == "rejected"
    assert "name or path" in by_id["ap-file-name-only"].reason
    assert by_id["ap-version-resource"].status == "transferred"
    assert by_id["ap-component-source"].status == "retained-old"
    assert by_id["ap-product-name"].status == "transferred"

    receipt = report.as_dict()
    assert receipt["receipt"] == "source-conflict"
    assert receipt["confirmed"] is False
    assert receipt["source_conflicts"]
    assert any(
        item["code"] == "same-name-different-file"
        for item in receipt["source_conflicts"]
    )
    assert receipt["approvals"]["retained_old"]
    assert receipt["approvals"]["rejected"]

    text = review.render_receipt(report)
    assert "receipt      : source-conflict" in text
    assert "same-name-different-file" in text
    assert "resource-source-carried-over" in text
    assert "retained with old evidence" in text

    assert _sha(old_path.read_bytes()) == old_digest
    assert _sha(new_path.read_bytes()) == new_digest


def test_same_value_from_different_resource_is_a_source_conflict():
    old_data = make_pe(_fields_with("Widget Setup"), version_name_id=1)
    new_data = make_pe(_fields_with("Widget Setup"), version_name_id=2)
    with pefile.PE(data=old_data) as old_pe, pefile.PE(data=new_data) as new_pe:
        report = review.offline_compare(
            review.snapshot(old_pe, "widget-old.exe"),
            review.snapshot(new_pe, "widget-new.exe"),
        )
    assert report.kind == "source-conflict"
    assert any(item.code == "version-source-moved" for item in report.source_conflicts)
    moved = next(
        item for item in report.version_changes if item.key == "ProductName"
    )
    assert moved.old_value == moved.new_value == "Widget"
    assert moved.old_source != moved.new_source


def test_name_only_approval_cannot_move_even_for_identical_bytes():
    data = make_pe(_fields_with("Widget Setup"))
    with pefile.PE(data=data) as old_pe, pefile.PE(data=data) as new_pe:
        report = review.offline_compare(
            review.snapshot(old_pe, "old/widget.exe"),
            review.snapshot(new_pe, "new/widget.exe"),
            approvals=[
                {
                    "id": "ap-name-only",
                    "item": "file",
                    "value": "widget.exe",
                    "checks": {"file_name": "widget.exe"},
                }
            ],
        )
    assert report.same_identity is True
    assert report.approvals[0].status == "rejected"
    assert "name or path" in report.approvals[0].reason


def test_approval_with_identity_check_requires_the_same_file():
    old_data, new_data = _display_pair()
    with pefile.PE(data=old_data) as old_pe, pefile.PE(data=new_data) as new_pe:
        old_snapshot = review.snapshot(old_pe, "old/widget.exe")
        report = review.offline_compare(
            old_snapshot,
            review.snapshot(new_pe, "new/widget.exe"),
            approvals=[
                {
                    "id": "ap-file-identity",
                    "item": "file",
                    "value": old_snapshot.identity.sha256,
                    "checks": {"file_sha256": old_snapshot.identity.sha256},
                }
            ],
        )
    assert report.approvals[0].status == "retained-old"
    assert report.approvals[0].evidence["kind"] == "file"
    assert report.approvals[0].evidence["sha256"] == old_snapshot.identity.sha256


def test_json_loaders_and_receipt_round_trip(tmp_path):
    old_data, new_data = _display_pair()
    old_path, new_path = _write_pair(tmp_path, old_data, new_data)
    old_snapshot = review.snapshot_file(old_path)
    approvals_path = tmp_path / "approvals.json"
    claims_path = tmp_path / "manifest.json"
    approvals_path.write_text(
        json.dumps({"approvals": _approvals(old_snapshot)}), encoding="utf-8"
    )
    claims_path.write_text(json.dumps({"components": []}), encoding="utf-8")
    report = review.offline_compare(
        old_path,
        new_path,
        approvals=review.load_approvals(approvals_path),
        claims=review.load_public_claims(claims_path),
    )
    receipt_path = tmp_path / "receipt.json"
    receipt_path.write_text(
        json.dumps(report.as_dict(), ensure_ascii=False, indent=2), encoding="utf-8"
    )
    loaded = json.loads(receipt_path.read_text(encoding="utf-8"))
    assert loaded["receipt"] == "display-name-only"
    assert loaded["new"]["identity"]["sha256"] == report.new.identity.sha256


def _write_receipts(destination):
    """Write the two checked-in demonstration receipts."""
    destination = Path(destination)
    destination.mkdir(parents=True, exist_ok=True)

    old_data, new_data = _display_pair()
    with pefile.PE(data=old_data) as old_pe, pefile.PE(data=new_data) as new_pe:
        old_snapshot = review.snapshot(old_pe, "old/widget.exe")
        report = review.offline_compare(
            old_snapshot,
            review.snapshot(new_pe, "new/widget.exe"),
            approvals=_approvals(old_snapshot),
        )
    (destination / "display-name-only.json").write_text(
        json.dumps(report.as_dict(), ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    (destination / "display-name-only.txt").write_text(
        review.render_receipt(report) + "\n", encoding="utf-8"
    )

    old_data, new_data = _conflict_pair()
    with pefile.PE(data=old_data) as old_pe, pefile.PE(data=new_data) as new_pe:
        old_snapshot = review.snapshot(old_pe, "old/widget.exe")
        source_resource = next(
            item for item in old_snapshot.resources if item.type_name == "RT_RCDATA"
        )
        claim = {
            "component": "Contoso.Widget",
            "artifact": "widget.exe",
            "source_artifact": "widget.exe",
            "source_sha256": old_snapshot.identity.sha256,
            "resource": source_resource.key,
            "resource_sha256": source_resource.sha256,
        }
        report = review.offline_compare(
            old_snapshot,
            review.snapshot(new_pe, "new/widget.exe"),
            approvals=_approvals(old_snapshot),
            claims=[claim],
        )
    (destination / "source-conflict.json").write_text(
        json.dumps(report.as_dict(), ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    (destination / "source-conflict.txt").write_text(
        review.render_receipt(report) + "\n", encoding="utf-8"
    )


if __name__ == "__main__":
    _write_receipts(Path(__file__).resolve().parents[1] / "receipts")
