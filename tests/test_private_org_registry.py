"""
Tests for the read-only organization private-block registry and source
index implemented in :mod:`pcapng.private`.

The scenarios encode the investigation requirements:

* independently registered private specs apply to the following records;
* only explicitly authorized organizations' specs are decoded;
* unknown private blocks are preserved byte-for-byte;
* specs are re-evaluated at every new section;
* two organizations sharing a numeric code never borrow each other's
  descriptions (lookup is keyed by ``(organization, code)``).
"""

import io
import json
import struct

import pytest

from pcapng import (
    AuthorizedOrganizations,
    Organization,
    PrivateSpec,
    PrivateSpecRegistry,
    index_sources,
    index_stream,
    iter_private_annotations,
    scan_private,
)
from pcapng.private import (
    CUSTOM_BLOCK_TYPE,
    build_record_block,
    build_spec_block,
    frame_private_block,
)
from pcapng.scanner import FileScanner


PEN_ALPHA = 1001
PEN_BETA = 2002
PEN_GAMMA = 3003
PEN_DELTA = 4004

CODE_SHARED = 0x2001
CODE_ALPHA_ONLY = 0x9999
CODE_JSON = 0x3001

GARBAGE_TYPE = 0xDEADBEEF
GARBAGE_BODY = b"\xff\xff\x00\x10" + b"x" * 16


def section_header(endianness="<"):
    """Build a minimal valid Section Header Block (32 bytes)."""
    body = (
        struct.pack(endianness + "I", 0x1A2B3C4D)  # byte-order magic
        + struct.pack(endianness + "HH", 1, 0)  # version 1.0
        + struct.pack(endianness + "q", -1)  # undefined section length
        + struct.pack(endianness + "HH", 0, 0)  # options end marker
    )
    return frame_private_block(0x0A0D0D0A, body, endianness)


def build_multi_org_capture(endianness="<", reregister_section2=True):
    """Two sections, four organizations and a shared numeric code."""
    chunks = [section_header(endianness)]

    # Authorized Alpha registers the shared code in section 0.
    chunks.append(
        build_spec_block(
            PEN_ALPHA,
            CODE_SHARED,
            description="Alpha 机构温度遥测代码（Alpha 首次登记）",
            name="alpha-temperature",
            endianness=endianness,
        )
    )
    # Authorized Beta independently registers the SAME numeric code.
    chunks.append(
        build_spec_block(
            PEN_BETA,
            CODE_SHARED,
            description="Beta 机构共享代码的独立含义（Beta 登记）",
            name="beta-shared-code",
            endianness=endianness,
        )
    )
    # Unauthorized Gamma also registers the shared code.
    chunks.append(
        build_spec_block(
            PEN_GAMMA,
            CODE_SHARED,
            description="Gamma 未明确授权机构的说明",
            endianness=endianness,
        )
    )

    # Records carrying each organization's identity.
    chunks.append(
        build_record_block(PEN_ALPHA, CODE_SHARED, b"ALPHA-DATA-1",
                           endianness=endianness)
    )
    chunks.append(
        build_record_block(PEN_BETA, CODE_SHARED, b"BETA-DATA-1",
                           endianness=endianness)
    )
    chunks.append(
        build_record_block(PEN_GAMMA, CODE_SHARED, b"GAMMA-DATA-1",
                           endianness=endianness)
    )
    chunks.append(
        build_record_block(PEN_DELTA, CODE_SHARED, b"DELTA-DATA-1",
                           endianness=endianness)
    )
    # Alpha uses a code it never registered.
    chunks.append(
        build_record_block(PEN_ALPHA, CODE_ALPHA_ONLY, b"ALPHA-UNKNOWN-CODE",
                           endianness=endianness)
    )
    # A completely unknown private block with undecodable payload.
    chunks.append(frame_private_block(GARBAGE_TYPE, GARBAGE_BODY, endianness))

    # A new section: every registration from section 0 must be forgotten.
    chunks.append(section_header(endianness))
    chunks.append(
        build_record_block(PEN_ALPHA, CODE_SHARED, b"ALPHA-SEC2-BEFORE",
                           endianness=endianness)
    )
    if reregister_section2:
        chunks.append(
            build_spec_block(
                PEN_ALPHA,
                CODE_SHARED,
                description="Alpha 在新 section 重新登记的说明",
                endianness=endianness,
            )
        )
        chunks.append(
            build_record_block(PEN_ALPHA, CODE_SHARED, b"ALPHA-SEC2-AFTER",
                               endianness=endianness)
        )
    return b"".join(chunks)


def test_multi_org_collision_ownership_and_source_index():
    data = build_multi_org_capture()
    result = index_stream(io.BytesIO(data), authorized_orgs=[PEN_ALPHA, PEN_BETA])

    # Two sections were seen and tracked.
    assert len(result.sections) == 2
    assert [section.index for section in result.sections] == [0, 1]

    # Only the three authorized registrations become source-index entries.
    assert len(result.source_index) == 3
    indexed = {
        (tuple(ref.org_key), ref.code, ref.section): ref
        for ref in result.source_index
    }
    assert ( ("pen", PEN_ALPHA), CODE_SHARED, 0) in indexed
    assert (("pen", PEN_BETA), CODE_SHARED, 0) in indexed
    assert (("pen", PEN_ALPHA), CODE_SHARED, 1) in indexed
    assert not any(ref.org_key == ("pen", PEN_GAMMA) for ref in result.source_index)

    # Exactly the three explainable records are annotated.
    assert len(result.annotations) == 3
    by_pen = {}
    for annotation in result.annotations:
        by_pen.setdefault(annotation.organization.pen, []).append(annotation)

    alpha_notes = [ann.description for ann in by_pen[PEN_ALPHA]]
    assert alpha_notes == [
        "Alpha 机构温度遥测代码（Alpha 首次登记）",
        "Alpha 在新 section 重新登记的说明",
    ]
    beta_notes = [ann.description for ann in by_pen[PEN_BETA]]
    assert beta_notes == ["Beta 机构共享代码的独立含义（Beta 登记）"]

    # The shared code never cross-borrows: Beta's annotation cites Beta's
    # own registration source, not Alpha's.
    beta_annotation = by_pen[PEN_BETA][0]
    assert beta_annotation.source.org_key == ("pen", PEN_BETA)
    beta_sources = result.source_index.for_org_code(PEN_BETA, CODE_SHARED)
    assert len(beta_sources) == 1
    assert beta_annotation.source.source_id == beta_sources[0].source_id
    assert beta_annotation.record.stream_index == 5  # Beta record block

    alpha_sec2 = by_pen[PEN_ALPHA][1]
    assert alpha_sec2.source.section == 1
    assert alpha_sec2.record.section == 1

    # Preservation reasons cover authorization, collision, missing spec
    # and completely unknown blocks.
    reasons = {}
    for item in result.preserved:
        reasons.setdefault(item.reason, []).append(item)
    assert "organization_not_authorized" in reasons
    assert "code_registered_by_other_organization_only" in reasons
    assert "no_confirmed_spec_for_org_code" in reasons
    assert "unrecognized_private_block" in reasons

    # Gamma's registration is preserved raw and never indexed as a source.
    gamma_spec = [
        item for item in reasons["organization_not_authorized"]
        if item.organization is not None and item.organization.pen == PEN_GAMMA
    ]
    assert len(gamma_spec) == 1

    # The undecodable private block is preserved byte-for-byte.
    garbage = [item for item in result.preserved if item.block_type == GARBAGE_TYPE][0]
    assert garbage.data == GARBAGE_BODY
    rescanned = [
        block for block in FileScanner(io.BytesIO(data))
        if getattr(block, "block_type", None) == GARBAGE_TYPE
    ]
    assert len(rescanned) == 1
    assert rescanned[0].data == GARBAGE_BODY

    # Source offsets are captured and point at block starts.
    offsets = [ref.offset for ref in result.source_index.entries]
    assert all(offset is not None for offset in offsets)
    assert offsets == sorted(offsets)
    assert result.source_index.entries[0].offset == len(section_header())

    # The index is serializable as plain JSON data.
    encoded = json.dumps(result.to_dict(), ensure_ascii=False)
    assert "Alpha 机构温度遥测代码" in encoded


def test_specs_are_rejudged_in_new_section():
    data = build_multi_org_capture(reregister_section2=False)
    result = index_stream(io.BytesIO(data), authorized_orgs=[PEN_ALPHA, PEN_BETA])

    # Section 0 keeps Alpha + Beta specs; section 1 starts empty.
    assert len(result.sections[0].registry) == 2
    assert len(result.sections[1].registry) == 0

    # Only the section-0 Alpha and Beta records are annotated.
    assert len(result.annotations) == 2
    assert all(ann.record.section == 0 for ann in result.annotations)

    # The Alpha record in section 1 (before any re-registration) is
    # preserved rather than explained by the section-0 specification.
    sec2_missing = [
        item for item in result.preserved
        if item.location is not None and item.location.section == 1
    ]
    assert len(sec2_missing) == 1
    assert sec2_missing[0].reason == "no_confirmed_spec_for_org_code"


def test_registry_keeps_org_code_namespaces_separate():
    registry = PrivateSpecRegistry()  # no explicit allowlist => trust register()
    alpha = PrivateSpec(Organization(pen=PEN_ALPHA), CODE_SHARED, "Alpha note")
    beta = PrivateSpec(Organization(org_id="Beta-Bureau"), CODE_SHARED, "Beta note")
    registry.register(alpha)
    registry.register(beta)

    assert registry.describe(PEN_ALPHA, CODE_SHARED) == "Alpha note"
    assert registry.describe("Beta-Bureau", CODE_SHARED) == "Beta note"
    assert registry.describe(PEN_DELTA, CODE_SHARED) is None

    annotation = registry.annotate(PEN_ALPHA, CODE_SHARED)
    assert annotation is not None and annotation.description == "Alpha note"
    # An unknown organization with the same code gets nothing; the registry
    # must not fall back to either registered organization.
    assert registry.annotate(PEN_DELTA, CODE_SHARED) is None

    # Re-registering the same (org, code) replaces the active spec while
    # leaving the other organization's spec untouched.
    registry.register(PrivateSpec(PEN_ALPHA, CODE_SHARED, "Alpha updated"))
    assert registry.describe(PEN_ALPHA, CODE_SHARED) == "Alpha updated"
    assert registry.describe("Beta-Bureau", CODE_SHARED) == "Beta note"


def test_explicit_authorization_allowlist():
    policy = AuthorizedOrganizations([PEN_ALPHA, "Alpha-Name"])
    assert policy.allows(Organization(pen=PEN_ALPHA))
    assert policy.allows(Organization(org_id="Alpha-Name"))
    assert policy.allows(Organization(pen=PEN_ALPHA, name="whatever"))
    assert not policy.allows(Organization(pen=PEN_GAMMA))
    assert len(policy) == 2


def test_json_payload_and_standard_custom_block_pen():
    def custom_block(pen, payload_obj):
        body = struct.pack("<I", pen) + json.dumps(payload_obj).encode("utf-8")
        return frame_private_block(CUSTOM_BLOCK_TYPE, body, "<")

    capture = b"".join([
        section_header("<"),
        custom_block(PEN_BETA, {
            "code": CODE_JSON,
            "name": "json-registered-code",
            "description": "JSON 自定义块规约说明",
        }),
        custom_block(PEN_BETA, {
            "code": CODE_JSON,
            "payload": "json-record-bytes",
        }),
        # Same code, different PEN, no registration -> preserved.
        custom_block(PEN_DELTA, {"code": CODE_JSON, "payload": "other-org"}),
    ])

    result = index_stream(io.BytesIO(capture), authorized_orgs=[PEN_BETA])
    assert len(result.annotations) == 1
    annotation = result.annotations[0]
    assert annotation.organization.pen == PEN_BETA
    assert annotation.code == CODE_JSON
    assert annotation.description == "JSON 自定义块规约说明"
    assert annotation.source.block_type == CUSTOM_BLOCK_TYPE
    assert annotation.record.block_type == CUSTOM_BLOCK_TYPE

    collision = [item for item in result.preserved
                 if item.organization is not None
                 and item.organization.pen == PEN_DELTA]
    assert len(collision) == 1
    assert collision[0].reason == "code_registered_by_other_organization_only"


def test_index_multiple_sources_with_file_labels():
    def capture(pen, code, description):
        return b"".join([
            section_header("<"),
            build_spec_block(pen, code, description=description),
            build_record_block(pen, code, b"record"),
        ])

    sources = {
        "alpha.pcapng": io.BytesIO(capture(PEN_ALPHA, CODE_SHARED, "Alpha file note")),
        "beta.pcapng": io.BytesIO(capture(PEN_BETA, CODE_SHARED, "Beta file note")),
    }
    result = index_sources(sources, authorized_orgs=[PEN_ALPHA, PEN_BETA])
    assert len(result.sections) == 2
    assert len(result.annotations) == 2
    source_ids = [ref.source_id for ref in result.source_index]
    assert len(source_ids) == len(set(source_ids)) == 2
    files = {ann.source.file for ann in result.annotations}
    assert files == {"alpha.pcapng", "beta.pcapng"}
    assert {ref.file for ref in result.source_index} == {
        "alpha.pcapng", "beta.pcapng"
    }


def test_iter_annotations_and_scan_private():
    data = build_multi_org_capture()
    pairs = list(
        iter_private_annotations(
            io.BytesIO(data), authorized_orgs=[PEN_ALPHA, PEN_BETA]
        )
    )
    annotated = [(block, ann) for block, ann in pairs if ann is not None]
    assert len(annotated) == 3

    scanner, result = scan_private(
        io.BytesIO(data), authorized_orgs=[PEN_ALPHA, PEN_BETA]
    )
    # Every block the scanner yielded is retained on the result for audit.
    assert len(result.blocks) == 14
    assert [ann.to_dict() for ann in result.annotations] == [
        ann.to_dict() for _, ann in annotated
    ]
    # The scanner object is a normal FileScanner; iteration over a fresh
    # scan of the same bytes still works (stream was consumed above only
    # through the wrapper owned by scan_private).
    fresh = list(FileScanner(io.BytesIO(data)))
    assert len(fresh) == 14


@pytest.mark.parametrize("endianness", ["<", ">"])
def test_endianness_roundtrip(endianness):
    data = build_multi_org_capture(endianness=endianness)
    result = index_stream(
        io.BytesIO(data), authorized_orgs=[PEN_ALPHA, PEN_BETA]
    )
    assert len(result.sections) == 2
    notes = {
        ann.organization.pen: ann.description
        for ann in result.annotations
        if ann.record.section == 0
    }
    assert notes[PEN_ALPHA] == "Alpha 机构温度遥测代码（Alpha 首次登记）"
    assert notes[PEN_BETA] == "Beta 机构共享代码的独立含义（Beta 登记）"
    # Offsets remain usable regardless of section byte order.
    assert result.source_index.entries[0].offset == len(section_header(endianness))


def test_unknown_authorization_default_allows_all_well_formed_specs():
    data = build_multi_org_capture()
    # No allowlist -> every well-formed registration is parsed.
    result = index_stream(io.BytesIO(data))
    assert len(result.source_index) == 4  # Alpha, Beta, Gamma (sec0) + Alpha (sec1)
    # Gamma's record now matches Gamma's own registration.
    gamma = [ann for ann in result.annotations if ann.organization.pen == PEN_GAMMA]
    assert len(gamma) == 1
    assert "Gamma" in gamma[0].description


def test_independently_registered_catalog_seeds_every_section():
    # A standalone, explicitly authorized catalog (not carried in the
    # capture) describes a code the capture never registers in-file.
    catalog = [
        PrivateSpec(
            Organization(pen=PEN_ALPHA),
            CODE_JSON,
            description="独立登记目录中的 Alpha 规约",
            name="catalog-code",
        )
    ]
    capture = b"".join([
        section_header("<"),
        build_record_block(PEN_ALPHA, CODE_JSON, b"catalog-record"),
        section_header("<"),
        build_record_block(PEN_ALPHA, CODE_JSON, b"catalog-record-sec2"),
    ])
    result = index_stream(
        io.BytesIO(capture),
        authorized_orgs=[PEN_ALPHA],
        initial_specs=catalog,
    )
    # The independent catalog explains records in BOTH sections even
    # though no registration block appears in the stream.
    assert len(result.annotations) == 2
    assert [ann.record.section for ann in result.annotations] == [0, 1]
    assert all(ann.description == "独立登记目录中的 Alpha 规约"
               for ann in result.annotations)
    assert all(ann.source.file == "independent-registry"
               for ann in result.annotations)
    # A different organization sharing the code is still not explained.
    other = b"".join([
        section_header("<"),
        build_record_block(PEN_BETA, CODE_JSON, b"beta-shared"),
    ])
    other_result = index_stream(
        io.BytesIO(other), authorized_orgs=[PEN_ALPHA, PEN_BETA],
        initial_specs=catalog,
    )
    assert other_result.annotations == []
    assert len(other_result.preserved) == 1
    assert other_result.preserved[0].reason == \
        "code_registered_by_other_organization_only"


def test_tolerant_json_with_binary_prefix_and_keyvalue_text():
    # A private block using an arbitrary block type but carrying a PEN
    # prefix followed by a JSON registration.
    json_spec = struct.pack("<I", PEN_ALPHA) + json.dumps({
        "org": PEN_ALPHA,
        "code": CODE_JSON,
        "description": "PEN 前缀 JSON 规约",
    }).encode("utf-8")
    json_record = struct.pack("<I", PEN_ALPHA) + json.dumps({
        "org": PEN_ALPHA,
        "code": CODE_JSON,
        "payload": "json-record",
    }).encode("utf-8")
    capture = b"".join([
        section_header("<"),
        frame_private_block(0x50520001, json_spec, "<"),
        frame_private_block(0x50520002, json_record, "<"),
    ])
    result = index_stream(io.BytesIO(capture), authorized_orgs=[PEN_ALPHA])
    assert len(result.annotations) == 1
    assert result.annotations[0].description == "PEN 前缀 JSON 规约"
    assert result.annotations[0].source.block_type == 0x50520001

    # A human readable key=value registration convention.
    kv_spec = (
        "organization=Alpha-KV\n"
        "code=8193\n"
        "name=kv-code\n"
        "description=键值文本规约说明\n"
    ).encode("utf-8")
    kv_record = b"organization=Alpha-KV\ncode=8193\npayload=kv-data\n"
    kv_capture = b"".join([
        section_header("<"),
        frame_private_block(0x50520003, kv_spec, "<"),
        frame_private_block(0x50520004, kv_record, "<"),
    ])
    kv_result = index_stream(
        io.BytesIO(kv_capture), authorized_orgs=["Alpha-KV"]
    )
    assert len(kv_result.annotations) == 1
    assert kv_result.annotations[0].description == "键值文本规约说明"
    assert kv_result.annotations[0].organization.org_id == "Alpha-KV"
