from __future__ import annotations

import io

import pytest

import yaml
from yaml import AliasRecord, AliasStream, Confirmation, CowDict, iter_alias_records


def build_source(count=3, *, nested=True):
    lines = [
        "defaults: &defaults",
        "  model: base-model",
        "  temperature: 0.7",
    ]
    if nested:
        lines.extend(
            [
                "  runtime:",
                "    timeout: 10",
                "  tags: [a, b]",
            ]
        )
    lines.append("samples:")
    for index in range(count):
        lines.append("  - id: sample-%d" % index)
        lines.append("    config: *defaults")
    return "\n".join(lines) + "\n"


def latest_segment(stream):
    return list(stream.registry.segments.values())[-1]


def default_binding(stream):
    segment = latest_segment(stream)
    return segment.documents[0].anchors["defaults"]


def test_alias_records_keep_common_lineage_but_isolate_mutations():
    source = build_source()

    with AliasStream(segment_id="batch", tenant="tenant-a") as stream:
        records = list(stream.consume(source))

    assert len(records) == 3
    assert all(isinstance(record, AliasRecord) for record in records)
    assert [record.state for record in records] == ["delivered"] * 3
    anchor_ids = {record.provenance.anchor_id for record in records}
    assert anchor_ids == {"tenant-a::batch::doc-0::defaults"}
    assert [record.provenance.occurrence for record in records] == [1, 2, 3]
    assert [record.provenance.anchor_line for record in records] == [1, 1, 1]
    assert [record.provenance.alias_line for record in records] == [9, 11, 13]
    assert all(isinstance(record.value, CowDict) for record in records)

    records[0].value["temperature"] = 0.1
    records[0].value["runtime"]["timeout"] = 99
    records[0].value["tags"].append("c")

    assert records[1].value["temperature"] == 0.7
    assert records[2].value["temperature"] == 0.7
    assert records[1].value["runtime"]["timeout"] == 10
    assert records[2].value["runtime"]["timeout"] == 10
    assert records[1].value["tags"] == ["a", "b"]
    assert records[2].value["tags"] == ["a", "b"]

    with AliasStream(segment_id="inspect") as inspect_stream:
        list(inspect_stream.consume(source))
        binding = default_binding(inspect_stream)
        assert binding.template["temperature"] == 0.7
        assert binding.template["runtime"]["timeout"] == 10
        assert binding.template["tags"] == ["a", "b"]


def test_incremental_next_reads_keep_previous_values_isolated():
    source = build_source(count=3)
    stream = AliasStream(segment_id="incremental")
    generator = stream.consume(source)

    first = next(generator)
    assert first.sequence == 1
    first.value["temperature"] = 0.1

    second = next(generator)
    third = next(generator)
    stream.close()

    assert second.value["temperature"] == 0.7
    assert third.value["temperature"] == 0.7
    assert first.value["temperature"] == 0.1
    assert first.provenance.anchor_id == second.provenance.anchor_id == third.provenance.anchor_id


def test_confirmation_freezes_value_and_can_be_reverified():
    source = build_source()
    conditions = {"environment": "prod", "region": "cn"}

    with AliasStream(segment_id="confirm") as stream:
        records = list(stream.consume(source))
        records[0].value["temperature"] = 0.1
        records[0].value["runtime"]["timeout"] = 99
        receipt = records[0].confirm(
            conditions, confirmed_at="2026-12-11T00:00:00+00:00"
        )

        assert isinstance(receipt, Confirmation)
        assert receipt.verify() is True
        assert len(receipt.digest) == 64
        assert receipt.provenance.anchor_name == "defaults"
        assert receipt.conditions == conditions
        assert records[0].state == "confirmed"
        assert records[1].state == records[2].state == "delivered"

        conditions["region"] = "changed"
        records[0].value["temperature"] = 1.0
        records[0].value["runtime"]["timeout"] = 1000

        assert receipt.conditions["region"] == "cn"
        assert receipt.replay() == {
            "model": "base-model",
            "temperature": 0.1,
            "runtime": {"timeout": 99},
            "tags": ["a", "b"],
        }
        assert receipt.verify() is True
        with pytest.raises(TypeError):
            receipt.value["temperature"] = 0.2

        receipt.digest = "0" * 64
        assert receipt.verify() is False

    audit = receipt.audit()
    assert audit["provenance"]["anchor_id"] == "default::confirm::doc-0::defaults"
    assert audit["confirmed_at"] == "2026-12-11T00:00:00+00:00"


def test_chunk_boundaries_do_not_change_lineage_or_values():
    source = build_source(count=4)
    expected = list(
        iter_alias_records(source, tenant="split", segment_id="same-segment")
    )

    for size in (1, 2, 3, 7, 31, 4096):
        chunks = [source[index : index + size] for index in range(0, len(source), size)]
        chunked = list(
            iter_alias_records(
                chunks, tenant="split", segment_id="same-segment"
            )
        )
        assert len(chunked) == len(expected)
        for left, right in zip(expected, chunked):
            assert left.provenance == right.provenance
            assert dict(left.value) == dict(right.value)

    byte_chunks = [
        source[index : index + 13].encode("utf-8")
        for index in range(0, len(source), 13)
    ]
    byte_records = list(
        iter_alias_records(byte_chunks, tenant="split", segment_id="same-segment")
    )
    assert [record.provenance.alias_line for record in byte_records] == [
        record.provenance.alias_line for record in expected
    ]


def test_same_anchor_name_in_different_tenants_has_separate_lifecycle():
    shared = """
defaults: &defaults
  model: shared
  settings:
    count: 1
alias: *defaults
"""
    other_tenant = """
defaults: &defaults
  model: other-tenant
  settings:
    count: 2
alias: *defaults
"""

    with AliasStream() as stream:
        first = list(
            stream.consume(shared, tenant="tenant-a", segment_id="segment-a")
        )
        second = list(
            stream.consume(other_tenant, tenant="tenant-b", segment_id="segment-b")
        )
        first_receipt = stream.confirm(first[0], {"tenant": "a"})
        second_receipt = stream.confirm(second[0], {"tenant": "b"})

    assert first[0].provenance.anchor_id != second[0].provenance.anchor_id
    assert first[0].value["model"] == "shared"
    assert second[0].value["model"] == "other-tenant"
    first[0].value["settings"]["count"] = 99
    assert second[0].value["settings"]["count"] == 2
    assert first_receipt.replay()["settings"]["count"] == 1
    assert second_receipt.replay()["settings"]["count"] == 2
    assert first_receipt.verify() and second_receipt.verify()
    assert [segment.state for segment in stream.registry.segments.values()] == [
        "sealed",
        "sealed",
    ]


def test_multiple_documents_reset_anchor_namespace_but_keep_doc_coordinates():
    source = """---
defaults: &defaults
  value: one
alias: *defaults
---
defaults: &defaults
  value: two
alias: *defaults
"""

    records = list(iter_alias_records(source, segment_id="documents"))

    assert len(records) == 2
    assert [record.provenance.document_index for record in records] == [0, 1]
    assert records[0].provenance.anchor_id != records[1].provenance.anchor_id
    assert records[0].value["value"] == "one"
    assert records[1].value["value"] == "two"


def test_truncated_tail_preserves_confirmed_and_delivered_records():
    source = """defaults: &defaults
  model: base
records:
  - *defaults
  - *defaults
  - broken: [1, 2
"""

    stream = AliasStream(tenant="truncated-tenant", segment_id="tail")
    delivered = []
    with pytest.raises(yaml.YAMLError):
        for record in stream.consume(source):
            delivered.append(record)
            if record.sequence == 1:
                stream.confirm(record, {"state": "confirmed-before-tail"})

    assert [record.sequence for record in delivered] == [1, 2]
    assert len(stream.confirmations) == 1
    receipt = stream.confirmations[0]
    assert receipt.verify()
    assert receipt.replay() == {"model": "base"}
    assert latest_segment(stream).state == "failed"
    assert isinstance(latest_segment(stream).error, yaml.YAMLError)

    delivered[1].value["model"] = "later-mutation"
    assert delivered[1].value["model"] == "later-mutation"
    assert receipt.replay()["model"] == "base"


def test_closing_unfinished_stream_marks_segment_closed():
    source = build_source(count=10)
    stream = AliasStream(segment_id="early-close")
    generator = stream.consume(source)
    first = next(generator)

    stream.close()

    assert first.provenance.occurrence == 1
    assert latest_segment(stream).state == "closed"
    assert stream.state == "closed"


def test_file_like_inputs_are_supported():
    source = build_source(count=2)

    text_records = list(
        iter_alias_records(io.StringIO(source), segment_id="file-like")
    )
    bytes_records = list(
        iter_alias_records(io.BytesIO(source.encode("utf-8")), segment_id="file-like")
    )

    assert len(text_records) == len(bytes_records) == 2
    assert text_records[0].provenance.anchor_id == bytes_records[0].provenance.anchor_id
    assert text_records[0].value["temperature"] == bytes_records[0].value["temperature"]


def test_standard_yaml_alias_identity_remains_unchanged():
    data = yaml.safe_load(
        """
defaults: &defaults
  temperature: 0.7
first: *defaults
second: *defaults
"""
    )

    assert data["first"] is data["second"]
    data["first"]["temperature"] = 1.0
    assert data["second"]["temperature"] == 1.0


def test_100000_lightweight_aliases_do_not_deep_copy_shared_node(monkeypatch):
    import yaml.alias_stream as alias_module

    source = build_source(count=100_000, nested=False)
    real_deepcopy = alias_module.copy.deepcopy
    deepcopy_calls = 0

    def counting_deepcopy(*args, **kwargs):
        nonlocal deepcopy_calls
        deepcopy_calls += 1
        return real_deepcopy(*args, **kwargs)

    monkeypatch.setattr(alias_module.copy, "deepcopy", counting_deepcopy)
    consumed = 0

    with AliasStream(segment_id="100k") as stream:
        for record in stream.consume(source, tenant="scale", segment_id="100k"):
            record.value["temperature"] = record.sequence % 100
            consumed += 1

    assert consumed == 100_000
    assert deepcopy_calls == 0
    binding = default_binding(stream)
    assert binding.occurrence_count == 100_000
    assert binding.template["temperature"] == 0.7
