import gc
import struct
import time

import dns.flags
import dns.forensics
import dns.message
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.rrset

WIRE = dns.forensics.ObservationSource.WIRE
TEXT = dns.forensics.ObservationSource.TEXT
MANUAL = dns.forensics.ObservationSource.MANUAL
AGGREGATE = dns.forensics.ObservationSource.AGGREGATE


def a_response_wire(message_id, name_text, ttl_rdata_pairs):
    """Build a wire-format response containing A records with the given
    per-record TTLs."""
    name_wire = dns.name.from_text(name_text).to_wire()
    wire = struct.pack("!HHHHHH", message_id, 0x8180, 0, len(ttl_rdata_pairs), 0, 0)
    for ttl, rdata_text in ttl_rdata_pairs:
        rd = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.A, rdata_text)
        rd_wire = rd.to_wire()
        wire += (
            name_wire
            + struct.pack(
                "!HHIH", dns.rdatatype.A, dns.rdataclass.IN, ttl, len(rd_wire)
            )
            + rd_wire
        )
    return wire


def test_wire_observations_preserve_individual_ttls():
    # Two records for the same name with different TTLs aggregate into a
    # single RRset with the minimum TTL; the forensic report preserves
    # each raw observation.
    wire = a_response_wire(
        0x1234, "www.example", [(300, "192.0.2.1"), (600, "192.0.2.2")]
    )
    message = dns.message.from_wire(wire)
    assert len(message.answer) == 1
    assert message.answer[0].ttl == 300
    report = message.to_forensics()
    assert report.message_id == 0x1234
    observations = report.observations
    assert len(observations) == 2
    assert [o.ttl for o in observations] == [300, 600]
    assert [o.order for o in observations] == [0, 1]
    assert [o.rdata.to_text() for o in observations] == ["192.0.2.1", "192.0.2.2"]
    for observation in observations:
        assert observation.source == WIRE
        assert observation.section == "answer"
        assert observation.name == dns.name.from_text("www.example")
        assert observation.observed_at is not None
    # The aggregate view has the RRset's TTL.
    assert len(report.rrsets) == 1
    aggregate = report.rrsets[0]
    assert aggregate.source == AGGREGATE
    assert aggregate.ttl == 300
    assert aggregate.order == 2
    assert aggregate.observed_at is None


def test_wire_question_observation():
    query = dns.message.make_query("www.example", "A")
    message = dns.message.from_wire(query.to_wire())
    report = message.to_forensics()
    assert len(report.observations) == 1
    observation = report.observations[0]
    assert observation.source == WIRE
    assert observation.section == "question"
    assert observation.ttl == 0
    assert observation.rdata is None
    assert report.rrsets[0].source == AGGREGATE


def test_normal_serialization_unchanged():
    query = dns.message.make_query("www.example", "A")
    query.id = 0x1234
    query.flags |= dns.flags.QR
    query.answer.append(
        dns.rrset.from_text("www.example.", 300, "IN", "A", "192.0.2.1")
    )
    wire = query.to_wire()
    message = dns.message.from_wire(wire)
    assert message.to_wire() == wire
    expected_text = message.to_text()
    # Generating a forensic report does not alter the message or its
    # serialization.
    message.to_forensics()
    assert message.to_wire() == wire
    assert message.to_text() == expected_text
    # A parse/serialize round-trip is still idempotent.
    assert dns.message.from_wire(message.to_wire()).to_wire() == wire


def test_text_observations():
    text = (
        "id 1234\n"
        "flags qr aa\n"
        "rcode NOERROR\n"
        ";QUESTION\n"
        "www.example. IN A\n"
        ";ANSWER\n"
        "www.example. 300 IN A 192.0.2.1\n"
    )
    message = dns.message.from_text(text)
    report = message.to_forensics()
    assert [o.source for o in report.observations] == [TEXT, TEXT]
    assert [o.section for o in report.observations] == ["question", "answer"]
    assert report.observations[0].ttl == 0
    assert report.observations[0].rdata is None
    assert report.observations[1].ttl == 300
    assert report.observations[1].rdata.to_text() == "192.0.2.1"
    assert all(o.observed_at is not None for o in report.observations)
    assert all(r.source == AGGREGATE for r in report.rrsets)


def test_manual_construction():
    query = dns.message.make_query("www.example", "A")
    report = query.to_forensics()
    assert report.observations == ()
    assert len(report.rrsets) == 1
    record = report.rrsets[0]
    assert record.source == MANUAL
    assert record.section == "question"
    assert record.ttl == 0
    assert record.observed_at is None
    # An RRset appended by hand is manual too.
    message = dns.message.Message()
    message.answer.append(
        dns.rrset.from_text("www.example", 300, "IN", "A", "192.0.2.1")
    )
    report = message.to_forensics()
    assert report.observations == ()
    assert [r.source for r in report.rrsets] == [MANUAL]
    assert report.rrsets[0].ttl == 300


def test_exchange_of_same_name_records(monkeypatch):
    # Two archived responses contain records for the same name.  Even
    # after the records are exchanged between the parsed messages, each
    # report still traces the records to their original observation
    # times.
    current_time = [0.0]

    def fake_time():
        current_time[0] += 1.0
        return current_time[0]

    monkeypatch.setattr(time, "time", fake_time)
    wire1 = a_response_wire(1, "www.example", [(300, "192.0.2.1")])
    wire2 = a_response_wire(2, "www.example", [(600, "192.0.2.2")])
    message1 = dns.message.from_wire(wire1)
    message2 = dns.message.from_wire(wire2)
    message1.answer[0], message2.answer[0] = message2.answer[0], message1.answer[0]
    report1 = message1.to_forensics()
    report2 = message2.to_forensics()
    # Each message's own ledger is intact.
    assert [o.ttl for o in report1.observations] == [300]
    assert report1.observations[0].observed_at == 1.0
    assert [o.ttl for o in report2.observations] == [600]
    assert report2.observations[0].observed_at == 2.0
    # The exchanged records are still attributable to their original
    # observations.
    provenance1 = dns.forensics.provenance(message1.answer[0])
    assert [p.ttl for p in provenance1] == [600]
    assert provenance1[0].observed_at == 2.0
    provenance2 = dns.forensics.provenance(message2.answer[0])
    assert [p.ttl for p in provenance2] == [300]
    assert provenance2[0].observed_at == 1.0
    assert report1.rrsets[0].source == AGGREGATE
    assert report2.rrsets[0].source == AGGREGATE


def test_same_name_inputs_are_not_conflated():
    wire1 = a_response_wire(1, "www.example", [(300, "192.0.2.1")])
    wire2 = a_response_wire(2, "www.example", [(600, "192.0.2.2")])
    message1 = dns.message.from_wire(wire1)
    message2 = dns.message.from_wire(wire2)
    provenance1 = dns.forensics.provenance(message1.answer[0])
    provenance2 = dns.forensics.provenance(message2.answer[0])
    assert [p.ttl for p in provenance1] == [300]
    assert [p.ttl for p in provenance2] == [600]


def test_provenance_registry_cleanup():
    wire = a_response_wire(1, "www.example", [(300, "192.0.2.1")])
    message = dns.message.from_wire(wire)
    rrset = message.answer[0]
    assert len(dns.forensics.provenance(rrset)) == 1
    del message, rrset
    gc.collect()
    dead = [ref for ref, _ in dns.forensics._registry.values() if ref() is None]
    assert dead == []


def test_provenance_of_unobserved_rrset():
    rrset = dns.rrset.from_text("www.example", 300, "IN", "A", "192.0.2.1")
    assert dns.forensics.provenance(rrset) == ()


def test_report_by_source():
    wire = a_response_wire(0x1234, "www.example", [(300, "192.0.2.1")])
    message = dns.message.from_wire(wire)
    report = message.to_forensics()
    assert report.by_source(WIRE) == report.observations
    assert report.by_source("wire") == report.observations
    assert report.by_source(AGGREGATE) == report.rrsets
    assert report.by_source(MANUAL) == ()
    assert report.records == report.observations + report.rrsets


def test_record_to_text():
    wire = a_response_wire(0x1234, "www.example", [(300, "192.0.2.1")])
    message = dns.message.from_wire(wire)
    report = message.to_forensics()
    text = report.to_text()
    lines = text.split("\n")
    assert len(lines) == 2
    assert lines[0].startswith("#0 answer www.example. IN A ttl=300 source=wire")
    assert "observed_at=" in lines[0]
    assert "192.0.2.1" in lines[0]
    assert lines[1].startswith("#1 answer www.example. IN A ttl=300 source=aggregate")
    record = dns.forensics.ForensicRecord(
        order=0,
        section="answer",
        name=dns.name.from_text("www.example"),
        rdclass=dns.rdataclass.IN,
        rdtype=dns.rdatatype.RRSIG,
        covers=dns.rdatatype.A,
        ttl=300,
        source=WIRE,
        observed_at=None,
        rdata=None,
    )
    assert "covers=A" in record.to_text()
    assert "observed_at" not in record.to_text()


def test_observation_source_text():
    assert dns.forensics.ObservationSource.to_text(WIRE) == "WIRE"
    assert dns.forensics.ObservationSource.make("manual") == MANUAL
