import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from examples import arp_domain_rewrite as arp  # noqa: E402


def test_per_domain_rewrite_is_a_legitimate_rename():
    before = arp.build_sample()
    maps = arp.per_domain_maps(before)
    report = arp.validate_domains(before, arp.rewrite(before, maps))

    assert report['verdict'] == 'legitimate_rename'
    assert not report['overlap']['mac']
    assert not report['overlap']['ip']
    assert all(item['bijection'] for item in report['domains'].values())
    assert all(item['relations'] for item in report['domains'].values())
    assert all(item['evidence'] for item in report['domains'].values())


def test_merged_legit_capture_remains_separable():
    before = arp.build_sample()
    maps = arp.per_domain_maps(before)
    after = arp.rewrite(before, maps)
    order = sorted(before)
    merged = [packet for name in order for packet in after[name].packets]
    report = arp.validate_merged(before, merged, maps, order)

    assert report['verdict'] == 'legitimate_rename'
    assert not report['overlap']['mac']
    assert not report['overlap']['ip']
    assert not report['cross_answer_edges']
    assert not report['contaminated_evidence']


def test_global_map_merges_the_domains():
    before = arp.build_sample()
    order = sorted(before)
    one_map = arp.one_global_map(before)
    maps = dict((name, one_map) for name in order)
    after = arp.rewrite(before, maps)
    merged = [packet for name in order for packet in after[name].packets]
    report = arp.validate_merged(before, merged, maps, order)

    assert report['verdict'] == 'domain_merge'
    assert report['overlap']['mac']
    assert report['overlap']['ip']
    assert report['cross_answer_edges']
    assert report['contaminated_evidence']


def test_reusing_domain_a_map_for_both_is_detected():
    before = arp.build_sample()
    maps = arp.per_domain_maps(before)
    after = arp.rewrite(before, maps)
    after['B'] = arp.Domain(
        'B', [arp.translate(packet, maps['A']) for packet in before['B'].packets])
    report = arp.validate_domains(before, after)

    assert report['verdict'] == 'domain_merge'
    assert report['overlap']['mac']
    assert report['overlap']['ip']


def test_counterexample_is_two_frames_and_replays(tmp_path):
    _, merged, _ = arp.counterexample()
    assert len(merged) == 2
    assert arp.counts(arp.analyze('merged', merged))['answer'] == 1

    path = os.path.join(str(tmp_path), 'counterexample.pcap')
    arp.write_pcap(path, merged)
    result = arp.replay(path, [1, 1], ['A', 'B'])
    assert result['verdict'] == 'domain_merge'
    assert result['true_answers'] == 0
    assert result['merged_answers'] == 1
    assert result['cross_answer_edges']


def test_reject_vlan_tagged_arp():
    frame = arp.request(
        arp.Endpoint('02:00:00:00:aa:01', '192.168.10.10'),
        arp.Endpoint('02:00:00:00:aa:02', '192.168.10.20'))
    raw = frame.to_bytes()
    tagged = raw[:12] + b'\x81\x00\x00\x01' + raw[12:]
    with pytest.raises(arp.InvalidPacket):
        arp.Frame.from_bytes(tagged)


def test_pcap_roundtrip(tmp_path):
    packets = arp.build_sample()['A'].packets
    path = os.path.join(str(tmp_path), 'domain-a.pcap')
    arp.write_pcap(path, packets)
    assert arp.read_pcap(path) == list(packets)
