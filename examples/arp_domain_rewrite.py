#!/usr/bin/env python
"""Generate and validate domain-scoped ARP address rewrites.

Samples use only plain Ethernet II / ARP request and reply frames.  Each
broadcast domain is a separate offline pcap and gets its own MAC/IP bijection;
rewritten images are disjoint between domains, so a concatenated, tag-free
capture can still be split back into the original broadcast domains.

The validator compares the ARP relation graph before and after rewriting:
request/reply edges, MAC<->IP interface bindings, sender/target roles, and the
packet ordinals that evidence each relation.  ``legitimate_rename`` means the
mapping is a domain-scoped bijection and the relation/evidence graph maps
one-to-one.  ``domain_merge`` means one address-keyed map collapsed domains
that reuse addresses: images overlap, evidence scopes mix, and cross-domain
request/reply edges appear in a merged capture.

Usage::

    python examples/arp_domain_rewrite.py demo --out examples/data/arp-domain-review
    python examples/arp_domain_rewrite.py replay examples/data/arp-domain-review/counterexample.pcap --split 1,1

The counterexample is exactly two frames: one normal request from domain A and
one normal reply from domain B.  Replaying it with the split above shows the
false cross-domain answer edge created by a single global address map (the
request answered by B's reply is outside this two-frame excerpt).
"""
from __future__ import absolute_import
from __future__ import print_function

import argparse
import json
import os
import socket
import sys
from collections import defaultdict, namedtuple

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

import dpkt  # noqa: E402
from dpkt.arp import ARP, ARP_OP_REPLY, ARP_OP_REQUEST  # noqa: E402
from dpkt.ethernet import ETH_TYPE_ARP, Ethernet  # noqa: E402
from dpkt.pcap import DLT_EN10MB  # noqa: E402


MAC_ZERO = '00:00:00:00:00:00'
MAC_BROADCAST = 'ff:ff:ff:ff:ff:ff'
IP_ZERO = '0.0.0.0'
IP_BROADCAST = '255.255.255.255'


class InvalidPacket(ValueError):
    pass


class ValidationError(ValueError):
    pass


def mac_bytes(value):
    parts = value.split(':')
    if len(parts) != 6:
        raise ValueError('bad MAC: %r' % (value,))
    return bytes(bytearray(int(part, 16) for part in parts))


def mac_text(value):
    return ':'.join('%02x' % octet for octet in bytearray(value))


def ip_bytes(value):
    return socket.inet_pton(socket.AF_INET, value)


def ip_text(value):
    return socket.inet_ntoa(value)


def special_mac(value):
    return value in (MAC_ZERO, MAC_BROADCAST)


def special_ip(value):
    return value in (IP_ZERO, IP_BROADCAST)


def unicast_mac(value):
    return not special_mac(value) and (int(value[:2], 16) & 1) == 0


class Frame(namedtuple('_Frame', 'eth_src eth_dst op sha spa tha tpa')):
    """Semantic fields of one plain Ethernet/ARP frame."""

    __slots__ = ()

    def to_bytes(self):
        arp = ARP(
            op=self.op, sha=mac_bytes(self.sha), spa=ip_bytes(self.spa),
            tha=mac_bytes(self.tha), tpa=ip_bytes(self.tpa))
        eth = Ethernet(
            dst=mac_bytes(self.eth_dst), src=mac_bytes(self.eth_src),
            type=ETH_TYPE_ARP, data=arp)
        return bytes(eth)

    @classmethod
    def from_bytes(cls, buf):
        try:
            eth = Ethernet(buf)
        except Exception as exc:
            raise InvalidPacket('cannot parse Ethernet frame: %s' % (exc,))
        if getattr(eth, 'vlan_tags', None):
            raise InvalidPacket('VLAN tags are not used in this plain ARP sample')
        if eth.type != ETH_TYPE_ARP:
            raise InvalidPacket('EtherType is 0x%04x, expected ARP' % eth.type)
        if not isinstance(eth.data, ARP):
            raise InvalidPacket('ARP body did not parse')
        arp = eth.data
        if (arp.hrd, arp.pro, arp.hln, arp.pln) != (1, 0x0800, 6, 4):
            raise InvalidPacket('unsupported ARP layout')
        frame = cls(
            eth_src=mac_text(eth.src), eth_dst=mac_text(eth.dst), op=arp.op,
            sha=mac_text(arp.sha), spa=ip_text(arp.spa),
            tha=mac_text(arp.tha), tpa=ip_text(arp.tpa))
        validate_frame(frame)
        return frame


def validate_frame(frame):
    """Accept only ordinary ARP request/reply frames."""
    if frame.op not in (ARP_OP_REQUEST, ARP_OP_REPLY):
        raise InvalidPacket('unsupported ARP op: %r' % (frame.op,))
    if frame.eth_src != frame.sha or not unicast_mac(frame.sha):
        raise InvalidPacket('bad ARP sender interface')
    if frame.spa in (IP_ZERO, IP_BROADCAST) or frame.tpa in (IP_ZERO, IP_BROADCAST):
        raise InvalidPacket('normal ARP requires non-special sender/target IPs')
    if frame.op == ARP_OP_REQUEST:
        if frame.eth_dst != MAC_BROADCAST:
            raise InvalidPacket('ARP request must be Ethernet-broadcast')
        if frame.tha not in (MAC_ZERO, MAC_BROADCAST) and not unicast_mac(frame.tha):
            raise InvalidPacket('bad ARP request target MAC')
    else:
        if frame.eth_dst != frame.tha or not unicast_mac(frame.tha):
            raise InvalidPacket('ARP reply must unicast to its target MAC')


class Endpoint(namedtuple('_Endpoint', 'mac ip')):
    __slots__ = ()


def request(source, target):
    return Frame(source.mac, MAC_BROADCAST, ARP_OP_REQUEST,
                 source.mac, source.ip, MAC_ZERO, target.ip)


def reply(source, target):
    return Frame(source.mac, target.mac, ARP_OP_REPLY,
                 source.mac, source.ip, target.mac, target.ip)


Domain = namedtuple('Domain', 'name packets')
Analysis = namedtuple('Analysis', 'domain packets macs ips rel')


def analyze(domain, packets):
    """Build domain-scoped relations and their packet-ordinal evidence."""
    packets = tuple(packets)
    for packet in packets:
        validate_frame(packet)
    rel = defaultdict(set)
    for index, packet in enumerate(packets):
        if packet.op == ARP_OP_REQUEST:
            key = ('request', domain, packet.sha, packet.spa, packet.tha, packet.tpa)
        else:
            key = ('reply', domain, packet.sha, packet.spa, packet.tha, packet.tpa)
            rel[('binds', domain, packet.spa, packet.sha)].add(index)
            rel[('interface', domain, packet.tha, packet.tpa)].add(index)
        rel[key].add(index)
        rel[('interface', domain, packet.sha, packet.spa)].add(index)

    for reply_index, answer in enumerate(packets):
        if answer.op != ARP_OP_REPLY:
            continue
        for request_index in range(reply_index):
            question = packets[request_index]
            if not answers(question, answer):
                continue
            qkey = ('request', domain, question.sha, question.spa, question.tha, question.tpa)
            akey = ('reply', domain, answer.sha, answer.spa, answer.tha, answer.tpa)
            rel[('answer', domain, qkey, akey)].add((request_index, reply_index))

    macs = set()
    ips = set()
    for packet in packets:
        macs.update(value for value in (packet.eth_src, packet.eth_dst, packet.sha, packet.tha)
                    if not special_mac(value))
        ips.update(value for value in (packet.spa, packet.tpa) if not special_ip(value))
    return Analysis(domain, packets, frozenset(macs), frozenset(ips),
                    dict((key, frozenset(scope)) for key, scope in rel.items()))


def answers(question, answer):
    return (question.op == ARP_OP_REQUEST and answer.op == ARP_OP_REPLY and
            question.tpa == answer.spa and question.spa == answer.tpa and
            question.sha == answer.tha and
            (question.tha in (MAC_ZERO, MAC_BROADCAST) or question.tha == answer.sha))


def counts(analysis):
    result = defaultdict(int)
    for key in analysis.rel:
        result[key[0]] += 1
    result['packets'] = len(analysis.packets)
    return dict(result)


class AddressMap(object):
    """Independent MAC and IP maps for one domain."""

    def __init__(self, mac, ip):
        self.mac = dict(mac)
        self.ip = dict(ip)

    def mac_of(self, value):
        if special_mac(value):
            return value
        if value not in self.mac:
            raise ValidationError('no MAC mapping for %s' % value)
        return self.mac[value]

    def ip_of(self, value):
        if special_ip(value):
            return value
        if value not in self.ip:
            raise ValidationError('no IP mapping for %s' % value)
        return self.ip[value]

    def as_dict(self):
        return {'mac': dict(sorted(self.mac.items())), 'ip': dict(sorted(self.ip.items()))}


def alloc_mac(domain_index, item_index):
    return '02:%02x:%02x:%02x:%02x:%02x' % (
        domain_index, (item_index >> 24) & 0xff, (item_index >> 16) & 0xff,
        (item_index >> 8) & 0xff, item_index & 0xff)


def alloc_ip(domain_index, item_index):
    return '10.%d.%d.%d' % (domain_index, item_index // 254 + 1, item_index % 254 + 1)


def per_domain_maps(domains):
    names = sorted(domains)
    if len(names) > 254:
        raise ValidationError('too many broadcast domains')
    result = {}
    for domain_index, name in enumerate(names, 1):
        item = analyze(name, domains[name].packets)
        result[name] = AddressMap(
            dict((value, alloc_mac(domain_index, index))
                 for index, value in enumerate(sorted(item.macs))),
            dict((value, alloc_ip(domain_index, index))
                 for index, value in enumerate(sorted(item.ips))))
    return result


def one_global_map(domains):
    macs, ips = set(), set()
    for domain in domains.values():
        item = analyze(domain.name, domain.packets)
        macs.update(item.macs)
        ips.update(item.ips)
    return AddressMap(
        dict((value, alloc_mac(0, index)) for index, value in enumerate(sorted(macs))),
        dict((value, alloc_ip(0, index)) for index, value in enumerate(sorted(ips))))


def translate(frame, amap):
    return Frame(amap.mac_of(frame.eth_src), amap.mac_of(frame.eth_dst), frame.op,
                 amap.mac_of(frame.sha), amap.ip_of(frame.spa),
                 amap.mac_of(frame.tha), amap.ip_of(frame.tpa))


def map_key(key, amap, domain=None):
    kind = key[0]
    current = key[1] if domain is None else domain
    if kind in ('request', 'reply'):
        return (kind, current, amap.mac_of(key[2]), amap.ip_of(key[3]),
                amap.mac_of(key[4]), amap.ip_of(key[5]))
    if kind == 'binds':
        return ('binds', current, amap.ip_of(key[2]), amap.mac_of(key[3]))
    if kind == 'interface':
        return ('interface', current, amap.mac_of(key[2]), amap.ip_of(key[3]))
    if kind == 'answer':
        return ('answer', current, map_key(key[2], amap, current),
                map_key(key[3], amap, current))
    raise ValidationError('unknown relation kind %r' % (kind,))


def expected_relations(analysis, amap, domain=None, offset=0):
    result = {}
    for key, scope in analysis.rel.items():
        target = result.setdefault(map_key(key, amap, domain), set())
        if key[0] == 'answer':
            target.update((request_index + offset, reply_index + offset)
                          for request_index, reply_index in scope)
        else:
            target.update(index + offset for index in scope)
    return dict((key, frozenset(scope)) for key, scope in result.items())


def relation_diff(expected, actual):
    issues = []
    for key in sorted(expected, key=repr):
        if key not in actual:
            issues.append({'type': 'missing', 'kind': key[0], 'key': jsonable(key),
                           'expected': sorted(expected[key])})
        elif expected[key] != actual[key]:
            issues.append({'type': 'evidence', 'kind': key[0], 'key': jsonable(key),
                           'expected': sorted(expected[key]),
                           'actual': sorted(actual[key])})
    for key in sorted(actual, key=repr):
        if key not in expected:
            issues.append({'type': 'extra', 'kind': key[0], 'key': jsonable(key),
                           'actual': sorted(actual[key])})
    relations_ok = not any(item['type'] in ('missing', 'extra') for item in issues)
    evidence_ok = not any(item['type'] == 'evidence' for item in issues)
    return issues, relations_ok, evidence_ok


def jsonable(value):
    if isinstance(value, tuple):
        return [jsonable(item) for item in value]
    return value


def derive_mapping(before, after):
    """Derive and verify a field-wise bijection between two domain captures."""
    if len(before.packets) != len(after.packets):
        raise ValidationError('packet count changed for %s' % before.name)
    macs, ips = {}, {}

    def put(pairs, source, target, special, kind):
        if special(source):
            if source != target:
                raise ValidationError('%s special value moved' % kind)
            return
        if pairs.setdefault(source, target) != target:
            raise ValidationError('%s map is not a function' % kind)

    for old, new in zip(before.packets, after.packets):
        if old.op != new.op:
            raise ValidationError('ARP operation changed in %s' % before.name)
        for field in ('eth_src', 'eth_dst', 'sha', 'tha'):
            put(macs, getattr(old, field), getattr(new, field), special_mac, 'MAC')
        for field in ('spa', 'tpa'):
            put(ips, getattr(old, field), getattr(new, field), special_ip, 'IP')

    old_item = analyze(before.name, before.packets)
    new_item = analyze(after.name, after.packets)
    if set(macs) != set(old_item.macs) or set(ips) != set(old_item.ips):
        raise ValidationError('map does not cover domain %s' % before.name)
    if len(set(macs.values())) != len(macs) or len(set(ips.values())) != len(ips):
        raise ValidationError('map is not injective in domain %s' % before.name)
    if set(macs.values()) != set(new_item.macs) or set(ips.values()) != set(new_item.ips):
        raise ValidationError('map image differs from rewritten domain %s' % before.name)
    return AddressMap(macs, ips)


def domain_images(analysis, amap):
    macs = set(amap.mac_of(value) for value in analysis.macs)
    ips = set(amap.ip_of(value) for value in analysis.ips)
    if len(macs) != len(analysis.macs) or len(ips) != len(analysis.ips):
        raise ValidationError('address images collide inside %s' % analysis.domain)
    return {'mac': macs, 'ip': ips}


def address_overlap(domains, maps):
    seen = {'mac': defaultdict(set), 'ip': defaultdict(set)}
    images = {}
    for name in sorted(domains):
        analysis = analyze(name, domains[name].packets)
        image = domain_images(analysis, maps[name])
        images[name] = image
        for kind in ('mac', 'ip'):
            for value in image[kind]:
                seen[kind][value].add(name)
    overlap = {
        'mac': dict((value, sorted(names)) for value, names in seen['mac'].items()
                    if len(names) > 1),
        'ip': dict((value, sorted(names)) for value, names in seen['ip'].items()
                   if len(names) > 1),
    }
    public_images = dict((name, {'mac': sorted(image['mac']), 'ip': sorted(image['ip'])})
                         for name, image in images.items())
    return overlap, public_images


def validate_domains(before, after):
    """Validate one rewritten capture per original broadcast domain."""
    report = {'mode': 'per_domain', 'verdict': 'legitimate_rename', 'domains': {},
              'overlap': {'mac': {}, 'ip': {}}, 'images': {}}
    if set(before) != set(after):
        report.update({'verdict': 'relation_mismatch', 'reason': 'domain name sets differ'})
        return report
    maps = {}
    broken = False
    for name in sorted(before):
        try:
            amap = derive_mapping(before[name], after[name])
            maps[name] = amap
            old_item = analyze(name, before[name].packets)
            new_item = analyze(name, after[name].packets)
            issues, relations_ok, evidence_ok = relation_diff(
                expected_relations(old_item, amap), new_item.rel)
            report['domains'][name] = {
                'packets': len(old_item.packets), 'macs': len(old_item.macs),
                'ips': len(old_item.ips), 'mapping': amap.as_dict(),
                'counts': counts(old_item),
                'bijection': True, 'relations': relations_ok, 'evidence': evidence_ok,
                'issues': issues,
            }
        except (ValidationError, InvalidPacket) as exc:
            broken = True
            report['domains'][name] = {'bijection': False, 'relations': False,
                                       'evidence': False, 'error': str(exc)}

    if len(maps) == len(before):
        report['overlap'], report['images'] = address_overlap(before, maps)
    if broken:
        report['verdict'] = 'relation_mismatch'
        report['reason'] = 'a domain is not a field-wise bijection'
    elif report['overlap']['mac'] or report['overlap']['ip']:
        report['verdict'] = 'domain_merge'
        report['reason'] = 'rewritten images overlap; merged review cannot separate the domains'
    elif any(not item.get('relations', False) or not item.get('evidence', False)
             for item in report['domains'].values()):
        report['verdict'] = 'relation_mismatch'
        report['reason'] = 'relations or evidence scopes differ after rewriting'
    else:
        report['reason'] = 'each domain has an independent bijection and exact relation/evidence mapping'
    return report


def merged_labels(order, domains):
    labels = []
    for name in order:
        labels.extend([name] * len(domains[name].packets))
    return labels


def cross_answer_edges(packets, labels):
    edges = []
    for reply_index, answer in enumerate(packets):
        if answer.op != ARP_OP_REPLY:
            continue
        for request_index in range(reply_index):
            question = packets[request_index]
            if answers(question, answer) and labels[request_index] != labels[reply_index]:
                edges.append({'request': request_index, 'request_domain': labels[request_index],
                              'reply': reply_index, 'reply_domain': labels[reply_index]})
    return edges


def contaminated_evidence(analysis, labels):
    result = []
    for key in sorted(analysis.rel, key=repr):
        evidence = analysis.rel[key]
        if key[0] == 'answer':
            indices = [index for pair in evidence for index in pair]
        else:
            indices = list(evidence)
        names = sorted(set(labels[index] for index in indices))
        if len(names) > 1:
            result.append({'kind': key[0], 'key': jsonable(key),
                           'evidence': sorted(evidence), 'domains': names})
    return result


def validate_merged(before, merged, maps, order):
    """Validate a concatenated capture after domain tags are removed."""
    report = {'mode': 'merged', 'verdict': 'legitimate_rename', 'domains': {},
              'overlap': {'mac': {}, 'ip': {}}, 'images': {},
              'cross_answer_edges': [], 'contaminated_evidence': []}
    expected_count = sum(len(before[name].packets) for name in order)
    if len(merged) != expected_count:
        report.update({'verdict': 'relation_mismatch', 'reason': 'merged packet count changed'})
        return report

    expected = {}
    offset = 0
    for name in order:
        item = analyze(name, before[name].packets)
        domain_images(item, maps[name])
        mapped = expected_relations(item, maps[name], domain='merged', offset=offset)
        for key, scope in mapped.items():
            expected.setdefault(key, set()).update(scope)
        report['domains'][name] = {
            'packets': len(item.packets), 'offset': offset, 'bijection': True,
            'mapping': maps[name].as_dict(), 'counts': counts(item)}
        offset += len(item.packets)

    actual = analyze('merged', merged)
    issues, relations_ok, evidence_ok = relation_diff(
        dict((key, frozenset(scope)) for key, scope in expected.items()), actual.rel)
    labels = merged_labels(order, before)
    report['overlap'], report['images'] = address_overlap(before, maps)
    report['cross_answer_edges'] = cross_answer_edges(merged, labels)
    report['contaminated_evidence'] = contaminated_evidence(actual, labels)
    relations_ok = relations_ok and not report['cross_answer_edges']
    evidence_ok = evidence_ok and not report['contaminated_evidence']
    report.update({'issues': issues, 'relations': relations_ok, 'evidence': evidence_ok,
                   'actual_counts': counts(actual)})

    if report['overlap']['mac'] or report['overlap']['ip']:
        report['verdict'] = 'domain_merge'
        report['reason'] = 'overlapping images collapse two broadcast domains into one address space'
    elif report['cross_answer_edges']:
        report['verdict'] = 'domain_merge'
        report['reason'] = 'merged capture has request/reply edges across former domain boundaries'
    elif not relations_ok or not evidence_ok:
        report['verdict'] = 'relation_mismatch'
        report['reason'] = 'relations or evidence scopes differ in the merged capture'
    else:
        report['reason'] = 'disjoint images keep both domains recoverable from addresses alone'
    return report


def build_sample():
    """Two isolated domains that intentionally reuse the same test addresses."""
    first = Endpoint('02:00:00:00:aa:01', '192.168.10.10')
    second = Endpoint('02:00:00:00:aa:02', '192.168.10.20')
    return {
        'A': Domain('A', [request(first, second), reply(second, first),
                          request(second, first), reply(first, second)]),
        'B': Domain('B', [request(second, first), reply(first, second),
                          request(first, second), reply(second, first)]),
    }


def rewrite(domains, maps):
    return dict((name, Domain(name, [translate(packet, maps[name])
                                     for packet in domains[name].packets]))
                for name in sorted(domains))


def counterexample():
    """One normal request from A and one normal reply from B."""
    first = Endpoint('02:00:00:00:aa:01', '192.168.10.10')
    second = Endpoint('02:00:00:00:aa:02', '192.168.10.20')
    domains = {'A': Domain('A', [request(first, second)]),
               'B': Domain('B', [reply(second, first)])}
    amap = one_global_map(domains)
    return domains, [translate(packet, amap) for packet in
                     domains['A'].packets + domains['B'].packets], ['A', 'B']


def write_pcap(path, packets):
    with open(path, 'wb') as output:
        writer = dpkt.pcap.Writer(output)
        for index, packet in enumerate(packets):
            writer.writepkt(packet.to_bytes(), ts=1.0 + index * 0.001)


def read_pcap(path):
    packets = []
    with open(path, 'rb') as source:
        reader = dpkt.pcap.Reader(source)
        if reader.datalink() != DLT_EN10MB:
            raise InvalidPacket('pcap is not Ethernet')
        for _, buf in reader:
            packets.append(Frame.from_bytes(buf))
    return packets


def shared_addresses(frames, labels):
    by_domain = defaultdict(lambda: {'mac': set(), 'ip': set()})
    for frame, label in zip(frames, labels):
        for value in (frame.eth_src, frame.eth_dst, frame.sha, frame.tha):
            if not special_mac(value):
                by_domain[label]['mac'].add(value)
        for value in (frame.spa, frame.tpa):
            if not special_ip(value):
                by_domain[label]['ip'].add(value)
    result = {'mac': {}, 'ip': {}}
    names = sorted(by_domain)
    for index, left in enumerate(names):
        for right in names[index + 1:]:
            for kind in ('mac', 'ip'):
                for value in by_domain[left][kind] & by_domain[right][kind]:
                    result[kind].setdefault(value, set()).update((left, right))
    return dict((kind, dict((value, sorted(names)) for value, names in values.items()))
                for kind, values in result.items())


def replay(path, split, names=None):
    """Replay a merged pcap together with its original per-packet domain split."""
    frames = read_pcap(path)
    if sum(split) != len(frames):
        raise ValidationError('split does not sum to packet count')
    names = names or [chr(ord('A') + index) for index in range(len(split))]
    labels = []
    true_answers = 0
    per_domain = {}
    start = 0
    for name, count in zip(names, split):
        chunk = frames[start:start + count]
        labels.extend([name] * count)
        item = analyze(name, chunk)
        true_answers += counts(item).get('answer', 0)
        per_domain[name] = counts(item)
        start += count
    merged = analyze('merged', frames)
    cross = cross_answer_edges(frames, labels)
    shared = shared_addresses(frames, labels)
    merged_answers = counts(merged).get('answer', 0)
    if cross or shared['mac'] or shared['ip']:
        verdict = 'domain_merge'
    elif merged_answers != true_answers:
        verdict = 'relation_mismatch'
    else:
        verdict = 'legitimate_rename'
    return {'pcap': path, 'packets': len(frames), 'split': dict(zip(names, split)),
            'per_domain': per_domain, 'true_answers': true_answers,
            'merged_answers': merged_answers, 'cross_answer_edges': cross,
            'shared_addresses': shared, 'verdict': verdict}


def display_path(path):
    relative = os.path.relpath(path)
    return path if relative.startswith('..') else relative


def print_report(title, report):
    print('\n== %s ==' % title)
    print('verdict: %s' % report['verdict'])
    print('reason: %s' % report.get('reason', ''))
    for name, item in sorted(report.get('domains', {}).items()):
        print('  %s: packets=%s bijection=%s relations=%s evidence=%s' % (
            name, item.get('packets', '?'), item.get('bijection', '?'),
            item.get('relations', report.get('relations', '?')),
            item.get('evidence', report.get('evidence', '?'))))
        if item.get('error'):
            print('    error: %s' % item['error'])
    if report.get('overlap', {}).get('mac'):
        print('  overlapping MACs: %s' % report['overlap']['mac'])
    if report.get('overlap', {}).get('ip'):
        print('  overlapping IPs: %s' % report['overlap']['ip'])
    if report.get('cross_answer_edges'):
        print('  cross-domain answers: %d' % len(report['cross_answer_edges']))
        for edge in report['cross_answer_edges'][:4]:
            print('    %s request #%d -> %s reply #%d' % (
                edge['request_domain'], edge['request'], edge['reply_domain'], edge['reply']))
    if report.get('contaminated_evidence'):
        print('  contaminated evidence scopes: %d' % len(report['contaminated_evidence']))
        for item in report['contaminated_evidence'][:3]:
            print('    %s evidence=%s domains=%s' % (
                item['kind'], item['evidence'], item['domains']))


def generate(outdir):
    before = build_sample()
    order = sorted(before)
    maps = per_domain_maps(before)
    after = rewrite(before, maps)
    merged_legit = [packet for name in order for packet in after[name].packets]

    global_map = one_global_map(before)
    global_maps = dict((name, global_map) for name in order)
    after_global = rewrite(before, global_maps)
    merged_global = [packet for name in order for packet in after_global[name].packets]

    small, small_merged, small_order = counterexample()
    small_map = one_global_map(small)
    reports = {
        'per_domain': validate_domains(before, after),
        'merged_legit': validate_merged(before, merged_legit, maps, order),
        'merged_naive': validate_merged(
            before, merged_global, global_maps, order),
        'counterexample': validate_merged(
            small, small_merged, dict((name, small_map) for name in small_order), small_order),
    }

    if outdir:
        if not os.path.isdir(outdir):
            os.makedirs(outdir)
        for name in order:
            write_pcap(os.path.join(outdir, 'domain-%s.pcap' % name.lower()),
                       before[name].packets)
            write_pcap(os.path.join(outdir, 'rewritten-%s.pcap' % name.lower()),
                       after[name].packets)
        write_pcap(os.path.join(outdir, 'merged-legit.pcap'), merged_legit)
        write_pcap(os.path.join(outdir, 'merged-naive.pcap'), merged_global)
        write_pcap(os.path.join(outdir, 'counterexample.pcap'), small_merged)
        manifest = {
            'format': 'plain Ethernet II + ARP request/reply; no VLAN tags',
            'domains': dict((name, {
                'original': 'domain-%s.pcap' % name.lower(),
                'rewritten': 'rewritten-%s.pcap' % name.lower(),
                'packets': len(before[name].packets),
                'mapping': maps[name].as_dict(),
            }) for name in order),
            'merged': {'order': order, 'legit': 'merged-legit.pcap',
                       'naive': 'merged-naive.pcap'},
            'counterexample': {'pcap': 'counterexample.pcap', 'split': [1, 1],
                               'domains': ['A', 'B']},
        }
        with open(os.path.join(outdir, 'manifest.json'), 'w') as output:
            json.dump(manifest, output, indent=2, sort_keys=True)
            output.write('\n')
        with open(os.path.join(outdir, 'report.json'), 'w') as output:
            json.dump(reports, output, indent=2, sort_keys=True)
            output.write('\n')
        replay_cmd = 'python examples/arp_domain_rewrite.py replay %s --split 1,1' % (
            display_path(os.path.join(outdir, 'counterexample.pcap')))
        with open(os.path.join(outdir, 'README.md'), 'w') as output:
            output.write(
                '# ARP broadcast-domain review sample\n\n'
                'Plain Ethernet II / ARP only. A and B intentionally reuse the '
                'same test MAC/IP addresses.\n\n'
                '* `domain-a.pcap`, `domain-b.pcap`: originals.\n'
                '* `rewritten-a.pcap`, `rewritten-b.pcap`: independent bijections.\n'
                '* `merged-legit.pcap`: disjoint images; domains remain recoverable.\n'
                '* `merged-naive.pcap`: one global map; A and B collapse.\n'
                '* `counterexample.pcap`: two frames; replay with `%s`.\n\n'
                'The two-frame counterexample is one A request plus one B reply; '
                'B\'s matching request is outside that sliced excerpt.\n\n'
                '`report.json` uses `legitimate_rename` when every domain has an '
                'independent bijection and the relation plus evidence scopes map '
                'exactly. It uses `domain_merge` when rewritten images overlap, '
                'cross-domain request/reply edges appear, or evidence scopes mix '
                'packets from both domains.\n' % replay_cmd)
    return before, after, maps, order, reports


def main(argv=None):
    parser = argparse.ArgumentParser(description='ARP broadcast-domain rewrite validator')
    sub = parser.add_subparsers(dest='command')
    demo = sub.add_parser('demo', help='generate pcaps and validate rewrites')
    demo.add_argument('--out', default=os.path.join(_HERE, 'data', 'arp-domain-review'))
    demo.add_argument('--json', action='store_true')
    replay_parser = sub.add_parser('replay', help='replay a merged pcap with its domain split')
    replay_parser.add_argument('pcap')
    replay_parser.add_argument('--split', required=True)
    replay_parser.add_argument('--names')
    args = parser.parse_args(argv)

    if args.command == 'replay':
        names = args.names.split(',') if args.names else None
        result = replay(args.pcap, [int(part) for part in args.split.split(',')], names)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0

    outdir = getattr(args, 'out', os.path.join(_HERE, 'data', 'arp-domain-review'))
    _, _, _, _, reports = generate(outdir)
    checks_ok = (
        reports['per_domain']['verdict'] == 'legitimate_rename' and
        reports['merged_legit']['verdict'] == 'legitimate_rename' and
        reports['merged_naive']['verdict'] == 'domain_merge' and
        reports['counterexample']['verdict'] == 'domain_merge')
    if getattr(args, 'json', False):
        print(json.dumps(reports, indent=2, sort_keys=True))
        return 0 if checks_ok else 1
    print('ARP broadcast-domain rewrite validator')
    print('two isolated domains each reuse 192.168.10.10/.20 and 02:00:00:00:aa:01/.02')
    print_report('independent per-domain bijections', reports['per_domain'])
    print_report('per-domain rewrite, tag-free merged capture', reports['merged_legit'])
    print_report('one global map, merged capture', reports['merged_naive'])
    print_report('two-frame replay counterexample', reports['counterexample'])
    print('\nartifacts: %s' % display_path(outdir))
    print('replay: python examples/arp_domain_rewrite.py replay %s --split 1,1' % (
        display_path(os.path.join(outdir, 'counterexample.pcap'))))
    return 0 if checks_ok else 1


if __name__ == '__main__':
    sys.exit(main())
