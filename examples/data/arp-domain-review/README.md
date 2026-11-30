# ARP broadcast-domain review sample

Plain Ethernet II / ARP only. A and B intentionally reuse the same test MAC/IP addresses.

* `domain-a.pcap`, `domain-b.pcap`: originals.
* `rewritten-a.pcap`, `rewritten-b.pcap`: independent bijections.
* `merged-legit.pcap`: disjoint images; domains remain recoverable.
* `merged-naive.pcap`: one global map; A and B collapse.
* `counterexample.pcap`: two frames; replay with `python examples/arp_domain_rewrite.py replay examples/data/arp-domain-review/counterexample.pcap --split 1,1`.

The two-frame counterexample is one A request plus one B reply; B's matching request is outside that sliced excerpt.

`report.json` uses `legitimate_rename` when every domain has an independent bijection and the relation plus evidence scopes map exactly. It uses `domain_merge` when rewritten images overlap, cross-domain request/reply edges appear, or evidence scopes mix packets from both domains.
