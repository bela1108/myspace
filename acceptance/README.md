# Five-node correction acceptance graph

`five_node_graph.json` is the acceptance fixture for offline analyst corrections.
It contains exactly five observations:

1. `submission:first` — the first submission of the email link.
2. `submission:second` — the same email link submitted a second time.
3. `target:legacy` — the first submission's target, later corrected offline.
4. `target:corrected` — the destination confirmed by the correction.
5. `domain:legacy.example` — the domain derived from the legacy target.

```mermaid
graph LR
  S1[submission:first] --> T1[target:legacy]
  T1 --> D[domain:legacy.example]
  S1 --> T2[target:corrected]
  S2[submission:second] -. late independent confirmation .-> D
  C1[[correction:first-target]] -. retracts .-> T1
```

The loader applies `correction:first-target`, then adds the late
`edge:second-domain`, then replays the same correction twice. The expected
result is:

- `target:legacy` is invalid and both of its outgoing edges stop carrying
  support.
- `domain:legacy.example` is initially invalidated by propagation, then becomes
  valid again because it has the independent `submission:second` source.
- `target:corrected` and its edge remain valid.
- Both replays are no-ops. They do not retract the later-confirmed
  `edge:second-domain`.

Run the acceptance test with:

```
python -m unittest unfurl.tests.unit.test_corrections -v
```
