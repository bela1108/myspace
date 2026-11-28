# Reference manifest acceptance

`run_acceptance.py` builds a synthetic minidump with one module (`demo.dll`)
and five memory segments.  Only the four segments that intersect the module are
put in the handoff manifest, and the segment crossing the module end is clipped
to the module boundary.

The manifest contains no process memory bytes.  It records:

- the module address range;
- each covered virtual interval and its file offset/size in the sample;
- the sample SHA-256 and sampling timestamp, which identify the sampling;
- a SHA-256 of each referenced interval, so the receiver can check that the
  reference still points at the sampled bytes;
- the stream-directory entries that supplied the ranges.

The review sequence is `accept(r0000)`, `reject(r0001)`, `accept(r0002)`.
`receipt.json` is the third cumulative record.  It keeps the exact rejection
`[0x2000, 0x2400)` while showing `r0000` and `r0002` accepted and `r0003`
pending.  Rejections are stored as interval states, so a later decision on a
different range cannot erase the rejected hole.

Run:

```sh
python acceptance/run_acceptance.py
```

The script writes `demo.dmp`, `manifest.json`, `ledger.json`, and `receipt.json`
next to itself, verifies the manifest against the sample, and verifies that the
receipt replays to the same accepted/rejected intervals.
