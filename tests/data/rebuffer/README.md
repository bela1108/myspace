# ETL re-buffering regression pair

This directory contains a minimal pair of independently replayable ETL samples.
Both samples contain the same five well-formed events in the same order. The only
configuration difference is the buffer size: `0x268` bytes for `frame_a` and
`0x270` bytes for `frame_b`. That eight-byte difference moves one record across
the first buffer boundary, which moves every event's evidence coordinate.

The `.etl.hex` files are the exact sample bytes, hex encoded so the pair stays
reviewable and diffable as text. `manifest.json` records the logical records,
the expected fields, the record-to-buffer layout, and every evidence coordinate.

Replay the pair from the repository root:

```bash
python tests/data/rebuffer/replay.py
```

To also decode the pair into `.etl` files:

```bash
python tests/data/rebuffer/replay.py --extract /tmp/rebuffer-pair
```

Regenerate the pair and manifest from the deterministic seed:

```bash
python -m tests.rebuffer_samples
```

The replay checks event order and fields against the manifest in both framings,
then checks that the observed record/payload coordinates match the manifest and
move when the buffer boundary moves. Events are never split across buffers;
records are aligned to eight bytes, inter-record alignment padding is zero, and
unused buffer space is filled with `0xFF` so the parser stops at the buffer end.
