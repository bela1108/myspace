# Migration sign-off record

Two workstreams touch the XML import service at the same time: one swaps
the parser backend, the other only updates the document format.  This
directory holds an offline-replayable sign-off record that prevents the
security review from accepting half of the result from each task.

## Model

A *condition* is one cell of the migration matrix (backend x format),
declared explicitly in `config.json` together with the defense options and
the input samples.  Every condition is observed by two sources:

- **backend** -- defense enforcement: attack samples must be rejected with
  the expected defusedxml exception, the benign document must parse.
- **format** -- document conformance: the benign document must expose the
  expected root element, version attribute and required children.

Both sources are stored in `record.json` under one content fingerprint
covering the condition config, the defense options, the sample specs, the
backend module sources and the SHA-256 of every input sample.  A condition
is `signed` only when both sources pass under the *same* fingerprint, so
mixing observations from two different runs is impossible.

## Commands

```
python -m signoff run      # observe changed conditions, update record.json
python -m signoff verify   # offline replay of every observation
python -m signoff status   # sign-off matrix without running probes
```

`verify` recomputes all fingerprints and re-runs every probe offline (the
samples never touch the network) and fails if the record does not replay,
if a source was recorded under a different fingerprint, or if any
condition is not signed.

## Reset semantics

`run` recomputes the fingerprint of every condition and only re-observes
the affected ones:

- a format sample changes -> only conditions of that format reset;
- a backend module changes -> only conditions of that backend reset;
- a shared attack sample or shared source changes -> all conditions reset.

Untouched conditions keep their existing sign-off byte-for-byte; reset
conditions keep their previous entry under `superseded` for audit.

## Samples

Short benign documents (`doc_v1`, `doc_v2`, the latter simulating the
format-team update) and minimal attack probes (entity, DTD, external
entity) live in `samples/`.  Simulated changes to these files are
sufficient to exercise the reset semantics; see `tests.py`.

Run the tests with:

```
python -m unittest signoff.tests
```
