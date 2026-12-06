![Supported Python versions](https://img.shields.io/badge/python-3.7+-blue.svg) [![Twitter](https://img.shields.io/twitter/follow/skelsec?label=skelsec&style=social)](https://twitter.com/intent/follow?screen_name=skelsec)

## :triangular_flag_on_post: Sponsors

If you like this project, consider sponsoring it on GitHub! [Sponsors](https://github.com/sponsors/skelsec/)

# minidump
Python library to parse and read Microsoft minidump file format. Can create minidumps on Windows machines using the windows API (implemented with ctypes).

# Requirements
Python >= 3.6

# Basic Usage
This module is primarily intended to be used as a library, however for the sake of demonstarting its capabilities there is a command line tool implemented called `minidump`. This tool has the following modes of operation.

#### Console
One-shot parsing and information retrieval.  
  
```minidump.py --all <mindidump file>  ```  
See help for possible options.
#### Shell
There is and interactive command shell to get all info (modules, threads, excetpions etc) and browse the virtual memory of the process dumped (read/read int/read uint/move/peek/tell)  
  
```minidump.py -i <mindidump file>  ```  
Once in the shell, all commands are documented. Use the `?` command to see all options.

# Advanced usage
After parsing the minidump file, you can use the MinidumpFileReader and MinidumpBufferedReader objects to perform various searches/reads in the dumped process' address space.  
Those objects will be able to read and search the VA of the dumped process and have a notion on integer sizes based on the CPU arch.

# Creating minidump file
The ```createminidump.py``` script in the utils folder uses the Windows API to create minidump files. This script can also dump processes running on a different user context by enabling ```SeDebugPrivilege```.  
Of course it only works if you are running it as administrator or a use that has ```SeDebugPrivilege```.

# Installing
```python3 setup.py install```

# Provable read route for partial crash evidence

`minidump/read_route.py` adds a read-only, source-attested analysis entry point for the investigation shape in this task: a scheduling-service minidump saved only a few key threads, the exceptional thread's instruction is visible in the exception stream, and the related stack segment is held in a separate evidence piece.

The builder turns the three primary facts into an ordered route:

1. Exception stream record -> exception thread id, exception code and `ExceptionAddress`, with the fixed 168-byte record file offset as location proof.
2. Exception thread -> ThreadList record plus the exception-stream and thread-list CONTEXT snapshots (RIP/RSP/RBP), with an explicit `match` / `diverge` cross-check against `ExceptionAddress`.
3. Memory read results -> instruction bytes at the exception address and the local stack window above RSP; every fragment carries source id, address, length, file offset and SHA-256.

The evidence rules from the brief are enforced:

- Address overlap: every intersecting memory source is read over the intersection; overlapping intervals are grouped with per-source digests and `identical` / `conflict` agreement.
- Same-address independent evidence: a memory-stream segment, the thread stack descriptor and an external artifact keep separate attestations even when their bytes agree; source identity is never merged.
- Preservation permission (`CustodyGrant`): external artifacts are read only when a grant lists the source and covers the interval; preservation hashes are verified. Missing or out-of-range grants produce denial gaps instead of bytes.
- Same-source gate: a separate stack artifact can supplement cited fragments only when its `collection_id` matches the case collection (or a hash-backed attestation chain verifies). Otherwise it remains independent evidence.
- Call-path discipline: the module never emits a complete call path. Exact stack fragments are cited only from the collection's own stack bytes or admitted same-source supplements; raw return-address hits are labelled `raw_candidate_not_unwound`. Without a collection stack segment the assessment is `not_established` and the report lists the exact completion scope.

Library usage:

```python
from minidump.minidumpfile import MinidumpFile
from minidump.read_route import build_read_route, ExternalEvidence, CustodyGrant

mf = MinidumpFile.parse("service.dmp")
report = build_read_route(
    mf,
    external=[ExternalEvidence.from_file("stack_other.bin", 0x20F000,
                                          source_id="ext-stack-01",
                                          collection_id="COL-SCHED-...")],
    grant=CustodyGrant.from_json("grant.json"),
    collection_id="COL-SCHED-...",
    case_id="case-070",
)
print(report.render_markdown())
report.write_json("read_route.json")
```

Empty board (no evidence on the board yet) delivers only the known exception location slots and the scope that must be completed:

```python
report = build_read_route(case_id="case-070")
report.write_markdown("forensic_report.md")
```

Command line (single line):

```bash
python -m minidump service.dmp --read-route --route-manifest manifest.json --route-grant grant.json --route-case-id case-070 --route-collection-id COL-SCHED-... --route-out report.md --route-json report.json
python -m minidump --read-route --route-case-id case-070 --route-out forensic_report.md
```

A manifest JSON lists external artifacts (`source_id`, `path`, `base_address`, `collection_id`, `thread_id`, `captured_at`) and may embed the `grant` object; relative artifact paths resolve next to the manifest.

Regression tests build synthetic AMD64 minidumps by hand (no real evidence required) and cover the full route, overlap and independent sources, grant denial/scope/hash mismatch, same-source stack supplementation, independent-artifact blocking, context divergence, the empty-board delivery and the CLI:

```bash
pytest tests/
```
