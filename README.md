python-evtx
===========

Introduction
------------

python-evtx is a pure Python parser for recent Windows Event Log files (those with the file extension ".evtx").  The module provides programmatic access to the File and Chunk headers, record templates, and event entries.  For example, you can use python-evtx to review the event logs of Windows 7 systems from a Mac or Linux workstation. The structure definitions and parsing strategies were heavily inspired by the work of Andreas Schuster and his Perl implementation "Parse-Evtx".

Background
----------
With the release of Windows Vista, Microsoft introduced an updated event log file format.  The format used in Windows XP was a circular buffer of record structures that each contained a list of strings.  A viewer resolved templates hosted in system library files and inserted the strings into appropriate positions.  The newer event log format is proprietary binary XML.  Unpacking chunks from an event log file from Windows 7 results in a complete XML document with a variable schema.  The changes helped Microsoft tune the file format to real-world uses of event logs, such as long running logs with hundreds of megabytes of data, and system independent template resolution.

Related Work
------------
Andreas Schuster released the first public description of the .evtx file format in 2007.  He is the author of the thorough document "Introducing the Microsoft Vista event log file format" that describes the motivation and details of the format.  Mr. Schuster also maintains the Perl implementation of a parser called "Parse-Evtx".  I referred to the source code of this library extensively during the development of python-evtx.

Joachim Metz also released a cross-platform, LGPL licensed C++ based parser in 2011.  His document "Windows XML Event Log (EVTX): Analysis of EVTX" provides a detailed description of the structures and context of newer event log files.

Dependencies
------------
python-evtx is a pure Python 3 module, so it works equally well across platforms like Windows, macOS, and Linux. 

python-evtx operates on event log files from Windows operating systems newer than Windows Vista.  These files typically have the file extension .evtx.  Version 5.09 of the `file` utility identifies such a file as "MS Vista Windows Event Log".  To manual confirm the file type, look for the ASCII string "ElfFile" in the first seven bytes:

    willi/evtx  » xxd -l 32 Security.evtx 
    0000000: 456c 6646 696c 6500 0000 0000 0000 0000  ElfFile.........
    0000010: d300 0000 0000 0000 375e 0000 0000 0000  ........7^......


Examples
--------
Provided with the parsing module `Evtx` are four scripts that mimic the tools distributed with Parse-Evtx.  `evtx_info.py` prints metadata about the event log and verifies the checksums of each chunk.  `evtx_templates.py` builds and prints the templates used throughout the event log. `evtx_dump.py` parses the event log and transforms the binary XML into a human readable ASCII XML format. Finally, `evtx_dump_json.py` parses event logs, similar to `evtx_dump.py` and transforms the binary XML into JSON with the added capability to output the JSON array to a file. 

Note the length of the `evtx_dump.py` script: its only 20 lines.  Now, review the contents and notice the complete implementation of the logic:

    print(e_views.XML_HEADER)
    print('<Events>')
    for record in log.records:
        print(record.xml())
    print('</Events>')  

Working with python-evtx is really easy!


Installation
------------
Updates to python-evtx are pushed to PyPi, so you can install the module using `pip`.  For example:

    pip install python-evtx

The source code for python-evtx is hosted at Github, and you may download, fork, and review it from this repository (http://www.github.com/williballenthin/python-evtx).  Please report issues or feature requests through Github's bug tracker associated with the project.

Merged evidence views
---------------------
Two audit groups can sample the same EVTX period with the same rule without
landing on the same original record.  `Evtx.evidence` merges independent
sampling sheets into a queryable view that keeps selection responsibility and
record provenance attached to every result.

Record identity is the SHA-256 digest of the raw EVTX record bytes.  Paths and
record numbers are provenance, not identity, so byte-identical records from two
copies resolve to one original.  The merge report separates:

- `reliable_intersection`: two or more groups selected the same record, and
  every contributing chunk and record passed checksum verification.
- `unconfirmed_intersection`: the record digests match, but chunk verification
  or a sheet's claimed provenance does not.
- `potential_duplicates`: different groups selected different record identities
  whose normalized event content is identical or highly similar.
- `within_group_repeats` and `unique_selections`: the remaining single-group
  cases.

Sealed sampling JSON looks like this (the seal is SHA-256 over the canonical
payload, excluding the seal itself):

```json
{
  "payload": {
    "schema": "evtx-sampling-sheet/v1",
    "sheet_id": "AUDIT-A-001",
    "group": "A",
    "sampling_rule": {"id": "same-period-rule"},
    "source": "../security.evtx",
    "selections": [
      {"selection_id": "A-001", "source": "../security.evtx", "record_number": 22}
    ]
  },
  "seal": {"algorithm": "sha256", "digest": "..."}
}
```

Use the CLI to produce a text or JSON report, query a section, write SQLite,
or restore records while retaining every sheet/group reference:

```sh
evtx_merge_evidence --require-sealed \
    tests/data/evidence/audit-a.sampling.json \
    tests/data/evidence/audit-b.sampling.json

evtx_merge_evidence --require-sealed --format json --json-out view.json \
    tests/data/evidence/audit-a.sampling.json \
    tests/data/evidence/audit-b.sampling.json

evtx_merge_evidence --require-sealed --classification potential \
    tests/data/evidence/audit-a.sampling.json \
    tests/data/evidence/audit-b.sampling.json

evtx_merge_evidence --require-sealed --restore-dir restored \
    tests/data/evidence/audit-a.sampling.json \
    tests/data/evidence/audit-b.sampling.json
```

The equivalent API is `build_merged_evidence_view()`, or
`MergedEvidenceView.from_sheets()` for an object with `.query()`.

Development
-----------
For formatting, use isort:
    
    isort --length-sort --profile black --line-length=120 Evtx/ scripts/ tests/

and black:

    black --line-length=120 Evtx/ scripts/ tests/

For linting, use ruff:

    ruff check Evtx/ scripts/ tests/

Or use [just](https://github.com/casey/just) to run the linters:

    just lint

License
-------
python-evtx is licensed under the Apache License, Version 2.0.  This means it is freely available for use and modification in a personal and professional capacity.  
