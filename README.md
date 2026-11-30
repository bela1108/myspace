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


Correlating task evidence across captures
-----------------------------------------
`Evtx.Correlation` reconstructs execution chains when a task's start, progress,
and terminal status live in different preserved EVTX files.  The investigator
supplies two things:

* a role map (ordered lifecycle roles such as `start -> process -> finish`) and
  the event properties that identify each role; and
* the field(s) that form the instance identifier, optionally per role.

The instance identifier is the only grouping key.  Two concurrent runs of the
same task are kept apart even when their events interleave and their task names
match.  A terminal record from the next run is never backfilled into the
previous run.  Records that lack the identifier are listed as unattributed
instead of being guessed into a chain.

Each source also carries its own capture window (`coverage`).  Gaps are computed
per source and are never filled from another capture.  When no terminal record
is proven for an instance, the report prints the last proven position and the
independent gaps that may still explain the missing end:

```python
from Evtx.Correlation import CorrelationPlan, RoleSelector, correlate, load_evtx_source

plan = CorrelationPlan(
    roles={
        "start": RoleSelector(event_ids=[100]),
        "process": RoleSelector(event_ids=[200]),
        "finish": RoleSelector(event_ids=[201]),
    },
    instance_id="TaskInstanceId",
    task_name_field="TaskName",
)

sources = [
    load_evtx_source("capture-a.evtx", source_id="capture-a", arrival_order=1),
    load_evtx_source("capture-b.evtx", source_id="capture-b", arrival_order=2),
]
report = correlate(sources, plan)
print(report.render())
```

For command-line use, `evtx_correlate` reads a JSON manifest containing the role
map, instance identifier, and source paths.  `--json` emits the same report as
machine-readable data.  See `examples/correlate_interleaved_tasks.py` for two
interleaved runs of one task where the second run's end remains unproven.


Installation
------------
Updates to python-evtx are pushed to PyPi, so you can install the module using `pip`.  For example:

    pip install python-evtx

The source code for python-evtx is hosted at Github, and you may download, fork, and review it from this repository (http://www.github.com/williballenthin/python-evtx).  Please report issues or feature requests through Github's bug tracker associated with the project.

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
