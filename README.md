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

# Comparing adjacent thread captures

Thread IDs are not stable across process restarts. `minidump.thread_correlation`
provides a read-only registry for capture registrations and compares threads by
process generation first (PID **and** process create time), then by thread ID,
create time and TEB.  Missing identity fields are reported as uncertain instead
of being silently merged.

```python
from minidump.thread_correlation import ReadOnlyCaptureBackend

backend = ReadOnlyCaptureBackend()
backend.register_minidump("before.dmp", capture_id="before")
backend.register_minidump("after.dmp", capture_id="after")

for report in backend.compare_adjacent():
    print(report.format_text())
    # A thread ID reused by a new process generation is retained in
    # report.id_reuse, with both observations and their anomaly evidence.
    for pair in report.id_reuse:
        print(pair.previous.anomaly_evidence)
        print(pair.current.anomaly_evidence)
```

The same module can be used from the command line:

```bash
python -m minidump.thread_correlation --json before.dmp after.dmp
```

Registrations may also be supplied directly as JSON-compatible mappings through
`backend.register_collection({...})`.  A registration contains `capture_id`,
`collected_at`, `process` (`pid`, `create_time`, optional `boot_id`/`image_path`)
and `threads` (thread ID, create/exit time, TEB, start address, dump flags and
exception evidence).

# Installing
```python3 setup.py install```
