# dissect.database

A Dissect module implementing parsers for various database formats, including:

- Berkeley DB, used for example in older RPM databases
- Microsofts Extensible Storage Engine (ESE), used for example in Active Directory, Exchange and Windows Update
- SQLite3, commonly used by applications to store configuration data

For more information, please see [the documentation](https://docs.dissect.tools/en/latest/projects/dissect.database/index.html).

## Installation

`dissect.database` is available on [PyPI](https://pypi.org/project/dissect.database/).

```bash
pip install dissect.database
```

This module is also automatically installed if you install the `dissect` package.

## Tools

Some CLI tools related to specific databases exists. These tools allow you to dump or inspect database content.

| Commands           | Description                                                                                                                                                       |
|--------------------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `dissect-ntds`     | Windows NTDS (Active Directory database).                                                                                                                         |
| `dissect-ual`      | Windows [User Access Logging](https://learn.microsoft.com/en-us/windows-server/administration/user-access-logging/get-started-with-user-access-logging) database. |
| `dissect-sru`      | Windows System Resources And Usage Monitor database.                                                                                                              |
| `dissect-certlog`  | Windows [AD CS database](https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/active-directory-certificate-services-overview) database.                |
| `dissect-rpm`      | [Red Hat Package Manager](https://rpm.org/) database.                                                                                                             |
| `dissect-impacket` | Impacket compatibility shim for `secretsdump.py`.                                                                                                                 |
| `dissect-bbolt-sample` | Deterministic logical sampling of [bbolt](https://github.com/etcd-io/bbolt) databases with page-level forensic evidence and a two-layout cross-check.            |

### Impacket compatibility shim for secretsdump.py

Impacket does not ([yet](https://github.com/fortra/impacket/pull/1452)) have native support for `dissect.database`,
so in the meantime a compatibility shim is provided. To use this shim, simply install `dissect.database` using the
instructions above, and execute `secretsdump.py` like so:

```bash
dissect-impacket /path/to/impacket/examples/secretsdump.py -h
```

Impacket `secretsdump.py` will now use `dissect.database` for parsing the `NTDS.dit` file, resulting in a significant performance improvement!

### bbolt stable logical sampling

Quarterly spot checks that select keys by physical bucket/page numbers drift
after a bbolt compaction or `bbolt compact` rewrite: the same key/value
pairs move to different pages and the historical sample no longer represents
the same keys. `dissect-bbolt-sample` enumerates the logical key space
in sorted order, applies a fixed byte key range and draws a fixed-seed quota
sample. Every selected key keeps its physical provenance (page id and offset,
page flags and SHA-256, leaf element index, exact key/value offsets and the
branch chain), while a standalone `page_coverage.json` inventory
records and hashes every page as independent evidence.

Single database evidence run:

```bash
dissect-bbolt-sample meta.db --seed 20261202 --sample-size 24 --start evt/0020 --end evt/0099 --out evidence/run
```

Re-check two databases with identical key/values but different bucket layouts
(for example before and after compaction). The same ordered key group must be
selected from both files, while each evidence bundle retains its own physical
page provenance:

```bash
dissect-bbolt-sample before-compact.db --compare after-compact.db --seed 20261202 --sample-size 24 --out evidence/cross-check
```

The Python API entry points are `dissect.database.bbolt.sample_database`
and `dissect.database.bbolt.cross_check_layouts`;
`SamplingReport.write_bundle` writes `samples.json`,
`page_coverage.json` and a hash-pinned `manifest.json`.

## Build and test instructions

This project uses `tox` to build source and wheel distributions. Run the following command from the root folder to build
these:

```bash
tox -e build
```

The build artifacts can be found in the `dist/` directory.

`tox` is also used to run linting and unit tests in a self-contained environment. To run both linting and unit tests
using the default installed Python version, run:

```bash
tox
```

For a more elaborate explanation on how to build and test the project, please see [the
documentation](https://docs.dissect.tools/en/latest/contributing/tooling.html).

## Contributing

The Dissect project encourages any contribution to the codebase. To make your contribution fit into the project, please
refer to [the development guide](https://docs.dissect.tools/en/latest/contributing/developing.html).

## Copyright and license

Dissect is released as open source by Fox-IT (<https://www.fox-it.com>) part of NCC Group Plc
(<https://www.nccgroup.com>).

Developed by the Dissect Team (<dissect@fox-it.com>) and made available at <https://github.com/fox-it/dissect>.

License terms: Apache License 2.0 (<https://www.apache.org/licenses/LICENSE-2.0>). For more information, see the LICENSE file.
