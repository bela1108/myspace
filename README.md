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

### SQLite row capture review

Rows in a SQLite table are identified by their native location, not only by
their values. Two rows can legitimately contain the same values, so a review
that deduplicates a list by value can silently drop a real row.

Use `Table.rows_between()` or `Table.row_by_rowid()` to read a native rowid
interval. Parsed rows expose `row.rowid`, `row.page`, `row.offset` and
`row.location`.

For partial captures from multiple archives, describe each capture with an
evidence-backed database copy generation and an inclusive native rowid
interval:

```python
from dissect.database.sqlite3 import Capture, review

result = review(
    [
        Capture(table="roster", generation="copy-a", interval=(1, 20), db="copy-a.sqlite"),
        Capture(table="roster", generation="copy-b", interval=(10, 30), db="copy-b.sqlite"),
    ]
)

print(result.count)  # (minimum, maximum)
print(result.duplicate_captures)
print(result.same_content_rows)
```

The common two-copy case can be written directly with
`compare(left_copy, right_copy, "roster", left_generation=..., right_generation=..., left_interval=...,
right_interval=...)`.

The result keeps these cases separate:

- `duplicate_captures`: the same rowid in the same proven generation, which is
  a repeat capture of one physical row.
- `same_content_rows`: equal content at different native rowids. Every such
  row is counted separately.
- `minimum` / `maximum`: when the same rowid appears in different generations,
  it may be the same row that survived or a reused rowid. The lower bound treats
  it as one row, the upper bound treats each generation as a separate row.

The `dissect-sqlite-review` command accepts the same model as JSON. It opens
the database files read-only and reads only the selected native row interval;
rows are never deduplicated by value.

```bash
dissect-sqlite-review --manifest captures.json --details
# or, without installing the console script:
python -m dissect.database.sqlite3 --manifest captures.json --details
```

```json
{
  "table": "roster",
  "captures": [
    {"database": "copy-a.sqlite", "generation": "copy-a", "interval": [1, 20], "evidence": "sha256:..."},
    {"database": "copy-b.sqlite", "generation": "copy-b", "interval": [10, 30], "evidence": "sha256:..."}
  ]
}
```

### Impacket compatibility shim for secretsdump.py

Impacket does not ([yet](https://github.com/fortra/impacket/pull/1452)) have native support for `dissect.database`,
so in the meantime a compatibility shim is provided. To use this shim, simply install `dissect.database` using the
instructions above, and execute `secretsdump.py` like so:

```bash
dissect-impacket /path/to/impacket/examples/secretsdump.py -h
```

Impacket `secretsdump.py` will now use `dissect.database` for parsing the `NTDS.dit` file, resulting in a significant performance improvement!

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
