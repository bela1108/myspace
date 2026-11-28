# dissect.etl

A Dissect module implementing a parser for Event Trace Log (ETL) files, used by the Windows operating system to log
kernel events. For more information, please see [the
documentation](https://docs.dissect.tools/en/latest/projects/dissect.etl/index.html).

## Requirements

This project is part of the Dissect framework and requires Python.

Information on the supported Python versions can be found in the Getting Started section of [the documentation](https://docs.dissect.tools/en/latest/index.html#getting-started).

## Installation

`dissect.etl` is available on [PyPI](https://pypi.org/project/dissect.etl/).

```bash
pip install dissect.etl
```

This module is also automatically installed if you install the `dissect` package.

## Versioned manifest field references

ETW providers can publish more than one version of a manifest, and a later version may rename or move a field. A
`FieldDictionary` keeps every registered manifest version and lets an event export carry a reference containing the
manifest version, content digest, event descriptor and zero-based field index. Existing reports therefore remain
readable after the dictionary is updated.

```python
from dissect.etl.references import FieldDictionary, FieldReference

dictionary = FieldDictionary()
v1 = dictionary.register_file("provider-v1.man.xml", version="2024.1")
reference = dictionary.reference(v1, event_id=105, field_index=4)
reference = dictionary.annotate(reference, "PID is the service process ID")
report = reference.to_dict()

# Register a newer manifest and add a newer explanation.
v2 = dictionary.register_file("provider-v2.man.xml", version="2024.2")
dictionary.annotate(dictionary.reference(v2, event_id=105, field_index=4), "PID is the hosting process")

# The old report still resolves to the original manifest and annotation.
old = FieldReference.from_dict(report)
assert dictionary.resolve(old).field.name == "PID"
assert dictionary.resolve(old).text == "PID is the service process ID"
```

`Event.export(dictionary)` uses the same references. Its output contains the original ETL buffer/offset, the manifest
identity and, for every field, the pinned reference plus the current and original annotation. Use
`FieldDictionary.save()` / `FieldDictionary.load()` to keep manifest versions and annotation history across runs.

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

License terms: AGPL3 (<https://www.gnu.org/licenses/agpl-3.0.html>). For more information, see the LICENSE file.
