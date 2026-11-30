# dissect.fat

A Dissect module implementing parsers for the FAT and exFAT file systems, commonly used on flash memory based storage
devices and UEFI partitions. For more information, please see [the
documentation](https://docs.dissect.tools/en/latest/projects/dissect.fat/index.html).

## Requirements

This project is part of the Dissect framework and requires Python.

Information on the supported Python versions can be found in the Getting Started section of [the documentation](https://docs.dissect.tools/en/latest/index.html#getting-started).

## Installation

`dissect.fat` is available on [PyPI](https://pypi.org/project/dissect.fat/).

```bash
pip install dissect.fat
```

This module is also automatically installed if you install the `dissect` package.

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

## Name equivalence queries

An archive inventory normally indexes human-readable names, while a FAT or exFAT image stores raw bytes and applies
volume-specific comparison rules. `dissect.fat.names` keeps those separate:

```python
result = fs.name_index().lookup("K.txt")
print(result.to_json())
```

Every result group contains the original `raw_hex` for each short or long name and the `basis` used to compare it.
Relevant rules are:

- FAT short names are 11-byte OEM fields. With a known OEM code page they are folded through that code page; with an
  unknown code page they are compared byte-for-byte only.
- FAT long names are UTF-16LE. The short name of the same entry is retained as an alias, with both raw values in the
  result.
- exFAT names are folded with the up-case table stored on that volume. The table checksum is verified; a missing or
  invalid table degrades to exact UTF-16 comparison instead of using host Unicode assumptions.
- Display similarity (NFKC and lossy-display skeletons) is used only to discover candidates from an inventory name.
  It never merges candidates. The volume rule decides whether they form one group or remain separate groups.

The bundled acceptance scenario uses `U+212A KELVIN SIGN` and `U+004B LATIN CAPITAL LETTER K`, which render the same
but have different raw UTF-16 bytes:

```bash
python -m dissect.fat --demo
```

It prints JSON proving one group on a volume whose stored up-case table folds both names, and two retained candidates
on a volume whose table does not.

To run the same query against an image, pass the image and a name:

```bash
python -m dissect.fat evidence.img "K.txt"
python -m dissect.fat --raw-hex 2a212e00740078007400 --kind long evidence.img
```

## Contributing

The Dissect project encourages any contribution to the codebase. To make your contribution fit into the project, please
refer to [the development guide](https://docs.dissect.tools/en/latest/contributing/developing.html).

## Copyright and license

Dissect is released as open source by Fox-IT (<https://www.fox-it.com>) part of NCC Group Plc
(<https://www.nccgroup.com>).

Developed by the Dissect Team (<dissect@fox-it.com>) and made available at <https://github.com/fox-it/dissect>.

License terms: AGPL3 (<https://www.gnu.org/licenses/agpl-3.0.html>). For more information, see the LICENSE file.
