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

## Image coordinates

Both `FATFS` and `ExFAT` accept an explicit volume start so that a filesystem inside a whole disk image is parsed
without being mistaken for a volume at image offset zero:

```python
from dissect.fat import FATFS

# Parse the volume that starts at byte 1 MiB of a whole disk image.
with open("disk.img", "rb") as fh:
    fs = FATFS(fh, partition_offset=1024 * 1024)
```

The file handle's own origin can be declared with `image_offset`. This is useful when the supplied file is an
extracted single-partition image: its byte zero is not the same as the whole disk's byte zero.

```python
with open("partition.img", "rb") as fh:
    fs = FATFS(fh, image_offset=1024 * 1024, partition_offset=1024 * 1024)
```

`image_sector` is the logical-sector equivalent of `image_offset`; `partition_sector` is the logical-sector
equivalent of `partition_offset`.

Offsets relative to the supplied stream (`offset`, `sector_offset`) are used for reading. Offsets in the original
image (`partition_offset`, `partition_sector`) are used for reporting. `sector_offset` and `partition_sector` are
logical sector coordinates; `offset` and `partition_offset` are byte offsets. The filesystem's own sector numbers
(for example `FATFS.first_data_sector` and `ExFAT.root_dir_sector`) remain volume-relative sectors.

`DirectoryEntry.physical_extents()` and `ExFAT.file_physical_extents()` return byte-accurate `(offset, length)`
extents in the original image. `ExFAT.file_runlist()` and `FATFS` cluster runlists remain logical units.

Run `python examples/partition_offset_demo.py` for a local demonstration that embeds both FAT12 and exFAT volumes at
byte 1 MiB of a synthetic USB image and reads the exported file back from the original image using only the reported
physical offsets.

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
