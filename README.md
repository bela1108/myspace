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

## Evidence coverage for partial acquisitions

An image may only have been acquired in a few segments.  `FATFS.evidence()` and
`ExFAT.evidence()` take the ranges that were actually collected and build a
read-only report for every candidate file.  A tuple is interpreted as
`(start, end)`; use `CollectionRange.from_offset_size()` when working with an
offset and a length.

```python
from dissect.fat import CollectionRange, FATFS

with open("usb.img", "rb") as fh:
    fs = FATFS(fh)
    report = fs.evidence(
        [
            CollectionRange(0, 8 * 1024 * 1024, source="front"),
            CollectionRange.from_offset_size(120 * 1024 * 1024, 4 * 1024 * 1024, source="back"),
        ]
    )

for item in report:
    print(
        item.path,
        "directory_complete=", item.directory_complete,
        f"confirmed={item.confirmed_bytes}/{item.size}",
        "gaps=", [(gap.reason, gap.length) for gap in item.gaps],
    )
```

If the front and back portions are separate files, place each one at its logical
offset and pass the same ranges onwards:

```python
from dissect.fat import ImageSegment, SegmentedImage

with open("front.bin", "rb") as front, open("back.bin", "rb") as back:
    image = SegmentedImage(
        [
            ImageSegment(CollectionRange(0, 8 * 1024 * 1024, "front"), front),
            ImageSegment(CollectionRange.from_offset_size(120 * 1024 * 1024, 4 * 1024 * 1024, "back"), back),
        ]
    )
    report = FATFS(image).evidence(image.ranges)
```

`item.directory_complete` is only true when the candidate's own directory
records, the containing directory listing and the ancestor path are all backed
by collected bytes.  `item.confirmed_bytes` counts only content bytes whose
physical extents intersect the supplied ranges; bytes present in a reassembled
image outside those ranges are not treated as evidence.  `item.gaps` separates
`entry_not_collected`, `listing_not_collected`, `not_collected`,
`outside_image` and `unmapped_chain` so a corrected segment only changes the
bytes it actually covers.  `report.to_dict()` / `report.to_json()` provide the
same rows for downstream review.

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
