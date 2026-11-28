#!/usr/bin/env python3
"""Build the controlled two-target LNK pair analysed in REPORT.md.

The pair deliberately holds the terminal/console metadata constant:

* colleague_reference.lnk is derived from tests/samples/network_info.
* display_preset.lnk is the ninth LNK inside tests/raw/5afe4de1b92fc382.customDestinations-ms.
* The same 204-byte CONSOLE_PROPERTIES_BLOCK from
  tests/samples/console_properties_block is inserted before each terminal block.

No other bytes are changed.  The insertion is a controlled fixture, not a claim
that the source files originally carried this console block.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import struct
import sys
from contextlib import redirect_stdout
from datetime import datetime
from datetime import timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import LnkParse3  # noqa: E402
from LnkParse3.lnk_file import __version__ as lnkparse_version  # noqa: E402


CONSOLE_SOURCE = ROOT / "tests/samples/console_properties_block"
COLLEAGUE_SOURCE = ROOT / "tests/samples/network_info"
DISPLAY_SOURCE = ROOT / "tests/raw/5afe4de1b92fc382.customDestinations-ms"
FIXTURE_DIR = ROOT / "analysis/fixtures"
OUTPUT_DIR = ROOT / "analysis/out"

CONSOLE_SIGNATURE = b"\x02\x00\x00\xa0"
TERMINAL_BLOCK = b"\x00\x00\x00\x00"
CONSOLE_SIZE = 204
DISPLAY_LNK_INDEX = 8


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def read_base64(path: Path) -> bytes:
    return base64.b64decode(path.read_bytes())


def find_console_block(lnk_bytes: bytes) -> bytes:
    signature_offset = lnk_bytes.find(CONSOLE_SIGNATURE)
    if signature_offset < 4:
        raise ValueError("CONSOLE_PROPERTIES_BLOCK signature not found")

    start = signature_offset - 4
    size = struct.unpack("<I", lnk_bytes[start : start + 4])[0]
    if size != CONSOLE_SIZE:
        raise ValueError(f"unexpected console block size: {size}")

    block = lnk_bytes[start : start + size]
    if block[4:8] != CONSOLE_SIGNATURE or len(block) != CONSOLE_SIZE:
        raise ValueError("invalid CONSOLE_PROPERTIES_BLOCK")
    return block


def extract_nth_lnk(custom_destinations: bytes, index: int) -> bytes:
    rest = custom_destinations[4 * 5 :]
    for current in range(index + 1):
        if len(rest) < 16:
            raise ValueError("customDestinations ended before requested LNK")
        rest = rest[16:]
        lnk = LnkParse3.lnk_file(indata=rest, allow_terminal_blocks=False)
        chunk = rest[: lnk.size]
        if current == index:
            return chunk
        rest = rest[lnk.size :]
    raise ValueError("requested LNK index was not reached")


def inject_before_terminal(lnk_bytes: bytes, console_block: bytes) -> bytes:
    if lnk_bytes[-4:] != TERMINAL_BLOCK:
        raise ValueError("LNK does not end with a four-byte terminal block")
    return lnk_bytes[:-4] + console_block + lnk_bytes[-4:]


def parse_checked(lnk_bytes: bytes, target_fragment: str) -> tuple[object, dict]:
    lnk = LnkParse3.lnk_file(indata=lnk_bytes)
    if lnk.size != len(lnk_bytes):
        raise ValueError(f"parser consumed {lnk.size} of {len(lnk_bytes)} bytes")

    document = lnk.get_json(get_all=True)
    console = document.get("extra", {}).get("CONSOLE_PROPERTIES_BLOCK")
    if not console or console.get("size") != CONSOLE_SIZE:
        raise ValueError("fixture does not expose the expected console block")

    serialized = json.dumps(document, default=str, ensure_ascii=False)
    if target_fragment not in serialized:
        raise ValueError(f"target fragment {target_fragment!r} not found")
    return lnk, document


def write_json(path: Path, value: object) -> None:
    path.write_text(
        json.dumps(value, indent=2, sort_keys=True, ensure_ascii=False, default=str) + "\n",
        encoding="utf-8",
    )


def write_readable(path: Path, lnk: object) -> None:
    buffer = io.StringIO()
    with redirect_stdout(buffer):
        lnk.print_lnk_file(print_all=True)
    path.write_text(buffer.getvalue(), encoding="utf-8")


def header_summary(document: dict) -> dict:
    header = document["header"]
    return {
        key: header[key]
        for key in (
            "creation_time",
            "accessed_time",
            "modified_time",
            "file_size",
            "icon_index",
            "windowstyle",
            "link_flags",
            "file_flags",
        )
    }


def main() -> None:
    FIXTURE_DIR.mkdir(parents=True, exist_ok=True)
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    console_source = read_base64(CONSOLE_SOURCE)
    console_block = find_console_block(console_source)

    colleague_source = read_base64(COLLEAGUE_SOURCE)
    custom_destinations = read_base64(DISPLAY_SOURCE)
    display_source = extract_nth_lnk(custom_destinations, DISPLAY_LNK_INDEX)

    colleague_fixture = inject_before_terminal(colleague_source, console_block)
    display_fixture = inject_before_terminal(display_source, console_block)

    colleague_lnk, colleague_doc = parse_checked(colleague_fixture, "ETN-lift programme 2017.pdf")
    display_lnk, display_doc = parse_checked(display_fixture, "Microsoft.Display")

    colleague_path = FIXTURE_DIR / "colleague_reference.lnk"
    display_path = FIXTURE_DIR / "display_preset.lnk"
    colleague_path.write_bytes(colleague_fixture)
    display_path.write_bytes(display_fixture)

    write_json(OUTPUT_DIR / "colleague_reference.json", colleague_doc)
    write_json(OUTPUT_DIR / "display_preset.json", display_doc)
    write_readable(OUTPUT_DIR / "colleague_reference.txt", colleague_lnk)
    write_readable(OUTPUT_DIR / "display_preset.txt", display_lnk)

    evidence = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "parser": {"name": "LnkParse3", "version": lnkparse_version},
        "console_block": {
            "source": str(CONSOLE_SOURCE.relative_to(ROOT)),
            "size": len(console_block),
            "sha256": sha256(console_block),
            "parsed": colleague_doc["extra"]["CONSOLE_PROPERTIES_BLOCK"],
        },
        "fixtures": {
            "colleague_reference.lnk": {
                "source": str(COLLEAGUE_SOURCE.relative_to(ROOT)),
                "source_sha256": sha256(colleague_source),
                "fixture_sha256": sha256(colleague_fixture),
                "size": len(colleague_fixture),
                "console_offset": colleague_fixture.find(console_block),
                "terminal_offset": len(colleague_fixture) - 4,
                "header": header_summary(colleague_doc),
                "string_data": colleague_doc.get("data"),
                "link_info": colleague_doc.get("link_info"),
                "target": colleague_doc.get("target"),
                "tracker": colleague_doc.get("extra", {}).get("DISTRIBUTED_LINK_TRACKER_BLOCK"),
                "metadata": colleague_doc.get("extra", {}).get("METADATA_PROPERTIES_BLOCK"),
            },
            "display_preset.lnk": {
                "source": f"{DISPLAY_SOURCE.relative_to(ROOT)}#LNK[{DISPLAY_LNK_INDEX}]",
                "source_sha256": sha256(display_source),
                "fixture_sha256": sha256(display_fixture),
                "size": len(display_fixture),
                "console_offset": display_fixture.find(console_block),
                "terminal_offset": len(display_fixture) - 4,
                "header": header_summary(display_doc),
                "string_data": display_doc.get("data"),
                "link_info": display_doc.get("link_info"),
                "target": display_doc.get("target"),
                "tracker": display_doc.get("extra", {}).get("DISTRIBUTED_LINK_TRACKER_BLOCK"),
                "metadata": display_doc.get("extra", {}).get("METADATA_PROPERTIES_BLOCK"),
            },
        },
    }
    write_json(ROOT / "analysis/evidence.json", evidence)

    print(f"console block: {len(console_block)} bytes sha256={sha256(console_block)}")
    for name, fixture in (
        ("colleague_reference.lnk", colleague_fixture),
        ("display_preset.lnk", display_fixture),
    ):
        print(f"{name}: {len(fixture)} bytes sha256={sha256(fixture)}")


if __name__ == "__main__":
    main()
