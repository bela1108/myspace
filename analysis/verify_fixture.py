#!/usr/bin/env python3
"""Re-parse the two fixture files and assert the report's key facts."""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import LnkParse3  # noqa: E402


FIXTURE_DIR = ROOT / "analysis/fixtures"
EXPECTED_CONSOLE_SHA256 = "12bac784be52ee5675a724b30b989df9f84402f4b1540cb6aee8a54ee35a5866"


def load(name: str):
    data = (FIXTURE_DIR / name).read_bytes()
    lnk = LnkParse3.lnk_file(indata=data)
    assert lnk.size == len(data), f"{name}: parser consumed {lnk.size}/{len(data)} bytes"
    return data, lnk, lnk.get_json(get_all=True)


def console_bytes(data: bytes) -> bytes:
    signature = b"\x02\x00\x00\xa0"
    signature_offset = data.find(signature)
    assert signature_offset > 4, "console signature missing"
    start = signature_offset - 4
    size = int.from_bytes(data[start : start + 4], "little")
    return data[start : start + size]


def main() -> None:
    a_data, _, a = load("colleague_reference.lnk")
    b_data, _, b = load("display_preset.lnk")

    a_console = console_bytes(a_data)
    b_console = console_bytes(b_data)
    assert a_console == b_console, "console blocks differ"
    assert hashlib.sha256(a_console).hexdigest() == EXPECTED_CONSOLE_SHA256
    assert a["extra"]["CONSOLE_PROPERTIES_BLOCK"] == b["extra"]["CONSOLE_PROPERTIES_BLOCK"]

    a_link = a["link_info"]
    assert a_link["location"] == "Network"
    assert a_link["location_info"]["net_name"] == "\\\\10.0.0.150\\LMmetal"
    assert "ETN-lift programme 2017.pdf" in a_link["common_path_suffix"]
    assert a["header"]["file_size"] == 21895266
    assert a["header"]["accessed_time"] > a["header"]["creation_time"]

    b_strings = b["data"]
    assert "Microsoft.Display" in b_strings["command_line_arguments"]
    assert b_strings["description"] == "@%systemroot%\\system32\\oobefldr.dll,-1262"
    assert b_strings["icon_location"].lower() == "%systemroot%\\system32\\display.dll"
    assert b["header"]["file_size"] == 10240
    assert b["header"]["accessed_time"] == b["header"]["creation_time"]
    assert b["extra"]["DISTRIBUTED_LINK_TRACKER_BLOCK"]["machine_identifier"] == "w7x86"

    print("fixture verification: OK")
    print(f"shared console block: {len(a_console)} bytes sha256={EXPECTED_CONSOLE_SHA256}")
    print(f"colleague_reference.lnk: {len(a_data)} bytes, target={a_link['common_path_suffix']}")
    print(
        "display_preset.lnk: "
        f"{len(b_data)} bytes, target={b['link_info']['local_base_path']}, "
        f"args={b_strings['command_line_arguments']}"
    )


if __name__ == "__main__":
    main()
