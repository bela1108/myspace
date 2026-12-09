"""Incremental JSON escape matching for exact string enum values."""

from dataclasses import dataclass, field, replace
from functools import lru_cache
from typing import Dict, List, Optional

BACKSLASH = "\\"
HEX_DIGITS = "0123456789abcdefABCDEF"

SHORT_ESCAPE_BY_CHAR: Dict[str, str] = {
    '"': '"',
    BACKSLASH: BACKSLASH,
    "/": "/",
    "\b": "b",
    "\f": "f",
    "\n": "n",
    "\r": "r",
    "\t": "t",
}
ESCAPE_CHAR_BY_MARKER = {marker: char for char, marker in SHORT_ESCAPE_BY_CHAR.items()}

PHASE_BODY = "body"
PHASE_ESCAPE = "escape"
PHASE_HEX = "hex"
PHASE_HIGH_SURROGATE = "high_surrogate"


def high_surrogate(code_point: int) -> int:
    return 0xD800 + ((code_point - 0x10000) >> 10)


def low_surrogate(code_point: int) -> int:
    return 0xDC00 + ((code_point - 0x10000) & 0x3FF)


@dataclass
class EnumTrieNode:
    children: Dict[str, "EnumTrieNode"] = field(default_factory=dict)
    value: Optional[str] = None


class JsonEnumStringMatcher:
    """A trie of decoded enum values with incremental JSON escape state."""

    def __init__(self, values: List[str]):
        self.root = EnumTrieNode()
        for value in values:
            node = self.root
            for char in value:
                node = node.children.setdefault(char, EnumTrieNode())
            node.value = value

    def start(self) -> "JsonEnumScan":
        return JsonEnumScan(node=self.root)


@lru_cache(maxsize=32)
def get_enum_string_matcher(values: tuple) -> JsonEnumStringMatcher:
    return JsonEnumStringMatcher(list(values))


@dataclass
class JsonEnumScan:
    node: EnumTrieNode
    phase: str = PHASE_BODY
    hex_count: int = 0
    hex_value: int = 0
    low_surrogate_half: bool = False
    pending_high_surrogate: Optional[int] = None
    closed: bool = False
    value: Optional[str] = None

    def allowed_characters(self) -> str:
        if self.closed:
            return ""
        if self.phase == PHASE_BODY:
            characters: List[str] = []
            if self.node.value is not None:
                characters.append('"')

            has_continuation = False
            for char in self.node.children:
                has_continuation = True
                if ord(char) >= 0x20 and char not in ('"', BACKSLASH):
                    characters.append(char)
            if has_continuation:
                characters.append(BACKSLASH)
            return "".join(characters)

        if self.phase == PHASE_ESCAPE:
            if self.low_surrogate_half:
                return "u"
            markers = {"u"}
            for char in self.node.children:
                marker = SHORT_ESCAPE_BY_CHAR.get(char)
                if marker is not None:
                    markers.add(marker)
            return "".join(sorted(markers))

        if self.phase == PHASE_HEX:
            return self._allowed_hex_characters()

        if self.phase == PHASE_HIGH_SURROGATE:
            return BACKSLASH

        return ""

    def next_character(self, char: str) -> "JsonEnumScan":
        if self.closed:
            raise ValueError("Enum string has already been closed")

        if self.phase == PHASE_BODY:
            if char == '"':
                if self.node.value is None:
                    raise ValueError("Closing quote does not match an enum value")
                return replace(self, closed=True, value=self.node.value)
            if char == BACKSLASH:
                return replace(self, phase=PHASE_ESCAPE)
            child = self.node.children.get(char)
            if child is None:
                raise ValueError(f"Character {char!r} is not a valid enum continuation")
            return replace(self, node=child)

        if self.phase == PHASE_ESCAPE:
            if char == "u":
                return replace(
                    self,
                    phase=PHASE_HEX,
                    hex_count=0,
                    hex_value=0,
                    low_surrogate_half=self.low_surrogate_half,
                )
            decoded = ESCAPE_CHAR_BY_MARKER.get(char)
            if decoded is None or decoded not in self.node.children:
                raise ValueError(f"Invalid JSON escape marker {char!r}")
            return replace(self, node=self.node.children[decoded], phase=PHASE_BODY)

        if self.phase == PHASE_HEX:
            if char not in HEX_DIGITS:
                raise ValueError(f"Invalid Unicode hex digit {char!r}")
            hex_value = (self.hex_value << 4) | int(char, 16)
            hex_count = self.hex_count + 1
            if hex_count < 4:
                return replace(self, hex_count=hex_count, hex_value=hex_value)
            return self._complete_hex(hex_value)

        if self.phase == PHASE_HIGH_SURROGATE:
            if char != BACKSLASH:
                raise ValueError(
                    "A surrogate pair must continue with a low-surrogate escape"
                )
            return replace(
                self,
                phase=PHASE_ESCAPE,
                hex_count=0,
                hex_value=0,
                low_surrogate_half=True,
            )

        raise ValueError(f"Unknown enum JSON scan phase {self.phase!r}")

    def _candidate_code_units(self) -> List[int]:
        code_units: List[int] = []
        if self.low_surrogate_half:
            for char in self.node.children:
                code_point = ord(char)
                if (
                    code_point > 0xFFFF
                    and high_surrogate(code_point) == self.pending_high_surrogate
                ):
                    code_units.append(low_surrogate(code_point))
            return code_units

        for char in self.node.children:
            code_point = ord(char)
            if code_point <= 0xFFFF:
                code_units.append(code_point)
            else:
                code_units.append(high_surrogate(code_point))
        return code_units

    def _allowed_hex_characters(self) -> str:
        prefix_shift = 4 * (4 - self.hex_count)
        candidates = [
            code_unit
            for code_unit in self._candidate_code_units()
            if code_unit >> prefix_shift == self.hex_value
        ]
        nibble_shift = 4 * (3 - self.hex_count)
        nibbles = {(code_unit >> nibble_shift) & 0xF for code_unit in candidates}

        characters: List[str] = []
        for nibble in sorted(nibbles):
            if nibble < 10:
                characters.append(chr(ord("0") + nibble))
            else:
                characters.append(chr(ord("a") + nibble - 10))
                characters.append(chr(ord("A") + nibble - 10))
        return "".join(characters)

    def _complete_hex(self, code_unit: int) -> "JsonEnumScan":
        if self.low_surrogate_half:
            if not 0xDC00 <= code_unit <= 0xDFFF:
                raise ValueError("Second Unicode escape is not a low surrogate")
            code_point = (
                0x10000
                + ((self.pending_high_surrogate - 0xD800) << 10)
                + (code_unit - 0xDC00)
            )
            child = self.node.children.get(chr(code_point))
            if child is None:
                raise ValueError("Surrogate pair does not match an enum value")
            return replace(
                self,
                node=child,
                phase=PHASE_BODY,
                hex_count=0,
                hex_value=0,
                low_surrogate_half=False,
                pending_high_surrogate=None,
            )

        if 0xD800 <= code_unit <= 0xDBFF:
            matching_astral_chars = [
                char
                for char in self.node.children
                if ord(char) > 0xFFFF and high_surrogate(ord(char)) == code_unit
            ]
            if not matching_astral_chars:
                raise ValueError("High surrogate does not start an enum surrogate pair")
            return replace(
                self,
                phase=PHASE_HIGH_SURROGATE,
                hex_count=4,
                hex_value=code_unit,
                pending_high_surrogate=code_unit,
            )

        if 0xDC00 <= code_unit <= 0xDFFF:
            raise ValueError("A low surrogate cannot start a Unicode escape")

        child = self.node.children.get(chr(code_unit))
        if child is None:
            raise ValueError("Unicode escape does not match an enum value")
        return replace(
            self,
            node=child,
            phase=PHASE_BODY,
            hex_count=0,
            hex_value=0,
            pending_high_surrogate=None,
        )
