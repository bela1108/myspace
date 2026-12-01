"""
Structures of the Shell Link Binary File Format can define strings in
fixed-length fields, strings MUST be null-terminated. If a string is smaller
than the size of the field that contains it, the bytes in the field following
the terminating null character are undefined and can have any value. The
undefined bytes MUST NOT be used.

The helpers in this module can optionally report *why* a particular encoding
was used.  That information is what makes it possible to hand a piece of text
over together with the bytes it was read from (see ``LnkParse3.provenance``).
"""

import re
import warnings
from collections.abc import Mapping
from typing import NamedTuple


class EncodingProof(NamedTuple):
    """Caller supplied encoding evidence for one field."""

    encoding: str
    reason: str | None = None


class DecodedText(NamedTuple):
    """A decoded string together with the rationale for its encoding."""

    text: str
    encoding: str
    reason: str
    evidence: str


def _leaf_name(path):
    leaf = path.rsplit(".", 1)[-1]
    return re.sub(r"\[\d+\]$", "", leaf)


def _normalise_proof(value):
    if isinstance(value, EncodingProof):
        return value
    if isinstance(value, str):
        return EncodingProof(value)
    if isinstance(value, int):
        return EncodingProof(f"cp{value}", f"Windows code page {value}")
    if isinstance(value, Mapping):
        encoding = (
            value.get("encoding") or value.get("codec") or value.get("codepage") or value.get("cp")
        )
        if isinstance(encoding, int):
            encoding = f"cp{encoding}"
        if not encoding:
            raise ValueError("encoding evidence mapping needs an `encoding` or `codec` key")
        return EncodingProof(str(encoding), value.get("reason"))
    if isinstance(value, (tuple, list)) and value:
        reason = value[1] if len(value) > 1 else None
        return EncodingProof(str(value[0]), reason)
    encoding = getattr(value, "encoding", None)
    if encoding:
        return EncodingProof(str(encoding), getattr(value, "reason", None))
    raise ValueError(f"Unsupported encoding evidence: {value!r}")


class EncodingEvidence:
    """Resolve explicit encoding evidence to a field.

    ``evidence`` may be a mapping (or an iterable of pairs) whose keys are a
    full field path such as ``link_info.local_base_path`` or a leaf/role name
    such as ``local_base_path``.  Values may be a codec name, a Windows code
    page number, a ``{"encoding": ..., "reason": ...}`` mapping, or an object
    with ``encoding``/``reason`` attributes.

    Full paths always win over leaf names.  Leaf names only match when they are
    used as a fallback; using full paths is the way to give two different
    fields with the same leaf name (for example the ANSI and Unicode copies of
    a path) different evidence.
    """

    def __init__(self, evidence=None):
        self._map = {}
        if evidence is None:
            return
        items = evidence.items() if isinstance(evidence, Mapping) else evidence
        for key, value in items:
            self._map[str(key)] = _normalise_proof(value)

    def __bool__(self):
        return bool(self._map)

    def resolve(self, field_path=None, role=None):
        if not field_path:
            return self._map.get("*", self._map.get("_default"))
        if field_path in self._map:
            return self._map[field_path]
        leaf = role or _leaf_name(field_path)
        if leaf in self._map:
            return self._map[leaf]
        return self._map.get("*", self._map.get("_default"))


class TextProcessor:
    def __init__(self, cp=None, encoding_evidence=None):
        self.cp = cp or "cp1252"
        self.encoding_evidence = encoding_evidence

    def _proof(self, field_path):
        evidence = self.encoding_evidence
        if not evidence or not field_path:
            return None
        if isinstance(evidence, EncodingEvidence):
            return evidence.resolve(field_path)
        return EncodingEvidence(evidence).resolve(field_path)

    def decode_ansi(self, binary, field_path=None):
        """Decode an ANSI byte string and explain the encoding choice."""
        proof = self._proof(field_path)
        attempts = []
        if proof is not None:
            caller_reason = (
                f"caller-provided encoding evidence for `{field_path}`: {proof.encoding}"
            )
            if proof.reason:
                caller_reason += f" ({proof.reason})"
            attempts.append((proof.encoding, "caller", caller_reason))
        attempts.append(
            (
                self.cp,
                "codepage",
                f"strict decode with configured ANSI code page `{self.cp}` succeeded",
            )
        )
        attempts.append(
            (
                "utf-8",
                "heuristic",
                f"strict decode with configured code page `{self.cp}` failed; "
                "the bytes form a valid UTF-8 sequence, used as fallback",
            )
        )

        last_error = None
        for encoding, origin, reason in attempts:
            try:
                return DecodedText(binary.decode(encoding), encoding, reason, origin)
            except (LookupError, UnicodeDecodeError) as error:
                last_error = error
                continue

        encoding = attempts[0][0]
        reason = (
            f"neither configured code page `{self.cp}` nor UTF-8 decoded cleanly; "
            f"used `{encoding}` with replacement characters"
        )
        try:
            text = binary.decode(encoding, errors="replace")
        except LookupError:
            encoding = self.cp
            text = binary.decode(encoding, errors="replace")
        warnings.warn(f"Error while decoding string `{text}` ({last_error})")
        return DecodedText(text, encoding, reason, "replacement")

    def decode_unicode(self, binary, field_path=None):
        """Decode a UTF-16LE byte string and explain the encoding choice."""
        proof = self._proof(field_path)
        if proof is not None:
            caller_reason = (
                f"caller-provided encoding evidence for `{field_path}`: {proof.encoding}"
            )
            if proof.reason:
                caller_reason += f" ({proof.reason})"
            try:
                return DecodedText(
                    binary.decode(proof.encoding), proof.encoding, caller_reason, "caller"
                )
            except (LookupError, UnicodeDecodeError):
                pass

        reason = "the field is a Unicode string; the LNK format mandates UTF-16LE"
        try:
            return DecodedText(binary.decode("utf-16le"), "utf-16le", reason, "spec")
        except UnicodeDecodeError as error:
            text = binary.decode("utf-16le", errors="replace")
            reason = (
                "the field is a Unicode string; UTF-16LE was mandated but the byte "
                "sequence was malformed, so replacement characters were used"
            )
            warnings.warn(f"Error while decoding string `{text}` ({error})")
            return DecodedText(text, "utf-16le", reason, "replacement")

    def read_strings(self, binary, field_path=None):
        chars = []

        def _chars_to_string(lst):
            bin_string = b"".join(lst)
            yield self.decode_ansi(bin_string, field_path).text

        for char in binary:
            if char == 0x00:
                yield from _chars_to_string(chars)
                chars = []
            else:
                chars.append(bytes([char]))

        yield from _chars_to_string(chars)

    def read_string(self, binary, field_path=None):
        it = self.read_strings(binary, field_path=field_path)
        return next(it)

    def read_unicode_strings(self, binary, field_path=None):
        chars = []

        def _chars_to_string(lst):
            bin_string = b"".join(lst)
            yield self.decode_unicode(bin_string, field_path).text

        for char in self._2bytes_each(binary):
            if char == b"\x00\x00":
                yield from _chars_to_string(chars)
                chars = []
            else:
                chars.append(char)

        yield from _chars_to_string(chars)

    def read_unicode_string(self, binary, field_path=None):
        it = self.read_unicode_strings(binary, field_path=field_path)
        return next(it)

    @staticmethod
    def _2bytes_each(binary):
        it = iter(binary)
        while True:
            tmp = None
            try:
                tmp = bytes([next(it)])
                tmp += bytes([next(it)])
                yield tmp
            except StopIteration:
                if tmp:
                    yield tmp
                return None
