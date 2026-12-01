"""Deterministic canonical encoding and content identifiers.

The offline responsibility layer never relies on network services.  Every
digest, ledger hash and receipt claim uses the same canonical JSON encoding so
that synthetic (and real) materials can be re-computed and cross-checked
offline.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any


def canonical_bytes(value: Any) -> bytes:
    """Return the deterministic UTF-8 JSON encoding of ``value``."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=( ",", ":" ),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def digest_bytes(data: bytes) -> str:
    """Content identifier for raw bytes: ``sha256:<hex>``."""
    return f"sha256:{sha256_hex(data)}"


def digest_json(value: Any) -> str:
    """Content identifier for a JSON-serialisable document."""
    return digest_bytes(canonical_bytes(value))


def signature_ref(signature: bytes) -> str:
    """Stable reference for a COSE signature value."""
    return f"sig:sha256:{sha256_hex(signature)}"


def kid_hex(kid: bytes | None) -> str | None:
    if kid is None:
        return None
    return kid.hex()


def kid_from_hex(value: str | None) -> bytes | None:
    if value is None:
        return None
    return bytes.fromhex(value)


def kid_label(kid_hex: str | None) -> str:
    """Human-readable KID label: decode ASCII slugs, else truncate hex."""
    if not kid_hex:
        return "—"
    try:
        text = bytes.fromhex(kid_hex).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return kid_hex[:16] + "…" if len(kid_hex) > 16 else kid_hex
    if all(char.isalnum() or char in "-_.:" for char in text):
        return text
    return kid_hex[:16] + "…"
