import hashlib
from binascii import hexlify
from typing import Any, Dict, List, Optional, TYPE_CHECKING

import cbor2

if TYPE_CHECKING:
    from pycose.messages.cosebase import CoseBase

PROTECTED_HEADER = "protected_header"
UNPROTECTED_HEADER = "unprotected_header"

REGION_DISPLAY_NAMES = {
    PROTECTED_HEADER: "Protected Header",
    UNPROTECTED_HEADER: "Unprotected Header",
}


def _display_name(attribute: Any) -> str:
    fullname = getattr(attribute, "fullname", None)
    if fullname is not None:
        return fullname
    class_name = getattr(attribute, "__name__", None)
    if class_name is not None:
        return class_name
    return str(attribute)


def _label(attribute: Any) -> Any:
    identifier = getattr(attribute, "identifier", None)
    if identifier is not None:
        return identifier
    return attribute


def _sort_key(attribute: Any):
    label = _label(attribute)
    return not isinstance(label, int), label


def _normalize_value(value: Any) -> Any:
    if isinstance(value, bytes):
        return {"hex": hexlify(value).decode("ascii")}
    if isinstance(value, dict):
        return {_display_name(key): _normalize_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_normalize_value(item) for item in value]

    fullname = getattr(value, "fullname", None)
    if fullname is not None:
        return fullname
    class_name = getattr(value, "__name__", None)
    if class_name is not None:
        return class_name
    return value


def _summarize_header(header: Dict[Any, Any], region: str) -> List[Dict[str, Any]]:
    entries = []
    for attribute in sorted(header, key=_sort_key):
        entries.append({
            "region": region,
            "region_display_name": REGION_DISPLAY_NAMES[region],
            "label": _label(attribute),
            "display_name": _display_name(attribute),
            "value": _normalize_value(header[attribute]),
        })
    return entries


def _message_digest(message: 'CoseBase', original_message: Optional[bytes]) -> Dict[str, Any]:
    if original_message is None:
        encoded_message = _re_encode_message(message)
        source = "re-encoded message"
    else:
        if not isinstance(original_message, bytes):
            raise TypeError("original_message must be of type 'bytes'")
        encoded_message = original_message
        source = "original message"

    return {
        "source": source,
        "algorithm": "sha256",
        "hex": hashlib.sha256(encoded_message).hexdigest(),
    }


def _re_encode_message(message: 'CoseBase') -> bytes:
    """ Re-encode a decoded message without recomputing its cryptographic material. """

    signature = getattr(message, "signature", None)
    if signature is not None:
        return message.encode(sign=False)

    auth_tag = getattr(message, "auth_tag", None)
    if auth_tag:
        message_structure = [
            message.phdr_encoded,
            message.uhdr_encoded,
            message.payload,
            auth_tag,
        ]
        cbor_tag = getattr(message, "cbor_tag", None)
        if cbor_tag is None:
            return cbor2.dumps(
                message_structure, default=message._custom_cbor_encoder)
        return cbor2.dumps(
            cbor2.CBORTag(cbor_tag, message_structure),
            default=message._custom_cbor_encoder)

    return message.encode(sign=False, encrypt=False, mac=False)


def evidence_summary(message: 'CoseBase',
                     original_message: Optional[bytes] = None,
                     reverse_display_order: bool = False) -> Dict[str, Any]:
    """
    Build a reviewable evidence summary that keeps the header region of every field.

    The summary never merges the protected and unprotected headers: each field record
    carries both its machine-readable region and the display name used in a report.
    The SHA-256 fingerprint allows every summary to be traced back to the original
    CBOR message bytes. ``reverse_display_order`` only changes the presentation order
    of the field records; every record keeps its own region and fingerprint.
    """

    fields = _summarize_header(message.phdr, PROTECTED_HEADER) + \
        _summarize_header(message.uhdr, UNPROTECTED_HEADER)

    return {
        "message_type": message.__class__.__name__,
        "message_reference": _message_digest(message, original_message),
        "protected_header_hex": hexlify(message.phdr_encoded).decode("ascii"),
        "fields": list(reversed(fields)) if reverse_display_order else fields,
    }
