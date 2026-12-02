"""
Parse ``Sec-WebSocket-Extensions`` header values into structured offers.

Only the parsed extension name and parameters are retained.  The raw header
text is discarded so archives cannot become a storage place for it.
"""

from __future__ import annotations

from wsproto.utilities import split_comma_header

from .models import ExtensionOffer

#: Parameters defined by RFC 7692 for permessage-deflate.
PERMESSAGE_DEFLATE_PARAMETERS = frozenset(
    {
        "client_max_window_bits",
        "client_no_context_takeover",
        "server_max_window_bits",
        "server_no_context_takeover",
    },
)


def parse_extension_offer(offer: str) -> ExtensionOffer:
    """
    Parse one comma-separated extension offer.

    Structural problems (duplicate parameters, non-integer window values or an
    empty extension token) are recorded on the returned offer instead of being
    raised, so that a selection failure can be archived rather than aborting
    the whole handshake review.
    """
    parts = [part.strip() for part in offer.split(";")]
    name = parts[0]
    if not name:
        return ExtensionOffer(name="", parse_error="empty extension token")

    parameters: dict[str, object] = {}
    parse_error: str | None = None
    for raw_parameter in parts[1:]:
        token = raw_parameter.strip()
        if not token:
            continue
        if "=" in token:
            key, raw_value = (piece.strip() for piece in token.split("=", 1))
            value: object = raw_value
            if key.endswith("_max_window_bits"):
                try:
                    value = int(raw_value)
                except ValueError:
                    parse_error = f"parameter {key!r} requires an integer value, got {raw_value!r}"
        else:
            key = token
            value = True
        if not key:
            parse_error = "empty parameter name"
            continue
        if key in parameters:
            parse_error = f"parameter {key!r} appears more than once"
            continue
        parameters[key] = value

    return ExtensionOffer(name=name, parameters=parameters, parse_error=parse_error)


def parse_extension_headers(header_values: list[str] | tuple[str, ...]) -> list[ExtensionOffer]:
    """
    Parse one or more ``Sec-WebSocket-Extensions`` header values.

    wsproto already joins multiple header values and splits them into one item
    per offered extension via :func:`wsproto.utilities.split_comma_header`.
    """
    joined: list[str] = []
    for header_value in header_values:
        joined.extend(split_comma_header(header_value.encode("ascii")))
    return [parse_extension_offer(offer) for offer in joined]
