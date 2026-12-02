from __future__ import annotations

import re
from enum import Enum
from typing import Any

from csp.constants import NONCE, NONE


class ErrorResponseSource(str, Enum):
    """The place an error response was produced.

    The values are deliberately strings so applications can mark responses
    without having to import this enum.  ``ErrorSource`` is kept as a shorter
    alias for callers that prefer it.
    """

    NORMAL = "normal"
    MIDDLEWARE = "middleware"
    TEMPLATE = "template"
    EXCEPTION = "exception"
    FALLBACK = "fallback"
    UNKNOWN = "unknown"


ErrorSource = ErrorResponseSource
ErrorPageSource = ErrorResponseSource
ErrorKind = ErrorResponseSource


# The error page's only executable content is this inline script.  The script
# must genuinely need a nonce: it is blocked unless the response policy carries
# a ``script-src`` nonce for the exact nonce used by the page.
ERROR_PAGE_SCRIPT = "document.documentElement.setAttribute('data-csp-error', 'true');"
ERROR_SCRIPT = ERROR_PAGE_SCRIPT
BUILTIN_ERROR_SCRIPT = ERROR_PAGE_SCRIPT


# The minimum policy for an error representation: no resources at all, except
# the one nonced inline script used by the error page itself.
DEFAULT_ERROR_DIRECTIVES: dict[str, Any] = {
    "default-src": [NONE],
    "script-src": [NONCE],
}

DEFAULT_ERROR_POLICY = DEFAULT_ERROR_DIRECTIVES
MINIMAL_ERROR_POLICY = DEFAULT_ERROR_DIRECTIVES


_script_nonce_re = re.compile(
    r"<script\b[^>]*\bnonce\s*=\s*[\"']([^\"']+)[\"']",
    re.IGNORECASE,
)


def get_response_nonce(response: Any) -> str | None:
    """Return the first nonce used by a script in an error response, if any."""

    content = getattr(response, "content", None)
    if not content:
        return None
    if isinstance(content, bytes):
        try:
            content = content.decode(getattr(response, "charset", None) or "utf-8", errors="ignore")
        except (LookupError, UnicodeDecodeError):
            content = content.decode("utf-8", errors="ignore")
    match = _script_nonce_re.search(str(content))
    return match.group(1) if match else None


def has_nonced_script(response: Any) -> bool:
    return get_response_nonce(response) is not None


def add_error_page_script(response: Any, nonce: str) -> bool:
    """Add the built-in nonced error script to a normal HTML response.

    Returns ``True`` when the response was modified.  Streaming, non-HTML, and
    already-nonced responses are left untouched.
    """

    if getattr(response, "streaming", False):
        return False
    content_type = getattr(response, "get", lambda *args: "")("Content-Type", "") or ""
    if "html" not in str(content_type).lower():
        return False
    if has_nonced_script(response):
        return False
    if not hasattr(response, "content"):
        return False

    script = f'<script nonce="{nonce}">{ERROR_PAGE_SCRIPT}</script>'
    content = response.content
    if isinstance(content, str):
        body = content
        closing = body.lower().rfind("</body>")
        body = body[:closing] + script + body[closing:] if closing != -1 else body + script
        response.content = body
    else:
        body_bytes = bytes(content or b"")
        closing = body_bytes.lower().rfind(b"</body>")
        inserted = script.encode(getattr(response, "charset", None) or "utf-8")
        body_bytes = body_bytes[:closing] + inserted + body_bytes[closing:] if closing != -1 else body_bytes + inserted
        response.content = body_bytes
    return True
