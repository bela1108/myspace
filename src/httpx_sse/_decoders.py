from typing import Optional

from ._models import ServerSentEvent


def _splitlines_sse(text: str) -> list[str]:
    """Split text on \r\n, \r, or \n only."""
    if not text:
        return []

    if "\r" not in text:
        lines = text.split("\n")
    else:
        normalized = text.replace("\r\n", "\n").replace("\r", "\n")
        lines = normalized.split("\n")

    if text[-1] in "\r\n":
        lines.pop()

    return lines


class SSELineDecoder:
    """
    Handles incrementally reading lines from text.

    Mostly a copy of httpx._decoders.LineDecoder, but as per SSE spec, only \r\n, \r,
    and \n are treated as newlines, which differs from the behavior of splitlines()
    used by httpx._decoders.LineDecoder.
    """

    def __init__(self) -> None:
        self.buffer: str = ""
        self.trailing_cr: bool = False

    def decode(self, text: str) -> list[str]:
        # We always push a trailing `\r` into the next decode iteration.
        if self.trailing_cr:
            text = "\r" + text
            self.trailing_cr = False
        if text.endswith("\r"):
            self.trailing_cr = True
            text = text[:-1]

        if not text:
            # NOTE: the edge case input of empty text doesn't occur in practice,
            # because other httpx internals filter out this value
            return []  # pragma: no cover

        if self.buffer:
            text = self.buffer + text
            self.buffer = ""

        if "\r" in text:
            text = text.replace("\r\n", "\n").replace("\r", "\n")
        lines = text.split("\n")
        trailing_newline = text[-1] in "\n\r"
        if trailing_newline:
            lines.pop()
        else:
            self.buffer = lines.pop()

        return lines

    def flush(self) -> list[str]:
        if not self.buffer and not self.trailing_cr:
            return []

        lines = [self.buffer]
        self.buffer = ""
        self.trailing_cr = False
        return lines


class SSEDecoder:
    def __init__(self, max_retry: Optional[int] = None) -> None:
        if max_retry is not None and max_retry < 0:
            raise ValueError("max_retry must be non-negative")

        self._event = ""
        self._data: Optional[str] = None
        self._last_event_id = ""
        self._retry: Optional[int] = None
        self._max_retry = max_retry

    def decode(self, line: str) -> Optional[ServerSentEvent]:
        # See: https://html.spec.whatwg.org/multipage/server-sent-events.html#event-stream-interpretation  # noqa: E501

        if not line:
            if self._data is None and self._retry is None:
                self._event = ""
                return None

            sse = ServerSentEvent(
                event=self._event,
                data=self._data,
                id=self._last_event_id,
                retry=self._retry,
            )

            # NOTE: as per the SSE spec, do not reset last_event_id.
            self._event = ""
            self._data = None
            self._retry = None

            return sse

        if line.startswith(":"):
            return None

        fieldname, _, value = line.partition(":")

        if value.startswith(" "):
            value = value[1:]

        if fieldname == "event":
            self._event = value
        elif fieldname == "data":
            if self._data is not None:
                self._data = self._data + "\n" + value
            else:
                self._data = value
        elif fieldname == "id":
            if "\0" in value:
                pass
            else:
                self._last_event_id = value
        elif fieldname == "retry":
            retry = _parse_retry(value)
            if retry is not None:
                if self._max_retry is not None:
                    retry = min(retry, self._max_retry)
                self._retry = retry
        else:
            pass  # Field is ignored.

        return None


def _parse_retry(value: str) -> Optional[int]:
    if not value or not value.isascii() or not value.isdigit():
        return None
    return int(value)
