"""
Originally based on tokenizer from the NAYA project
https://github.com/danielyule/naya
Copyright (c) 2019 Daniel Yule
"""
import io
import unicodedata
from typing import Iterator, Optional, Tuple, Union

SURROGATE = 'Cs'


class JSONStreamParseError(ValueError):
    """A JSON syntax error with stable category and source byte range."""

    def __init__(self, message, *, category="invalid_json", byte_start=None, byte_end=None,
                 char_index=None):
        super().__init__(message)
        self.category = category
        self.byte_start = byte_start
        self.byte_end = byte_end
        self.char_index = char_index
        self.start = byte_start
        self.end = byte_end
        self.error_category = category

    @property
    def byte_offset(self):
        return self.byte_start

    @property
    def byte_range(self):
        if self.byte_start is None or self.byte_end is None:
            return None
        return self.byte_start, self.byte_end

    @property
    def range(self):
        return self.byte_range

    @property
    def kind(self):
        return self.category


JSON_WHITESPACE = frozenset(" \t\r\n")


def utf8_byte_length(char: str) -> int:
    code_point = ord(char)
    if code_point < 0x80:
        return 1
    if code_point < 0x800:
        return 2
    if code_point < 0x10000:
        return 3
    return 4


def error_category(message: str) -> str:
    if message.startswith("Invalid unescaped control character"):
        return "unescaped_control_character"
    if message.startswith("Invalid string escape"):
        return "invalid_string_escape"
    if message.startswith("Invalid unicode literal"):
        return "invalid_unicode_escape"
    if message.startswith("Unterminated unicode"):
        return "unterminated_unicode_escape"
    if message.startswith("Unpaired UTF-16 surrogate"):
        return "unpaired_surrogate"
    if message.startswith("Unterminated string"):
        return "unterminated_string"
    if message.startswith("Invalid JSON character"):
        return "invalid_json_character"
    if "number" in message.lower():
        return "invalid_number"
    return "invalid_json"


class TokenType:
    OPERATOR = 0
    STRING = 1
    NUMBER = 2
    BOOLEAN = 3
    NULL = 4


Primitive = Union[str, int, float, bool, None]
Token = Tuple[int, Primitive]


class State:
    WHITESPACE = 0
    INTEGER_0 = 1
    INTEGER_SIGN = 2
    INTEGER = 3
    INTEGER_EXP = 4
    INTEGER_EXP_0 = 5
    FLOATING_POINT_0 = 6
    FLOATING_POINT = 8
    STRING = 9
    STRING_ESCAPE = 10
    STRING_END = 11
    TRUE_1 = 12
    TRUE_2 = 13
    TRUE_3 = 14
    FALSE_1 = 15
    FALSE_2 = 16
    FALSE_3 = 17
    FALSE_4 = 18
    NULL_1 = 19
    NULL_2 = 20
    NULL_3 = 21
    UNICODE = 22
    UNICODE_SURROGATE_START = 23
    UNICODE_SURROGATE_STRING_ESCAPE = 24
    UNICODE_SURROGATE = 25
    NAN_1 = 26
    NAN_2 = 27
    INF_1 = 28
    INF_2 = 29
    INF_3 = 30
    INF_4 = 31
    INF_5 = 32
    INF_6 = 33
    INF_7 = 34


class SpecialChar:
    # Kind of a hack but simple: if we used the empty string "" to represent
    # EOF, expressions like `char in "0123456789"` would be true for EOF, which
    # is confusing. If we used a non-string, they would result in TypeErrors.
    # By using the string "EOF", they work as expected. The only thing we have
    # to be careful about is to not ever use "EOF" in any such strings used for
    # char membership checking, which we have no reason to do anyway.
    EOF = "EOF"


def _guess_encoding(stream):
    # if it looks like a urllib response, get the charset from the headers (if any)
    try:
        encoding = stream.headers.get_content_charset()
    except:  # noqa
        encoding = None
    if encoding is None:
        # JSON is supposed to be UTF-8
        # https://tools.ietf.org/id/draft-ietf-json-rfc4627bis-09.html#:~:text=The%20default%20encoding%20is%20UTF,16%20and%20UTF%2D32).
        encoding = 'utf-8'
    return encoding


def _ensure_text(stream):
    data = stream.read(0)
    if isinstance(data, bytes):
        encoding = _guess_encoding(stream)
        return io.TextIOWrapper(stream, encoding=encoding)
    return stream


class Tokenizer(Iterator[Token]):
    """
    The JSON state machine lives in process_char(), which does no I/O: it takes one
    character and returns (advance, token). Reading from the stream is done separately
    in __next__, so other ways of feeding characters (buffered or async reads) can
    reuse the same state machine.
    """
    def __init__(self, stream):
        self.stream = stream
        self._text_stream = False
        self.token_buffer = []
        self.unicode_buffer = ""
        self.state = State.WHITESPACE
        self.index = -1
        self.c = None
        self.advance = True
        self.eof = False
        self.byte_extra = 0
        self.string_start_byte = 0
        self.string_start_char = -1
        self.escape_start_byte = 0
        self.unicode_start_byte = 0

    def is_delimiter(self, char: str):
        return char in JSON_WHITESPACE or char in "{}[]:," or char == SpecialChar.EOF

    @property
    def byte_offset(self):
        if self.c:
            return self.index + 1 + self.byte_extra
        return self.index + self.byte_extra

    def current_byte_range(self):
        end = self.byte_offset
        char = self.c
        if char and char != SpecialChar.EOF:
            length = 1 if char < "\x80" else utf8_byte_length(char)
            return end - length, end
        return end, end

    def process_char(self, char: str) -> Tuple[bool, Optional[Token]]:
        state = self.state
        advance = True
        add_char = False
        token = None
        if state == State.WHITESPACE:
            if char == "{":
                token = (TokenType.OPERATOR, "{")
            elif char == "}":
                token = (TokenType.OPERATOR, "}")
            elif char == "[":
                token = (TokenType.OPERATOR, "[")
            elif char == "]":
                token = (TokenType.OPERATOR, "]")
            elif char == ",":
                token = (TokenType.OPERATOR, ",")
            elif char == ":":
                token = (TokenType.OPERATOR, ":")
            elif char == "\"":
                state = State.STRING
                self.string_start_char = self.index
                self.string_start_byte = self.byte_offset - 1
            elif char in "123456789":
                state = State.INTEGER
                add_char = True
            elif char == "0":
                state = State.INTEGER_0
                add_char = True
            elif char == "-":
                state = State.INTEGER_SIGN
                add_char = True
            elif char == "f":
                state = State.FALSE_1
            elif char == "t":
                state = State.TRUE_1
            elif char == "n":
                state = State.NULL_1
            elif char == "N":
                state = State.NAN_1
            elif char == "I":
                state = State.INF_1
            elif char not in JSON_WHITESPACE and char != SpecialChar.EOF:
                raise ValueError("Invalid JSON character: '{0}'".format(char))
        elif state == State.INTEGER:
            if char in "0123456789":
                add_char = True
            elif char == ".":
                state = State.FLOATING_POINT_0
                add_char = True
            elif char == "e" or char == 'E':
                state = State.INTEGER_EXP_0
                add_char = True
            elif self.is_delimiter(char):
                state = State.WHITESPACE
                token = (TokenType.NUMBER, int("".join(self.token_buffer)))
                advance = False
            else:
                raise ValueError("A number must contain only digits.  Got '{}'".format(char))
        elif state == State.INTEGER_0:
            if char == ".":
                state = State.FLOATING_POINT_0
                add_char = True
            elif char == "e" or char == 'E':
                state = State.INTEGER_EXP_0
                add_char = True
            elif self.is_delimiter(char):
                state = State.WHITESPACE
                token = (TokenType.NUMBER, 0)
                advance = False
            else:
                raise ValueError("A 0 must be followed by a '.' or a 'e'.  Got '{0}'".format(char))
        elif state == State.INTEGER_SIGN:
            if char == "0":
                state = State.INTEGER_0
                add_char = True
            elif char in "123456789":
                state = State.INTEGER
                add_char = True
            elif char == "I":
                state = State.INF_1
            else:
                raise ValueError("A - must be followed by a digit or Infinity.  Got '{0}'".format(char))
        elif state == State.INTEGER_EXP_0:
            if char == "+" or char == "-" or char in "0123456789":
                state = State.INTEGER_EXP
                add_char = True
            else:
                raise ValueError("An e in a number must be followed by a '+', '-' or digit.  Got '{0}'".format(char))
        elif state == State.INTEGER_EXP:
            if char in "0123456789":
                add_char = True
            elif self.is_delimiter(char):
                token = (TokenType.NUMBER, float("".join(self.token_buffer)))
                state = State.WHITESPACE
                advance = False
            else:
                raise ValueError("A number exponent must consist only of digits.  Got '{}'".format(char))
        elif state == State.FLOATING_POINT:
            if char in "0123456789":
                add_char = True
            elif char == "e" or char == "E":
                state = State.INTEGER_EXP_0
                add_char = True
            elif self.is_delimiter(char):
                token = (TokenType.NUMBER, float("".join(self.token_buffer)))
                state = State.WHITESPACE
                advance = False
            else:
                raise ValueError("A number must include only digits")
        elif state == State.FLOATING_POINT_0:
            if char in "0123456789":
                state = State.FLOATING_POINT
                add_char = True
            else:
                raise ValueError("A number with a decimal point must be followed by a fractional part")
        elif state == State.FALSE_1:
            if char == "a":
                state = State.FALSE_2
            else:
                raise ValueError("Invalid JSON character: '{0}'".format(char))
        elif state == State.FALSE_2:
            if char == "l":
                state = State.FALSE_3
            else:
                raise ValueError("Invalid JSON character: '{0}'".format(char))
        elif state == State.FALSE_3:
            if char == "s":
                state = State.FALSE_4
            else:
                raise ValueError("Invalid JSON character: '{0}'".format(char))
        elif state == State.FALSE_4:
            if char == "e":
                state = State.WHITESPACE
                token = (TokenType.BOOLEAN, False)
            else:
                raise ValueError("Invalid JSON character: '{0}'".format(char))
        elif state == State.TRUE_1:
            if char == "r":
                state = State.TRUE_2
            else:
                raise ValueError("Invalid JSON character: '{0}'".format(char))
        elif state == State.TRUE_2:
            if char == "u":
                state = State.TRUE_3
            else:
                raise ValueError("Invalid JSON character: '{0}'".format(char))
        elif state == State.TRUE_3:
            if char == "e":
                state = State.WHITESPACE
                token = (TokenType.BOOLEAN, True)
            else:
                raise ValueError("Invalid JSON character: '{0}'".format(char))
        elif state == State.NULL_1:
            if char == "u":
                state = State.NULL_2
            else:
                raise ValueError("Invalid JSON character: '{0}'".format(char))
        elif state == State.NULL_2:
            if char == "l":
                state = State.NULL_3
            else:
                raise ValueError("Invalid JSON character: '{0}'".format(char))
        elif state == State.NULL_3:
            if char == "l":
                state = State.WHITESPACE
                token = (TokenType.NULL, None)
            else:
                raise ValueError("Invalid JSON character: '{0}'".format(char))
        elif state == State.NAN_1:
            if char == "a":
                state = State.NAN_2
            else:
                raise ValueError("Invalid JSON character: '{0}'".format(char))
        elif state == State.NAN_2:
            if char == "N":
                state = State.WHITESPACE
                token = (TokenType.NUMBER, float("NaN"))
            else:
                raise ValueError("Invalid JSON character: '{0}'".format(char))
        elif state == State.INF_1:
            if char == "n":
                state = State.INF_2
            else:
                raise ValueError("Invalid JSON character: '{0}'".format(char))
        elif state == State.INF_2:
            if char == "f":
                state = State.INF_3
            else:
                raise ValueError("Invalid JSON character: '{0}'".format(char))
        elif state == State.INF_3:
            if char == "i":
                state = State.INF_4
            else:
                raise ValueError("Invalid JSON character: '{0}'".format(char))
        elif state == State.INF_4:
            if char == "n":
                state = State.INF_5
            else:
                raise ValueError("Invalid JSON character: '{0}'".format(char))
        elif state == State.INF_5:
            if char == "i":
                state = State.INF_6
            else:
                raise ValueError("Invalid JSON character: '{0}'".format(char))
        elif state == State.INF_6:
            if char == "t":
                state = State.INF_7
            else:
                raise ValueError("Invalid JSON character: '{0}'".format(char))
        elif state == State.INF_7:
            if char == "y":
                state = State.WHITESPACE
                token = (TokenType.NUMBER, float("".join(self.token_buffer) + "Infinity"))
            else:
                raise ValueError("Invalid JSON character: '{0}'".format(char))
        elif state == State.STRING:
            if char == "\"":
                token = (TokenType.STRING, "".join(self.token_buffer))
                state = State.STRING_END
            elif char == "\\":
                state = State.STRING_ESCAPE
                self.escape_start_byte = self.byte_offset - 1
            elif char == SpecialChar.EOF:
                raise JSONStreamParseError(
                    "Unterminated string at end of file",
                    category="unterminated_string",
                    byte_start=self.string_start_byte,
                    byte_end=self.byte_offset,
                    char_index=self.string_start_char,
                )
            elif char < " ":
                byte_start, byte_end = self.current_byte_range()
                raise JSONStreamParseError(
                    "Invalid unescaped control character U+{0:04X} in string".format(ord(char)),
                    category="unescaped_control_character",
                    byte_start=byte_start,
                    byte_end=byte_end,
                    char_index=self.index,
                )
            else:
                add_char = True
        elif state == State.STRING_END:
            if self.is_delimiter(char):
                advance = False
                state = State.WHITESPACE
            else:
                raise ValueError("Expected whitespace or an operator after string.  Got '{}'".format(char))
        elif state == State.STRING_ESCAPE:
            state = State.STRING
            if char == SpecialChar.EOF:
                raise JSONStreamParseError(
                    "Unterminated string escape at end of file",
                    category="unterminated_string",
                    byte_start=self.escape_start_byte,
                    byte_end=self.byte_offset,
                    char_index=self.index,
                )
            if char == "\\" or char == "\"":
                add_char = True
            elif char == "b":
                char = "\b"
                add_char = True
            elif char == "f":
                char = "\f"
                add_char = True
            elif char == "n":
                char = "\n"
                add_char = True
            elif char == "t":
                char = "\t"
                add_char = True
            elif char == "r":
                char = "\r"
                add_char = True
            elif char == "/":
                char = "/"
                add_char = True
            elif char == "u":
                state = State.UNICODE
                self.unicode_buffer = ""
                self.unicode_start_byte = self.escape_start_byte
            else:
                raise JSONStreamParseError(
                    "Invalid string escape: {}".format(char),
                    category="invalid_string_escape",
                    byte_start=self.escape_start_byte,
                    byte_end=self.byte_offset,
                    char_index=self.index,
                )
        elif state == State.UNICODE:
            if char == SpecialChar.EOF:
                raise JSONStreamParseError(
                    "Unterminated unicode literal at end of file",
                    category="unterminated_unicode_escape",
                    byte_start=self.unicode_start_byte,
                    byte_end=self.byte_offset,
                    char_index=self.index,
                )
            self.unicode_buffer += char
            if len(self.unicode_buffer) == 4:
                try:
                    code_point = int(self.unicode_buffer, 16)
                except ValueError:
                    raise JSONStreamParseError(
                        f"Invalid unicode literal: \\u{self.unicode_buffer}",
                        category="invalid_unicode_escape",
                        byte_start=self.unicode_start_byte,
                        byte_end=self.byte_offset,
                        char_index=self.index,
                    )
                char = chr(code_point)
                if unicodedata.category(char) == SURROGATE:
                    state = State.UNICODE_SURROGATE_START
                else:
                    state = State.STRING
                    add_char = True
        elif state == State.UNICODE_SURROGATE_START:
            if char == "\\":
                state = State.UNICODE_SURROGATE_STRING_ESCAPE
            elif char == SpecialChar.EOF:
                raise ValueError("Unpaired UTF-16 surrogate at end of file")
            else:
                raise ValueError(f"Unpaired UTF-16 surrogate")

        elif state == State.UNICODE_SURROGATE_STRING_ESCAPE:
            if char == "u":
                state = State.UNICODE_SURROGATE
            elif char == SpecialChar.EOF:
                raise ValueError("Unpaired UTF-16 surrogate at end of file")
            else:
                raise ValueError(f"Unpaired UTF-16 surrogate")

        elif state == State.UNICODE_SURROGATE:
            if char == SpecialChar.EOF:
                raise ValueError('Unterminated unicode literal at end of file')
            self.unicode_buffer += char
            if len(self.unicode_buffer) == 8:
                code_point_1 = int(self.unicode_buffer[:4], 16)
                try:
                    code_point_2 = int(self.unicode_buffer[4:], 16)
                except ValueError:
                    raise ValueError(f"Invalid unicode literal: \\u{self.unicode_buffer[4:]}")
                char = chr(code_point_2)
                if unicodedata.category(char) != SURROGATE:
                    raise ValueError(f"Second half of UTF-16 surrogate pair is not a surrogate!")
                try:
                    pair = int.to_bytes(code_point_1, 2, 'little') + int.to_bytes(code_point_2, 2, 'little')
                    char = pair.decode('utf-16-le')
                except ValueError:
                    raise ValueError(
                        f"Error decoding UTF-16 surrogate pair \\u{self.unicode_buffer[:4]}\\u{self.unicode_buffer[4:]}"
                    )
                state = State.STRING
                add_char = True

        if add_char:
            self.token_buffer.append(char)
        self.state = state

        return advance, token

    def __next__(self) -> Token:
        if not self._text_stream:
            self.stream = _ensure_text(self.stream)
            self._text_stream = True
        while not self.eof:
            if self.advance:
                self.c = self.stream.read(1)
                self.index += 1
                if self.c and self.c >= "\x80":
                    code_point = ord(self.c)
                    self.byte_extra += 1 + (code_point >= 0x800) + (code_point >= 0x10000)
                if not self.c:
                    self.eof = True
                    _, token = self.process_char(SpecialChar.EOF)
                    if token:
                        return token
                    break
            try:
                self.advance, token = self.process_char(self.c)
            except JSONStreamParseError as e:
                message = "{0} at index {1}".format(e.args[0], self.index)
                if e.byte_start is None:
                    e.byte_start, e.byte_end = self.current_byte_range()
                if e.char_index is None:
                    e.char_index = self.index
                raise JSONStreamParseError(
                    message,
                    category=e.category,
                    byte_start=e.byte_start,
                    byte_end=e.byte_end,
                    char_index=e.char_index,
                ) from e
            except ValueError as e:
                original_message = e.args[0] if e.args else str(e)
                byte_start = getattr(e, "byte_start", None)
                byte_end = getattr(e, "byte_end", None)
                if byte_start is None or byte_end is None:
                    byte_start, byte_end = self.current_byte_range()
                raise JSONStreamParseError(
                    "{0} at index {1}".format(original_message, self.index),
                    category=getattr(e, "category", None) or error_category(original_message),
                    byte_start=byte_start,
                    byte_end=byte_end,
                    char_index=self.index,
                ) from e
            if token:
                self.token_buffer = []
                return token
        raise StopIteration()

    def __iter__(self) -> Iterator[Token]:
        return self


def tokenize(stream) -> Iterator[Token]:
    return Tokenizer(stream)
