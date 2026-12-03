'''
Pure-python parsing backend.
'''
from json.decoder import scanstring
import re

from ijson import common, utils
import codecs


LEXEME_RE = re.compile(r'[a-z0-9eE\.\+-]+|\S')
INTEGER_RE = re.compile(r'-?[0-9]+')
UNARY_LEXEMES = set('[]{},')
EOF = -1, None


class UnexpectedSymbol(common.JSONError):
    def __init__(self, symbol, pos):
        super(UnexpectedSymbol, self).__init__(
            'Unexpected symbol %r at %d' % (symbol, pos)
        )


@utils.coroutine
def utf8_encoder(target):
    decoder = codecs.getincrementaldecoder('utf-8')()
    decode = decoder.decode
    send = target.send
    while True:
        try:
            final = False
            bdata = (yield)
        except GeneratorExit:
            final = True
            bdata = b''
        try:
            sdata = decode(bdata, final)
        except UnicodeDecodeError as e:
            try:
                target.close()
            except:
                pass
            raise common.IncompleteJSONError(e)
        except:
            try:
                target.close()
            except:
                pass
            raise
        if sdata:
            send(sdata)
        elif not bdata:
            target.close()
            break

@utils.coroutine
def Lexer(target):
    """
    Parses lexemes out of the incoming content, and sends them to parse_value.
    A special EOF result is sent when the data source has been exhausted to
    give parse_value the possibility of raising custom exceptions due to missing
    content.
    """
    try:
        data = (yield)
    except GeneratorExit:
        data = ''
    buf = data
    pos = 0
    discarded = 0
    send = target.send
    while True:
        match = LEXEME_RE.search(buf, pos)
        if match:
            lexeme = match.group()
            if lexeme == '"':
                pos = match.start()
                start = pos + 1
                while True:
                    try:
                        end = buf.index('"', start)
                        escpos = end - 1
                        while buf[escpos] == '\\':
                            escpos -= 1
                        if (end - escpos) % 2 == 0:
                            start = end + 1
                        else:
                            break
                    except ValueError:
                        try:
                            data = (yield)
                        except GeneratorExit:
                            data = ''
                        if not data:
                            raise common.IncompleteJSONError('Incomplete string lexeme')
                        buf += data
                send((discarded + pos, buf[pos:end + 1]))
                pos = end + 1
            else:
                while lexeme not in UNARY_LEXEMES and match.end() == len(buf):
                    try:
                        data = (yield)
                    except GeneratorExit:
                        data = ''
                    if not data:
                        break
                    buf += data
                    match = LEXEME_RE.search(buf, pos)
                    lexeme = match.group()
                send((discarded + match.start(), lexeme))
                pos = match.end()
        else:
            # Don't ask data from an already exhausted source
            if data:
                try:
                    data = (yield)
                except GeneratorExit:
                    data = ''
            if not data:
                # Normally should raise StopIteration, but can raise
                # IncompleteJSONError too, which is the point of sending EOF
                try:
                    target.send(EOF)
                except StopIteration:
                    pass
                break
            discarded += len(buf)
            buf = data
            pos = 0


# Parsing states
_PARSE_VALUE = 0
_PARSE_ARRAY_ELEMENT_END = 1
_PARSE_OBJECT_KEY = 2
_PARSE_OBJECT_END = 3

# infinity singletons for overflow checks
inf = float("inf")
neg_inf = float("-inf")

@utils.coroutine
def parse_value(target, multivalue, use_float):
    """
    Parses results coming out of the Lexer into ijson events, which are sent to
    `target`. A stack keeps track of the type of object being parsed at the time
    (a value, and object or array -- the last two being values themselves).

    A special EOF result coming from the Lexer indicates that no more content is
    expected. This is used to check for incomplete content and raise the
    appropriate exception, which wouldn't be possible if the Lexer simply closed
    this co-routine (either explicitly via .close(), or implicitly by itself
    finishing and decreasing the only reference to the co-routine) since that
    causes a GeneratorExit exception that cannot be replaced with a custom one.
    """

    state_stack = [_PARSE_VALUE]
    pop = state_stack.pop
    push = state_stack.append
    send = target.send
    prev_pos, prev_symbol = None, None
    to_number = common.integer_or_float if use_float else common.integer_or_decimal
    while True:

        if prev_pos is None:
            pos, symbol = (yield)
            if (pos, symbol) == EOF:
                if state_stack:
                    raise common.IncompleteJSONError('Incomplete JSON content')
                break
        else:
            pos, symbol = prev_pos, prev_symbol
            prev_pos, prev_symbol = None, None
        try:
            state = state_stack[-1]
        except IndexError:
            if multivalue:
                state = _PARSE_VALUE
                push(state)
            else:
                raise common.JSONError('Additional data found')
        assert state_stack

        if state == _PARSE_VALUE:
            # Simple, common cases
            if symbol == 'null':
                send(('null', None))
                pop()
            elif symbol == 'true':
                send(('boolean', True))
                pop()
            elif symbol == 'false':
                send(('boolean', False))
                pop()
            elif symbol[0] == '"':
                send(('string', parse_string(symbol)))
                pop()
            # Array start
            elif symbol == '[':
                send(('start_array', None))
                pos, symbol = (yield)
                if (pos, symbol) == EOF:
                    raise common.IncompleteJSONError('Incomplete JSON content')
                if symbol == ']':
                    send(('end_array', None))
                    pop()
                else:
                    prev_pos, prev_symbol = pos, symbol
                    push(_PARSE_ARRAY_ELEMENT_END)
                    push(_PARSE_VALUE)
            # Object start
            elif symbol == '{':
                send(('start_map', None))
                pos, symbol = (yield)
                if (pos, symbol) == EOF:
                    raise common.IncompleteJSONError('Incomplete JSON content')
                if symbol == '}':
                    send(('end_map', None))
                    pop()
                else:
                    prev_pos, prev_symbol = pos, symbol
                    push(_PARSE_OBJECT_KEY)
            # A number
            else:
                # JSON numbers can't contain leading zeros
                if ((len(symbol) > 1 and symbol[0] == '0' and symbol[1] not in ('e', 'E', '.')) or
                    (len(symbol) > 2 and symbol[0:2] == '-0' and symbol[2] not in ('e', 'E', '.'))):
                    raise common.JSONError('Invalid JSON number: %s' % (symbol,))
                # JSON numbers can't start with a plus sign
                if symbol[0] == '+':
                    raise common.JSONError(f'Invalid JSON number: {symbol}')
                # Fractions need a leading digit and must be followed by a digit
                dot = symbol.find('.')
                if dot != -1 and not (symbol[dot - 1:dot].isdigit() and symbol[dot + 1:dot + 2].isdigit()):
                    raise common.JSONError('Invalid JSON number: %s' % (symbol,))
                try:
                    number = to_number(symbol)
                    if number == inf or number == neg_inf:
                        raise common.JSONError("float overflow: %s" % (symbol,))
                except:
                    if 'true'.startswith(symbol) or 'false'.startswith(symbol) or 'null'.startswith(symbol):
                        raise common.IncompleteJSONError('Incomplete JSON content')
                    # a well-formed integer that int() still refused is one
                    # longer than sys.get_int_max_str_digits(); let that
                    # error through as the other backends do
                    if INTEGER_RE.fullmatch(symbol):
                        raise
                    raise UnexpectedSymbol(symbol, pos)
                else:
                    send(('number', number))
                    pop()

        elif state == _PARSE_OBJECT_KEY:
            if symbol[0] != '"':
                raise UnexpectedSymbol(symbol, pos)
            send(('map_key', parse_string(symbol)))
            pos, symbol = (yield)
            if (pos, symbol) == EOF:
                raise common.IncompleteJSONError('Incomplete JSON content')
            if symbol != ':':
                raise UnexpectedSymbol(symbol, pos)
            state_stack[-1] = _PARSE_OBJECT_END
            push(_PARSE_VALUE)

        elif state == _PARSE_OBJECT_END:
            if symbol == ',':
                state_stack[-1] = _PARSE_OBJECT_KEY
            elif symbol != '}':
                raise UnexpectedSymbol(symbol, pos)
            else:
                send(('end_map', None))
                pop()
                pop()

        elif state == _PARSE_ARRAY_ELEMENT_END:
            if symbol == ',':
                state_stack[-1] = _PARSE_ARRAY_ELEMENT_END
                push(_PARSE_VALUE)
            elif symbol != ']':
                raise UnexpectedSymbol(symbol, pos)
            else:
                send(('end_array', None))
                pop()
                pop()


def parse_string(symbol):
    return scanstring(symbol, 1)[0]


def basic_parse_basecoro(target, multiple_values=False, allow_comments=False,
                         use_float=False):
    '''
    Iterator yielding unprefixed events.

    Parameters:

    - file: a readable file-like object with JSON input
    '''
    if allow_comments:
        raise ValueError("Comments are not supported by the python backend")
    return utf8_encoder(Lexer(parse_value(target, multiple_values, use_float)))


common.enrich_backend(globals(), c_comments=False)


# ---------------------------------------------------------------------------
# Offline evidence path
#
# A remote writer can disappear (for example because its device lost power)
# while it is appending objects to a JSON array, leaving an unclosed array on
# disk.  The framing reader below treats the raw bytes as evidence: it finds
# every top-level element that already reached its own complete boundary,
# records exact absolute byte spans for independent re-verification, and
# isolates the bytes of the element that was being written when the source
# ended together with an explicit reason.  It never inserts closing brackets
# and never turns the truncated stream into a complete JSON document.
#
# The scanner is byte oriented: JSON structural characters and whitespace are
# all ASCII, while bytes >= 0x80 only occur inside string content.  Multibyte
# UTF-8 sequences (including ones split across read chunks) are therefore
# counted and sliced exactly without any decoding during framing.
# ---------------------------------------------------------------------------


class EvidenceTailReason:
    '''Stable machine-readable reasons for an isolated evidence tail.'''

    #: The top-level array was closed with a matching ] bracket; no tail.
    CLEAN = None
    #: Generic/truncated state without a more specific cause.
    UNKNOWN = 'unknown'
    #: The enclosing top-level array was never closed.
    UNCLOSED_ARRAY = 'unclosed_array'
    #: A record/element was cut off while its structure was still open.
    TRUNCATED_RECORD = 'truncated_record'
    #: A JSON string was opened but its closing quote never arrived.
    UNTERMINATED_STRING = 'unterminated_string'
    #: The input ends inside a multibyte UTF-8 sequence.
    INCOMPLETE_UTF8_SEQUENCE = 'incomplete_utf8_sequence'
    #: The tail contains a byte sequence that is not valid UTF-8.
    INVALID_UTF8_SEQUENCE = 'invalid_utf8_sequence'
    #: A scalar token (number or true/false/null) was cut in half.
    INCOMPLETE_TOKEN = 'incomplete_token'
    #: Input ended right after a record separator, before the next record.
    TRUNCATED_AFTER_COMMA = 'truncated_after_comma'


_EVIDENCE_WHITESPACE = frozenset(b' \t\r\n')
_EVIDENCE_LEAD = 0
_EVIDENCE_ARRAY_HEAD = 1
_EVIDENCE_ELEMENT = 2
_EVIDENCE_ARRAY_SEP = 3

_EVIDENCE_REASON_MESSAGES = {
    EvidenceTailReason.UNCLOSED_ARRAY:
        'The top-level JSON array was never closed; the received records are '
        'framed independently but the document itself is incomplete.',
    EvidenceTailReason.TRUNCATED_RECORD:
        'A record is incomplete at end of input (open nesting depth %d, '
        'in_string=%s); its bytes are isolated at the element boundary and '
        'the enclosing array was never closed.',
    EvidenceTailReason.UNTERMINATED_STRING:
        'A JSON string inside record #%d was not closed before the input '
        'ended; the partial record is isolated at its byte boundary.',
    EvidenceTailReason.INCOMPLETE_UTF8_SEQUENCE:
        'The input ends in the middle of a UTF-8 multibyte sequence; the '
        'partial record is isolated at its exact byte boundary.',
    EvidenceTailReason.INVALID_UTF8_SEQUENCE:
        'The isolated tail contains bytes that are not valid UTF-8; the '
        'partial record is preserved byte-for-byte for inspection.',
    EvidenceTailReason.INCOMPLETE_TOKEN:
        'A JSON token (number or literal) inside record #%d is cut off at '
        'end of input; the partial record is isolated at its byte boundary.',
    EvidenceTailReason.TRUNCATED_AFTER_COMMA:
        'The input ended after a record separator; the next record never '
        'started and the enclosing array was never closed.',
    EvidenceTailReason.UNKNOWN:
        'The evidence stream ended before the JSON array could be completed.',
}


def _evidence_utf8_reason(data):
    '''Return the UTF-8 tail reason for data, or None if valid.'''
    try:
        data.decode('utf-8')
    except UnicodeDecodeError as exc:
        if exc.reason == 'unexpected end of data':
            return EvidenceTailReason.INCOMPLETE_UTF8_SEQUENCE
        return EvidenceTailReason.INVALID_UTF8_SEQUENCE
    return None


def _evidence_scalar_token_reason(token):
    '''Classify a cut scalar lexeme at end of input, or None.'''
    if not token:
        return None
    if token == b'-':
        return EvidenceTailReason.INCOMPLETE_TOKEN
    if re.fullmatch(rb'-?[0-9]+\.', token):
        return EvidenceTailReason.INCOMPLETE_TOKEN
    if re.fullmatch(rb'-?[0-9]+[eE][+-]?', token):
        return EvidenceTailReason.INCOMPLETE_TOKEN
    if re.fullmatch(rb'-?[0-9]*\.[0-9]+[eE][+-]?', token):
        return EvidenceTailReason.INCOMPLETE_TOKEN
    for literal in (b'true', b'false', b'null'):
        if 0 < len(token) < len(literal) and literal.startswith(token):
            return EvidenceTailReason.INCOMPLETE_TOKEN
    return None


class EvidenceFrame:
    '''A complete top-level element with its exact input byte boundary.

    Attributes:
        index: zero-based position of the element in the original array.
        start: absolute byte offset of the element's first byte.
        end: absolute byte offset one past the element's last byte.
        raw: the exact UTF-8 bytes spanning [start, end).
    '''

    __slots__ = ('index', 'start', 'end', 'raw')

    def __init__(self, index, start, end, raw):
        self.index = index
        self.start = start
        self.end = end
        self.raw = raw

    @property
    def span(self):
        return self.start, self.end

    def __repr__(self):
        preview = bytes(self.raw[:48])
        return ('EvidenceFrame(index=%d, start=%d, end=%d, raw=%r)'
                % (self.index, self.start, self.end, preview))

    def __eq__(self, other):
        if not isinstance(other, EvidenceFrame):
            return NotImplemented
        return (self.index, self.start, self.end, self.raw) == (
            other.index, other.start, other.end, other.raw)


class EvidenceTail:
    '''Marker for the leftover tail of a truncated evidence stream.

    reason is None when the array closed cleanly; otherwise it is one of the
    EvidenceTailReason codes and message explains it.  start/end/data isolate
    the unfinished element at its own byte boundary when one had started;
    suffix/suffix_start cover every byte after the last complete record
    (including the separating comma and whitespace).  All offsets are
    absolute byte offsets into the source.
    '''

    __slots__ = (
        'reason', 'message', 'start', 'end', 'data', 'index',
        'separator', 'separator_start', 'suffix', 'suffix_start',
        'in_string', 'depth',
    )

    def __init__(self, reason, message, start, end, data, index,
                 separator=b'', separator_start=None, suffix=b'',
                 suffix_start=0, in_string=False, depth=0):
        self.reason = reason
        self.message = message
        self.start = start
        self.end = end
        self.data = data
        self.index = index
        self.separator = separator
        self.separator_start = separator_start
        self.suffix = suffix
        self.suffix_start = suffix_start
        self.in_string = in_string
        self.depth = depth

    @property
    def complete(self):
        return self.reason is None

    def __repr__(self):
        return ('EvidenceTail(reason=%r, start=%d, end=%d, data=%r)'
                % (self.reason, self.start, self.end, bytes(self.data[:48])))


class EvidenceFramer:
    '''Byte-accurate framer for the elements of a possibly truncated array.

    Feed arbitrary-sized byte chunks with feed(); completed elements are
    appended to frames as EvidenceFrame objects.  Call finish() after the
    source is exhausted to obtain the terminal EvidenceTail marker (its
    reason is None for a cleanly closed array).  The framer never decodes
    structural bytes and never synthesizes closing tokens.
    '''

    def __init__(self):
        self.offset = 0
        self.frames = []
        self.array_start = None
        self.array_closed = False
        self._phase = _EVIDENCE_LEAD
        self._bom_state = 0
        self._head_can_close = True
        self._depth = 0
        self._in_string = False
        self._escape = False
        self._elem_start = None
        self._elem_region = None
        self._content_end = 0
        self._scalar_token = None
        self._separator = b''
        self._separator_start = None
        self._gap = bytearray()
        self._remainder = bytearray()
        self._remainder_start = 0
        self._record_count = 0
        self._last_record_end = 0

    def feed(self, chunk):
        if isinstance(chunk, str):
            chunk = chunk.encode('utf-8')
        for byte in chunk:
            self._step(byte)
        return self

    def _step(self, byte):
        pos = self.offset
        self.offset += 1
        if self._phase == _EVIDENCE_LEAD:
            self._step_lead(byte, pos)
        elif self._phase == _EVIDENCE_ARRAY_HEAD:
            self._step_head(byte, pos)
        elif self._phase == _EVIDENCE_ELEMENT:
            self._step_element(byte, pos)
        else:
            self._step_sep(byte, pos)

    def _step_lead(self, byte, pos):
        # Tolerate a single leading UTF-8 BOM, even if split across chunks.
        if self._bom_state == 0 and byte == 0xEF:
            self._bom_state = 1
            return
        if self._bom_state == 1:
            if byte == 0xBB:
                self._bom_state = 2
                return
            raise common.JSONError(
                'Invalid leading byte sequence at offset %d' % pos)
        if self._bom_state == 2:
            if byte == 0xBF:
                self._bom_state = 0
                return
            raise common.JSONError(
                'Invalid leading UTF-8 BOM at offset %d' % pos)
        if byte in _EVIDENCE_WHITESPACE:
            self._remainder.append(byte)
            return
        if byte == 0x5B:  # '['
            self.array_start = pos
            self._phase = _EVIDENCE_ARRAY_HEAD
            self._head_can_close = True
            self._remainder = bytearray()
            self._remainder_start = pos + 1
            return
        raise UnexpectedSymbol(chr(byte) if byte < 128 else byte, pos)

    def _step_head(self, byte, pos):
        if byte in _EVIDENCE_WHITESPACE:
            self._remainder.append(byte)
            self._gap.append(byte)
            return
        if byte == 0x5D:  # ']'
            if not self._head_can_close:
                raise common.JSONError(
                    'Unexpected closing bracket after comma at offset %d' % pos)
            self._close_array(pos)
            return
        self._begin_element(byte, pos)

    def _begin_element(self, byte, pos):
        self._phase = _EVIDENCE_ELEMENT
        self._elem_start = pos
        self._elem_region = bytearray()
        self._content_end = pos
        self._depth = 0
        self._in_string = False
        self._escape = False
        self._scalar_token = bytearray()
        if self._gap:
            self._separator = bytes(self._gap)
            self._separator_start = pos - len(self._separator)
        else:
            self._separator = b''
            self._separator_start = None
        self._gap = bytearray()
        self._step_element(byte, pos)

    def _step_element(self, byte, pos):
        self._elem_region.append(byte)
        self._remainder.append(byte)
        if self._in_string:
            self._content_end = pos + 1
            if self._escape:
                self._escape = False
            elif byte == 0x5C:  # backslash
                self._escape = True
            elif byte == 0x22:  # closing quote
                self._in_string = False
            return
        if byte == 0x22:  # opening quote
            self._in_string = True
            self._content_end = pos + 1
            return
        if byte in (0x7B, 0x5B):  # '{' or '['
            self._depth += 1
            self._content_end = pos + 1
            return
        if byte in (0x7D, 0x5D):  # '}' or ']'
            self._depth -= 1
            self._content_end = pos + 1
            if self._depth < 0:
                raise UnexpectedSymbol(chr(byte), pos)
            if self._depth == 0:
                self._emit_record(self._content_end)
            return
        if self._depth == 0 and byte in _EVIDENCE_WHITESPACE:
            # Trailing whitespace after a scalar/string token is not part of
            # the element's own raw span.
            return
        if self._depth == 0 and byte in (0x2C, 0x5D):  # ',' or outer ']'
            end = self._content_end
            self._emit_record(end)
            self._phase = _EVIDENCE_ARRAY_SEP
            self._step_sep(byte, pos)
            return
        self._content_end = pos + 1
        if self._depth == 0 and self._scalar_token is not None:
            self._scalar_token.append(byte)

    def _emit_record(self, end):
        start = self._elem_start
        raw = bytes(self._elem_region[:end - start])
        frame = EvidenceFrame(self._record_count, start, end, raw)
        self.frames.append(frame)
        self._record_count += 1
        self._last_record_end = end
        self._elem_start = None
        self._elem_region = None
        self._scalar_token = None
        self._in_string = False
        self._escape = False
        self._depth = 0
        self._phase = _EVIDENCE_ARRAY_SEP
        self._gap = bytearray()
        self._remainder = bytearray()
        self._remainder_start = end

    def _step_sep(self, byte, pos):
        self._gap.append(byte)
        self._remainder.append(byte)
        if byte in _EVIDENCE_WHITESPACE:
            return
        if byte == 0x2C:  # ','
            self._phase = _EVIDENCE_ARRAY_HEAD
            self._head_can_close = False
            return
        if byte == 0x5D:  # ']'
            self._close_array(pos)
            return
        raise UnexpectedSymbol(chr(byte), pos)

    def _close_array(self, pos):
        self.array_closed = True
        self.array_end = pos + 1
        self._phase = _EVIDENCE_LEAD

    def finish(self):
        '''Return the terminal EvidenceTail marker.'''
        if self.array_closed:
            return EvidenceTail(
                reason=EvidenceTailReason.CLEAN,
                message='Top-level JSON array closed cleanly.',
                start=self.offset, end=self.offset, data=b'',
                index=self._record_count, suffix=b'',
                suffix_start=self.offset,
            )
        if self._phase == _EVIDENCE_ELEMENT and self._elem_start is not None:
            data = bytes(self._elem_region)
            start = self._elem_start
            index = self._record_count
            in_string = self._in_string
            depth = self._depth
            separator = self._separator
            separator_start = self._separator_start
            suffix = bytes(self._remainder)
            suffix_start = self._remainder_start
            phase_for_reason = _EVIDENCE_ELEMENT
            scalar_token = bytes(self._scalar_token or b'')
        else:
            data = bytes(self._remainder)
            start = self._remainder_start
            index = self._record_count
            in_string = False
            depth = 0
            separator = b''
            separator_start = None
            suffix = data
            suffix_start = start
            phase_for_reason = self._phase
            scalar_token = b''

        reason = _evidence_utf8_reason(data)
        if reason is None and in_string:
            reason = EvidenceTailReason.UNTERMINATED_STRING
        elif reason is None and depth > 0:
            reason = EvidenceTailReason.TRUNCATED_RECORD
        elif reason is None and phase_for_reason == _EVIDENCE_ARRAY_HEAD:
            # HEAD is reached either right after the opening bracket (only
            # whitespace seen so far) or after a record separator comma.
            if self._head_can_close:
                reason = EvidenceTailReason.UNCLOSED_ARRAY
            else:
                reason = EvidenceTailReason.TRUNCATED_AFTER_COMMA
        elif reason is None and phase_for_reason == _EVIDENCE_ELEMENT:
            reason = _evidence_scalar_token_reason(scalar_token)
            if reason is None:
                reason = EvidenceTailReason.TRUNCATED_RECORD
        elif reason is None:
            reason = EvidenceTailReason.UNCLOSED_ARRAY

        if reason == EvidenceTailReason.UNTERMINATED_STRING:
            message = _EVIDENCE_REASON_MESSAGES[reason] % (index + 1)
        elif reason == EvidenceTailReason.INCOMPLETE_TOKEN:
            message = _EVIDENCE_REASON_MESSAGES[reason] % (index + 1)
        elif reason == EvidenceTailReason.TRUNCATED_RECORD:
            message = _EVIDENCE_REASON_MESSAGES[reason] % (depth, in_string)
        else:
            message = _EVIDENCE_REASON_MESSAGES.get(
                reason, _EVIDENCE_REASON_MESSAGES[EvidenceTailReason.UNKNOWN])
        return EvidenceTail(
            reason=reason, message=message, start=start, end=self.offset,
            data=data, index=index, separator=separator,
            separator_start=separator_start, suffix=suffix,
            suffix_start=suffix_start, in_string=in_string, depth=depth,
        )


def _evidence_chunk_source(source, buf_size):
    source = common._get_source(source)
    if hasattr(source, 'read'):
        return common.file_source(source, buf_size=buf_size)
    if hasattr(source, '__iter__'):
        return iter(source)
    raise common.JSONError('Unknown source type: %r' % type(source))


def evidence_frames(source, buf_size=64 * 1024):
    '''Yield byte-accurate evidence frames from a possibly truncated array.

    For every complete top-level element an EvidenceFrame is yielded (in
    original order, with its absolute byte span and raw bytes).  The final
    yielded value is always an EvidenceTail marker; its reason is None when
    the array was closed properly.  Works with bytes/str, binary file-like
    objects and iterables of byte chunks; chunk boundaries and split UTF-8
    sequences do not affect offsets or slices.
    '''
    framer = EvidenceFramer()
    for chunk in _evidence_chunk_source(source, buf_size):
        framer.feed(chunk)
        while framer.frames:
            yield framer.frames.pop(0)
    yield framer.finish()
