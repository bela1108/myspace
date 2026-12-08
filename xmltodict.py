#!/usr/bin/env python
"Makes working with XML feel like you are working with JSON"

from xml.parsers import expat
from xml.sax.saxutils import XMLGenerator, escape
from xml.sax.xmlreader import AttributesImpl
from io import StringIO
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional
from array import array
import codecs
import re

_INVALID_XML_CHARS = re.compile(
    '[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]'
)

class ParsingInterrupted(Exception):
    pass


class _PauseRequest:
    """Sentinel returned by a streaming callback to pause before confirmation."""

    __slots__ = ()

    def __repr__(self):
        return 'PAUSE'


PAUSE = _PauseRequest()


class _CancelRequest:
    """Sentinel returned by a streaming callback to cancel delivery."""

    __slots__ = ()

    def __repr__(self):
        return 'CANCEL'


CANCEL = _CancelRequest()


class StreamPaused(Exception):
    """Raised when an item is requested from a paused stream."""


class _ItemFound(Exception):
    """Internal control flow: stop Expat exactly after one complete item."""


@dataclass(frozen=True, slots=True)
class EvidenceRef:
    """Stable, payload-free reference to a delivered evidence record."""

    index: int
    record_id: str
    end_offset: int


@dataclass(slots=True, eq=False)
class EvidenceRecord:
    """One complete item returned by :class:`XMLStream`.

    Records are delivered once.  A record is *pending* until it is confirmed
    through the stream.  Iterating a record yields ``(path, item)`` so records
    and plain ``(path, item)`` pairs are both easy to consume.
    """

    index: int
    record_id: str
    path: tuple
    item: Any
    end_offset: int
    status: str = 'pending'

    def __iter__(self):
        yield self.path
        yield self.item

    def __getitem__(self, key):
        return self.item[key]

    def __contains__(self, key):
        return key in self.item

    def __len__(self):
        return len(self.item)

    def get(self, key, default=None):
        return self.item.get(key, default)

    def keys(self):
        return self.item.keys()

    def values(self):
        return self.item.values()

    def __eq__(self, other):
        if isinstance(other, EvidenceRecord):
            return (self.index, self.record_id, self.path, self.item,
                    self.end_offset, self.status) == (
                other.index, other.record_id, other.path, other.item,
                other.end_offset, other.status)
        return self.item == other

    __hash__ = None

    @property
    def ref(self):
        return EvidenceRef(self.index, self.record_id, self.end_offset)


@dataclass(frozen=True, slots=True)
class ParseCheckpoint:
    """Serializable restart position for :class:`XMLStream`.

    ``offset`` is the attachment boundary immediately after the last delivered
    item.  ``unread`` contains bytes that were already read from the attachment
    but not yet consumed by the parser.  ``next_source_offset`` is the
    attachment offset at which the next read should continue.  Reusing both
    means resuming never has to reopen and replay the attachment from the
    beginning.
    """

    offset: int
    item_index: int
    prefix: bytes
    unread: bytes
    next_source_offset: int
    prolog: bytes = b''
    confirmed_index: int = -1
    confirmed_offset: int = 0
    confirmed_ends: tuple = ()
    confirmed_sparse: tuple = ()
    pending: tuple = ()
    version: int = 1

    @property
    def state_size(self):
        """Approximate bytes of state that must be carried across a pause."""

        return (len(self.prefix) + len(self.unread) + len(self.prolog)
                + 8 * len(self.confirmed_ends)
                + 16 * len(self.confirmed_sparse)
                + 16 * len(self.pending) + 64)

    def to_bytes(self):
        import pickle

        try:
            return pickle.dumps(self, protocol=4)
        except Exception as exc:  # pragma: no cover - defensive
            raise ValueError('checkpoint is not serializable') from exc

    @classmethod
    def from_bytes(cls, data):
        import pickle

        checkpoint = pickle.loads(data)
        if not isinstance(checkpoint, cls):
            raise ValueError('invalid checkpoint payload')
        return checkpoint


@dataclass(slots=True)
class CancellationReport:
    """Result of :meth:`XMLStream.cancel`.

    ``confirmed`` contains references whose validity is unaffected by the
    cancellation or by any later error.  ``pending`` contains delivered but
    unconfirmed records.  ``undelivered_range`` is a half-open range of
    never-delivered record indexes when ``scan`` was requested.
    """

    confirmed: tuple = field(default_factory=tuple)
    pending: tuple = field(default_factory=tuple)
    undelivered_range: Optional[range] = None
    error: Optional[BaseException] = None

    @property
    def undelivered_count(self):
        count = len(self.pending)
        if self.undelivered_range is not None:
            count += len(self.undelivered_range)
        return count


class _DictSAXHandler:
    def __init__(
        self,
        item_depth=0,
        item_callback=lambda *args: True,
        xml_attribs=True,
        attr_prefix="@",
        cdata_key="#text",
        force_cdata=False,
        cdata_separator="",
        postprocessor=None,
        dict_constructor=dict,
        strip_whitespace=True,
        namespace_separator=":",
        namespaces=None,
        force_list=None,
        comment_key="#comment",
    ):
        self.path = []
        self.stack = []
        self.data = []
        self._separator_pending = False
        self.item = None
        self.item_depth = item_depth
        self.xml_attribs = xml_attribs
        self.item_callback = item_callback
        self.attr_prefix = attr_prefix
        self.cdata_key = cdata_key
        self.force_cdata = force_cdata
        self.cdata_separator = cdata_separator
        self.postprocessor = postprocessor
        self.dict_constructor = dict_constructor
        self.strip_whitespace = strip_whitespace
        self.namespace_separator = namespace_separator
        self.namespaces = namespaces
        self.namespace_declarations = dict_constructor()
        self.force_list = force_list
        self.comment_key = comment_key

    def _build_name(self, full_name):
        if self.namespaces is None:
            return full_name
        i = full_name.rfind(self.namespace_separator)
        if i == -1:
            return full_name
        namespace, name = full_name[:i], full_name[i+1:]
        try:
            short_namespace = self.namespaces[namespace]
        except KeyError:
            short_namespace = namespace
        if not short_namespace:
            return name
        else:
            return self.namespace_separator.join((short_namespace, name))

    def _attrs_to_dict(self, attrs):
        if isinstance(attrs, dict):
            return attrs
        return self.dict_constructor(zip(attrs[0::2], attrs[1::2]))

    def startNamespaceDecl(self, prefix, uri):
        self.namespace_declarations[prefix or ''] = uri

    def startElement(self, full_name, attrs):
        self._separator_pending = True
        name = self._build_name(full_name)
        attrs = self._attrs_to_dict(attrs)
        if self.namespace_declarations:
            if not attrs:
                attrs = self.dict_constructor()
            attrs['xmlns'] = self.namespace_declarations
            self.namespace_declarations = self.dict_constructor()
        self.path.append((name, attrs or None))
        if len(self.path) >= self.item_depth:
            self.stack.append((self.item, self.data))
            if self.xml_attribs:
                attr_entries = []
                for key, value in attrs.items():
                    key = self.attr_prefix+self._build_name(key)
                    if self.postprocessor:
                        entry = self.postprocessor(self.path, key, value)
                    else:
                        entry = (key, value)
                    if entry:
                        attr_entries.append(entry)
                attrs = self.dict_constructor(attr_entries)
            else:
                attrs = None
            self.item = attrs or None
            self.data = []

    def endElement(self, full_name):
        self._separator_pending = True
        name = self._build_name(full_name)
        # If we just closed an item at the streaming depth, emit it and drop it
        # without attaching it back to its parent. This avoids accumulating all
        # streamed items in memory when using item_depth > 0.
        if len(self.path) == self.item_depth:
            data = (None if not self.data
                    else ''.join(self.data))
            item = self.item
            if self.strip_whitespace and data:
                data = data.strip() or None
            if data and self._should_force_cdata(name, data) and item is None:
                item = self.dict_constructor()
            if item is not None:
                if data:
                    self.push_data(item, self.cdata_key, data)
            else:
                item = data

            should_continue = self.item_callback(self.path, item)
            if not should_continue:
                raise ParsingInterrupted
            # Reset state for the parent context without keeping a reference to
            # the emitted item.
            if self.stack:
                self.item, self.data = self.stack.pop()
            else:
                self.item = None
                self.data = []
            self.path.pop()
            return
        if self.stack:
            data = (None if not self.data
                    else ''.join(self.data))
            item = self.item
            self.item, self.data = self.stack.pop()
            if self.strip_whitespace and data:
                data = data.strip() or None
            if data and self._should_force_cdata(name, data) and item is None:
                item = self.dict_constructor()
            if item is not None:
                if data:
                    self.push_data(item, self.cdata_key, data)
                self.item = self.push_data(self.item, name, item)
            else:
                self.item = self.push_data(self.item, name, data)
        else:
            self.item = None
            self.data = []
        self.path.pop()

    def characters(self, data):
        if len(self.path) < self.item_depth:
            return
        # Expat can split one text node across input chunks or buffer flushes.
        # Separate only text interrupted by an element or a processed comment.
        if self.data and self._separator_pending and self.cdata_separator:
            self.data.append(self.cdata_separator)
        self.data.append(data)
        self._separator_pending = False

    def comments(self, data):
        self._separator_pending = True
        if self.strip_whitespace:
            data = data.strip()
        if len(self.path) < self.item_depth:
            if self.postprocessor is not None:
                self.postprocessor(self.path, self.comment_key, data)
            return
        self.item = self.push_data(self.item, self.comment_key, data)

    def push_data(self, item, key, data):
        if self.postprocessor is not None:
            result = self.postprocessor(self.path, key, data)
            if result is None:
                return item
            key, data = result
        if item is None:
            item = self.dict_constructor()
        if key in item:
            value = item[key]
            if isinstance(value, list):
                value.append(data)
            else:
                item[key] = [value, data]
        else:
            if self._should_force_list(key, data):
                item[key] = [data]
            else:
                item[key] = data
        return item

    def _should_force_list(self, key, value):
        if not self.force_list:
            return False
        if isinstance(self.force_list, bool):
            return self.force_list
        try:
            return key in self.force_list
        except TypeError:
            return self.force_list(self.path[:-1], key, value)

    def _should_force_cdata(self, key, value):
        if not self.force_cdata:
            return False
        if isinstance(self.force_cdata, bool):
            return self.force_cdata
        try:
            return key in self.force_cdata
        except TypeError:
            return self.force_cdata(self.path[:-1], key, value)


def parse(xml_input, encoding=None, expat=expat, process_namespaces=False,
          namespace_separator=':', disable_entities=True, process_comments=False,
          stream=False, resumable=False, **kwargs):
    """Parse the given XML input and convert it into a dictionary.

    `xml_input` can be a string, a bytes object, a file-like object, or an
    iterator of text or byte chunks.

    If `xml_attribs` is `True`, element attributes are put in the dictionary
    among regular child elements, using `@` as a prefix to avoid collisions. If
    set to `False`, they are just ignored.

    Simple example::

        >>> import xmltodict
        >>> doc = xmltodict.parse(\"\"\"
        ... <a prop="x">
        ...   <b>1</b>
        ...   <b>2</b>
        ... </a>
        ... \"\"\")
        >>> doc['a']['@prop']
        'x'
        >>> doc['a']['b']
        ['1', '2']

    If `item_depth` is `0`, the function returns a dictionary for the root
    element (default behavior). Otherwise, it calls `item_callback` every time
    an item at the specified depth is found and returns `None` in the end
    (streaming mode).

    The callback function receives two parameters: the `path` from the document
    root to the item (name-attribs pairs), and the `item` (dict). If the
    callback's return value is false-ish, parsing will be stopped with the
    :class:`ParsingInterrupted` exception.

    Streaming example::

        >>> def handle(path, item):
        ...     print('path:%s item:%s' % (path, item))
        ...     return True
        ...
        >>> xmltodict.parse(\"\"\"
        ... <a prop="x">
        ...   <b>1</b>
        ...   <b>2</b>
        ... </a>\"\"\", item_depth=2, item_callback=handle)
        path:[('a', {'prop': 'x'}), ('b', None)] item:1
        path:[('a', {'prop': 'x'}), ('b', None)] item:2

    Pass ``stream=True`` (or ``resumable=True``) to receive an
    :class:`XMLStream` instead of parsing immediately.  The stream is a
    pull-based iterator whose items are delivered exactly once and can be
    paused, confirmed, checkpointed, and resumed without replaying the input.

    The optional argument `postprocessor` is a function that takes `path`,
    `key` and `value` as positional arguments and returns a new `(key, value)`
    pair where both `key` and `value` may have changed. Usage example::

        >>> def postprocessor(path, key, value):
        ...     try:
        ...         return key + ':int', int(value)
        ...     except (ValueError, TypeError):
        ...         return key, value
        >>> xmltodict.parse('<a><b>1</b><b>2</b><b>x</b></a>',
        ...                 postprocessor=postprocessor)
        {'a': {'b:int': [1, 2], 'b': 'x'}}

    You can pass an alternate version of `expat` (such as `defusedexpat`) by
    using the `expat` parameter. E.g:

        >>> import defusedexpat
        >>> xmltodict.parse('<a>hello</a>', expat=defusedexpat.pyexpat)
        {'a': 'hello'}

    You can use the force_list argument to force lists to be created even
    when there is only a single child of a given level of hierarchy. The
    force_list argument is a tuple of keys. If the key for a given level
    of hierarchy is in the force_list argument, that level of hierarchy
    will have a list as a child (even if there is only one sub-element).
    The index_keys operation takes precedence over this. This is applied
    after any user-supplied postprocessor has already run.

        For example, given this input:
        <servers>
          <server>
            <name>host1</name>
            <os>Linux</os>
            <interfaces>
              <interface>
                <name>em0</name>
                <ip_address>10.0.0.1</ip_address>
              </interface>
            </interfaces>
          </server>
        </servers>

        If called with force_list=('interface',), it will produce
        this dictionary:
        {'servers':
          {'server':
            {'name': 'host1',
             'os': 'Linux'},
             'interfaces':
              {'interface':
                [ {'name': 'em0', 'ip_address': '10.0.0.1' } ] } } }

        `force_list` can also be a callable that receives `path`, `key` and
        `value`. This is helpful in cases where the logic that decides whether
        a list should be forced is more complex.


        If `process_comments` is `True`, comments will be added using `comment_key`
        (default=`'#comment'`) to the tag that contains the comment.

            For example, given this input:
            <a>
              <b>
                <!-- b comment -->
                <c>
                    <!-- c comment -->
                    1
                </c>
                <d>2</d>
              </b>
            </a>

            If called with `process_comments=True`, it will produce
            this dictionary:
            'a': {
                'b': {
                    '#comment': 'b comment',
                    'c': {

                        '#comment': 'c comment',
                        '#text': '1',
                    },
                    'd': '2',
                },
            }
        Comment text is subject to the `strip_whitespace` flag: when it is left
        at the default `True`, comments will have leading and trailing
        whitespace removed. Disable `strip_whitespace` to keep comment
        indentation or padding intact.
    """
    if stream or resumable:
        return XMLStream(
            xml_input, encoding=encoding, expat=expat,
            process_namespaces=process_namespaces,
            namespace_separator=namespace_separator,
            disable_entities=disable_entities,
            process_comments=process_comments,
            **kwargs
        )

    handler = _DictSAXHandler(namespace_separator=namespace_separator,
                              **kwargs)
    if isinstance(xml_input, str):
        encoding = encoding or 'utf-8'
        xml_input = xml_input.encode(encoding)
    if not process_namespaces:
        namespace_separator = None
    parser = expat.ParserCreate(
        encoding,
        namespace_separator
    )
    parser.ordered_attributes = True
    parser.StartNamespaceDeclHandler = handler.startNamespaceDecl
    parser.StartElementHandler = handler.startElement
    parser.EndElementHandler = handler.endElement
    parser.CharacterDataHandler = handler.characters
    if process_comments:
        parser.CommentHandler = handler.comments
    parser.buffer_text = True
    if disable_entities:
        def _forbid_entities(*_args, **_kwargs):
            raise ValueError("entities are disabled")

        parser.EntityDeclHandler = _forbid_entities
    if hasattr(xml_input, 'read'):
        parser.ParseFile(xml_input)
    elif isinstance(xml_input, Iterator):
        for chunk in xml_input:
            parser.Parse(chunk, False)
        parser.Parse(b'', True)
    else:
        parser.Parse(xml_input, True)
    return handler.item


class _StreamHandler(_DictSAXHandler):
    """SAX handler that stops Expat precisely after one complete item."""

    def __init__(self, stream, **kwargs):
        self.stream = stream
        self.open_tags = []
        super().__init__(item_callback=self._collect, **kwargs)

    def _collect(self, path, item):
        tags = self.open_tags[:-1]
        self.stream._record_item(path, item, tags)
        raise _ItemFound

    def startElement(self, full_name, attrs):
        index = self.stream._current_index()
        self.stream._capture_prolog(index)
        super().startElement(full_name, attrs)
        self.open_tags.append(
            self.stream._raw_markup(index, require_complete=True)
        )

    def endElement(self, full_name):
        try:
            super().endElement(full_name)
        finally:
            if self.open_tags:
                self.open_tags.pop()


class XMLStream:
    """Pull-based, resumable XML item stream.

    ``XMLStream`` delivers each item at ``item_depth`` exactly once.  Stopping
    iteration and later calling :meth:`resume` (or rebuilding from
    :meth:`checkpoint`) continues at the item boundary, so already delivered
    evidence is never emitted a second time.

    A delivered item stays *pending* until :meth:`confirm` is called.  Only
    confirmed references appear in :attr:`confirmed_page`; pending manual
    review entries never leak into it.  :meth:`cancel` reports both pending
    records and (optionally) the contiguous range of records not yet delivered.
    """

    def __init__(self, xml_input, *, item_depth=1, item_callback=None,
                 chunk_size=64 * 1024, encoding=None, expat=expat,
                 process_namespaces=False, namespace_separator=':',
                 disable_entities=True, process_comments=False,
                 checkpoint=None, auto_confirm=False, **kwargs):
        if not isinstance(item_depth, int) or item_depth < 1:
            raise ValueError('item_depth must be >= 1 for resumable streams')
        if chunk_size <= 0:
            raise ValueError('chunk_size must be positive')
        if item_callback is not None and not callable(item_callback):
            raise TypeError('item_callback must be callable or None')

        self.item_depth = item_depth
        self.item_callback = item_callback
        self.auto_confirm = bool(auto_confirm)
        self.chunk_size = int(chunk_size)
        self.encoding = encoding
        self.expat = expat
        self.process_namespaces = bool(process_namespaces)
        self.namespace_separator = namespace_separator
        self.disable_entities = bool(disable_entities)
        self.process_comments = bool(process_comments)
        self._handler_options = dict(kwargs)

        self._source = None
        self._owns_source = False
        self._source_iterator = None
        self._seekable = False
        self._closed = False
        self._bytes_read = 0
        self._eof = False
        self._finished = False
        self._cancelled = False
        self._paused = False
        self._error = None

        self._parser = None
        self._handler = None
        self._synthetic_origin = 0
        self._raw_base = 0
        self._raw = bytearray()
        self._found = None

        self._confirmed_ends = array('Q')
        self._confirmed_sparse = {}
        self._pending = {}
        self._rejected = {}
        self._frontier_index = -1

        source_start = self._open_source(xml_input)
        if checkpoint is not None:
            if not isinstance(checkpoint, ParseCheckpoint):
                raise TypeError('checkpoint must be a ParseCheckpoint')
            self._boundary_offset = checkpoint.offset
            self._boundary_index = checkpoint.item_index
            self._prefix = bytes(checkpoint.prefix)
            self._prolog = bytes(checkpoint.prolog)
            self._tail = bytearray(checkpoint.unread)
            self._tail_base = checkpoint.offset
            self._read_end = checkpoint.next_source_offset
            self._prolog_captured = checkpoint.item_index >= 0
            self._frontier_index = checkpoint.confirmed_index
            self._frontier_offset = checkpoint.confirmed_offset
            self._confirmed_ends = array('Q', checkpoint.confirmed_ends)
            self._confirmed_sparse = {
                int(index): int(end)
                for index, end in checkpoint.confirmed_sparse
            }
            if len(self._confirmed_ends) != self._frontier_index + 1:
                raise ValueError('checkpoint confirmed frontier is inconsistent')
            self._pending = {
                record.index: record for record in checkpoint.pending
            }
            for record in self._pending.values():
                record.status = 'pending'
            if self._seekable:
                self._source.seek(self._read_end)
            else:
                current = source_start
                if current != self._read_end:
                    raise ValueError(
                        'non-seekable input is not positioned at checkpoint'
                    )
        else:
            self._boundary_offset = source_start
            self._boundary_index = -1
            self._prefix = b''
            self._prolog = b''
            self._prolog_captured = False
            self._tail = bytearray()
            self._tail_base = source_start
            self._read_end = source_start
            self._frontier_offset = source_start

    # ------------------------------------------------------------------ source

    def _open_source(self, xml_input):
        if isinstance(xml_input, (bytes, bytearray, memoryview)):
            from io import BytesIO
            self._source = BytesIO(bytes(xml_input))
            self._seekable = True
            return self._source.tell()
        if isinstance(xml_input, Path):
            self._source = open(xml_input, 'rb')
            self._owns_source = True
            self._seekable = True
            return self._source.tell()
        if isinstance(xml_input, str):
            stripped = xml_input.lstrip()
            looks_like_xml = stripped.startswith('<') or stripped.startswith('<?xml')
            is_file = False
            if not looks_like_xml:
                try:
                    is_file = Path(xml_input).is_file()
                except (OSError, ValueError):
                    is_file = False
            if is_file:
                self._source = open(xml_input, 'rb')
                self._owns_source = True
                self._seekable = True
                return self._source.tell()
            encoded = xml_input.encode(self.encoding or 'utf-8')
            from io import BytesIO
            self._source = BytesIO(encoded)
            self._seekable = True
            return 0
        if hasattr(xml_input, 'read'):
            self._source = xml_input
            try:
                self._seekable = bool(xml_input.seekable())
            except (AttributeError, OSError):
                self._seekable = False
            try:
                return int(xml_input.tell())
            except (AttributeError, OSError):
                return 0
        if isinstance(xml_input, Iterator):
            self._source_iterator = iter(xml_input)
            self._seekable = False
            return 0
        raise TypeError(
            'xml_input must be XML text/bytes, a path, a file-like object, '
            'or an iterator of chunks'
        )

    def _read_chunk(self):
        if self._eof:
            return None
        if self._source_iterator is not None:
            try:
                data = next(self._source_iterator)
            except StopIteration:
                self._eof = True
                return None
        else:
            data = self._source.read(self.chunk_size)
        if not data:
            self._eof = True
            return None
        if isinstance(data, str):
            data = data.encode(self.encoding or 'utf-8')
        else:
            data = bytes(data)
        self._bytes_read += len(data)
        self._tail.extend(data)
        self._read_end += len(data)
        return data

    @property
    def bytes_read(self):
        """Attachment bytes read by this stream instance."""

        return self._bytes_read

    @property
    def finished(self):
        return self._finished

    @property
    def paused(self):
        return self._paused

    @property
    def cancelled(self):
        return self._cancelled

    @property
    def pending(self):
        """Delivered records still waiting for a confirmation decision."""

        return tuple(self._pending.values())

    @property
    def confirmed_page(self):
        """Confirmed record references, in delivery order."""

        refs = [EvidenceRef(index, f'{index}:{end}', end)
                for index, end in enumerate(self._confirmed_ends)]
        for index in sorted(self._confirmed_sparse):
            if index <= self._frontier_index:
                continue
            end = self._confirmed_sparse[index]
            refs.append(EvidenceRef(index, f'{index}:{end}', end))
        return tuple(refs)

    @property
    def confirmed(self):
        return self.confirmed_page

    @property
    def confirmed_offset(self):
        """Attachment offset of the contiguous confirmed frontier."""

        return self._frontier_offset

    @property
    def confirmed_count(self):
        return len(self._confirmed_ends) + len(self._confirmed_sparse)

    # ----------------------------------------------------------------- parser

    def _current_index(self):
        if self._parser is None:
            return 0
        return int(self._parser.CurrentByteIndex)

    def _raw_markup(self, index, require_complete=True):
        rel = int(index) - self._raw_base
        if rel < 0 or rel >= len(self._raw):
            if require_complete:
                raise RuntimeError('raw markup is outside the retained window')
            return b''
        raw = self._raw
        if raw[rel:rel + 1] != b'<':
            if require_complete:
                raise RuntimeError('parser event does not start at markup')
            return b''
        quote = None
        pos = rel + 1
        while pos < len(raw):
            char = raw[pos]
            if quote is not None:
                if char == quote:
                    quote = None
            elif char == 34 or char == 39:  # " or '
                quote = char
            elif char == 62:  # >
                return bytes(raw[rel:pos + 1])
            pos += 1
        if require_complete:
            raise RuntimeError('markup was truncated from the retained window')
        return b''

    def _trim_raw(self):
        keep = 256 * 1024
        if len(self._raw) <= keep:
            return
        cut = len(self._raw) - keep
        last_open = self._raw.rfind(b'<')
        if last_open >= 0 and self._raw.find(b'>', last_open) < 0:
            cut = min(cut, last_open)
        if cut > 0:
            del self._raw[:cut]
            self._raw_base += cut

    def _capture_prolog(self, index):
        if self._prolog_captured:
            return
        if self._raw_base != 0:
            self._prolog_captured = True
            return
        if index < 0 or index > len(self._raw):
            return
        self._prolog = bytes(self._raw[:index])
        self._prolog_captured = True

    def _open_parser(self):
        self._discard_parser()
        prefix = bytes(self._prefix)
        tail = bytes(self._tail)
        self._synthetic_origin = self._boundary_offset - len(prefix)
        self._raw_base = 0
        self._raw = bytearray(prefix + tail)

        handler = _StreamHandler(
            self,
            item_depth=self.item_depth,
            namespace_separator=self.namespace_separator,
            **self._handler_options
        )
        parser_namespace_separator = (
            self.namespace_separator if self.process_namespaces else None
        )
        parser = self.expat.ParserCreate(self.encoding,
                                        parser_namespace_separator)
        parser.ordered_attributes = True
        parser.StartNamespaceDeclHandler = handler.startNamespaceDecl
        parser.StartElementHandler = handler.startElement
        parser.EndElementHandler = handler.endElement
        parser.CharacterDataHandler = handler.characters
        if self.process_comments:
            parser.CommentHandler = handler.comments
        parser.buffer_text = True
        if self.disable_entities:
            def _forbid_entities(*_args, **_kwargs):
                raise ValueError('entities are disabled')

            parser.EntityDeclHandler = _forbid_entities
        self._parser = parser
        self._handler = handler
        return prefix + tail

    def _discard_parser(self):
        self._parser = None
        self._handler = None
        self._raw = bytearray()
        self._raw_base = 0
        self._found = None

    def _record_item(self, path, item, ancestor_tags):
        if not self._prolog_captured:
            self._capture_prolog(0)
        index = self._current_index()
        end_tag = self._raw_markup(index)
        end_offset = self._synthetic_origin + index + len(end_tag)
        self._found = (
            self._boundary_index + 1,
            list(path),
            item,
            end_offset,
            self._prolog + b''.join(ancestor_tags),
        )

    def _find_next(self):
        if (self.item_depth == 1 and self._boundary_index >= 0
                and self._prefix[len(self._prolog):] == b''):
            self._finished = True
            return None
        self._found = None
        initial = self._open_parser()
        try:
            if initial:
                self._parser.Parse(initial, False)
            while self._found is None and not self._finished:
                chunk = self._read_chunk()
                if chunk is None:
                    self._parser.Parse(b'', True)
                    self._finished = True
                    break
                self._raw.extend(chunk)
                self._parser.Parse(chunk, False)
                if self._found is None:
                    self._trim_raw()
        except _ItemFound:
            pass
        except BaseException as exc:
            self._error = exc
            self._finished = True
            self._discard_parser()
            raise

        found = self._found
        self._discard_parser()
        if found is None:
            self._finished = True
            return None

        index, path, item, end_offset, prefix = found
        old_tail_base = self._tail_base
        cut = end_offset - old_tail_base
        if cut < 0 or cut > len(self._tail):
            raise RuntimeError('item boundary is outside the read buffer')
        self._boundary_offset = end_offset
        self._boundary_index = index
        self._prefix = prefix
        self._tail = bytearray(self._tail[cut:])
        self._tail_base = end_offset
        if (self.item_depth == 1
                and self._prefix[len(self._prolog):] == b''):
            self._finished = True
        return EvidenceRecord(
            index=index,
            record_id=f'{index}:{end_offset}',
            path=path,
            item=item,
            end_offset=end_offset,
        )

    # --------------------------------------------------------------- delivery

    def next_record(self):
        """Return the next pending record, or ``None`` at end of attachment."""

        if self._cancelled:
            return None
        if self._paused:
            raise StreamPaused('stream is paused; call resume() first')
        if self._finished:
            return None
        record = self._find_next()
        if record is None:
            return None

        self._pending[record.index] = record
        if self.item_callback is not None:
            decision = self.item_callback(record.path, record.item)
            if decision is CANCEL:
                self._pending.pop(record.index, None)
                self.cancel(scan=False)
                raise ParsingInterrupted
            if decision is PAUSE or not decision:
                self._paused = True
                return record
            self.confirm(record)
        elif self.auto_confirm:
            self.confirm(record)
        return record

    def __iter__(self):
        return self

    def __next__(self):
        record = self.next_record()
        if record is None:
            raise StopIteration
        return record

    def records(self):
        while True:
            record = self.next_record()
            if record is None:
                return
            yield record

    def items(self):
        for record in self.records():
            yield record.path, record.item

    def values(self):
        for record in self.records():
            yield record.item

    def pause(self):
        """Pause at the current item boundary without losing restart state."""

        self._discard_parser()
        self._paused = True
        return self.checkpoint()

    def resume(self):
        if self._cancelled or self._finished:
            return False
        self._paused = False
        return True

    def checkpoint(self):
        """Return a compact, serializable restart position."""

        return ParseCheckpoint(
            offset=self._boundary_offset,
            item_index=self._boundary_index,
            prefix=bytes(self._prefix),
            unread=bytes(self._tail),
            next_source_offset=self._read_end,
            prolog=bytes(self._prolog),
            confirmed_index=self._frontier_index,
            confirmed_offset=self._frontier_offset,
            confirmed_ends=array('Q', self._confirmed_ends),
            confirmed_sparse=tuple(sorted(self._confirmed_sparse.items())),
            pending=tuple(self._pending.values()),
        )

    def confirm(self, record=None, *, approved=True):
        """Confirm (or reject) a delivered record.

        Confirmation is idempotent: confirming the same record twice registers
        one reference and returns that same reference.
        """

        if record is None:
            if not self._pending:
                raise ValueError('no pending record to confirm')
            record = next(reversed(self._pending.values()))
        index, record_id = self._resolve_record(record)
        if approved:
            existing = None
            if index <= self._frontier_index:
                end = self._confirmed_ends[index]
                existing = EvidenceRef(index, f'{index}:{end}', end)
            elif index in self._confirmed_sparse:
                end = self._confirmed_sparse[index]
                existing = EvidenceRef(index, f'{index}:{end}', end)
            if existing is not None:
                self._pending.pop(index, None)
                return existing
            pending = self._pending.get(index)
            if pending is None:
                raise ValueError('record was not delivered by this stream')
            pending.status = 'confirmed'
            self._pending.pop(index, None)
            self._rejected.pop(index, None)
            end = pending.end_offset
            ref = EvidenceRef(index, pending.record_id, end)
            if index == self._frontier_index + 1:
                self._confirmed_ends.append(end)
                self._frontier_index = index
                self._frontier_offset = end
                while (self._frontier_index + 1
                       in self._confirmed_sparse):
                    next_index = self._frontier_index + 1
                    next_end = self._confirmed_sparse.pop(next_index)
                    self._confirmed_ends.append(next_end)
                    self._frontier_index += 1
                    self._frontier_offset = next_end
            elif index > self._frontier_index + 1:
                self._confirmed_sparse[index] = end
            return ref
        pending = self._pending.pop(index, None)
        if pending is None:
            return None
        pending.status = 'rejected'
        self._rejected[index] = pending
        return pending

    def reject(self, record=None):
        return self.confirm(record, approved=False)

    def confirm_all(self):
        for index in tuple(self._pending):
            pending = self._pending[index]
            self.confirm(pending)
        return self.confirmed_page

    def _resolve_record(self, record):
        if isinstance(record, EvidenceRecord):
            return record.index, record.record_id
        if isinstance(record, EvidenceRef):
            return record.index, record.record_id
        if isinstance(record, int):
            return record, f'index:{record}'
        if isinstance(record, str):
            prefix, sep, suffix = record.partition(':')
            if sep and prefix.isdigit():
                index = int(prefix)
                if (index <= self._frontier_index
                        or index in self._confirmed_sparse
                        or index in self._pending):
                    return index, record
            for index, pending in self._pending.items():
                if pending.record_id == record:
                    return index, record
            for index, end in enumerate(self._confirmed_ends):
                if f'{index}:{end}' == record:
                    return index, record
            for index, end in self._confirmed_sparse.items():
                if f'{index}:{end}' == record:
                    return index, record
            return None, record
        raise TypeError('record must be an index, record, reference, or id')

    def cancel(self, *, scan=True):
        """Stop delivery and report what remains unconfirmed/undelivered."""

        self._cancelled = True
        self._paused = False
        self._discard_parser()
        pending = tuple(self._pending.values())
        confirmed = self.confirmed_page
        undelivered = None
        error = None
        if scan and not self._finished:
            first = self._boundary_index + 1
            last = first - 1
            try:
                while True:
                    record = self._find_next()
                    if record is None:
                        break
                    last = record.index
            except BaseException as exc:
                error = exc
            if last >= first:
                undelivered = range(first, last + 1)
        return CancellationReport(
            confirmed=confirmed,
            pending=pending,
            undelivered_range=undelivered,
            error=error,
        )

    def close(self):
        self._discard_parser()
        if self._owns_source and not self._closed:
            self._source.close()
        self._closed = True

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False


def parse_stream(xml_input, **kwargs):
    """Create an :class:`XMLStream` (alias for the class constructor)."""

    return XMLStream(xml_input, **kwargs)


def iterparse(xml_input, **kwargs):
    """Alias for :func:`parse_stream`, in the spirit of ``lxml.iterparse``."""

    return XMLStream(xml_input, **kwargs)


parse_resumable = parse_stream
stream = parse_stream
open_stream = parse_stream
ResumableParser = XMLStream
ResumableXMLStream = XMLStream
ResumableStream = XMLStream
StreamingParser = XMLStream
Checkpoint = ParseCheckpoint
StreamCheckpoint = ParseCheckpoint


def _convert_value_to_string(value, encoding='utf-8', bytes_errors='replace'):
    """Convert a value to its string representation for XML output.

    Handles boolean values consistently by converting them to lowercase.
    """
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (bytes, bytearray, memoryview)):
        return bytes(value).decode(encoding, errors=bytes_errors)
    return str(value)


def _validate_name(value, kind):
    """Validate an element/attribute name for XML safety.

    Raises ValueError with a specific reason when invalid.

    kind: 'element' or 'attribute' (used in error messages)
    """
    if not isinstance(value, str):
        raise ValueError(f"{kind} name must be a string")
    if value.startswith("?") or value.startswith("!"):
        raise ValueError(f'Invalid {kind} name: cannot start with "?" or "!"')
    if "<" in value or ">" in value:
        raise ValueError(f'Invalid {kind} name: "<" or ">" not allowed')
    if "/" in value:
        raise ValueError(f'Invalid {kind} name: "/" not allowed')
    if '"' in value or "'" in value:
        raise ValueError(f"Invalid {kind} name: quotes not allowed")
    if "=" in value:
        raise ValueError(f'Invalid {kind} name: "=" not allowed')
    if any(ch.isspace() for ch in value):
        raise ValueError(f"Invalid {kind} name: whitespace not allowed")


def _validate_text(value, kind):
    # Avoid the Unicode regex scan on long, printable ASCII values.
    if len(value) >= 256 and str.isascii(value) and str.isprintable(value):
        return value
    if _INVALID_XML_CHARS.search(value):
        raise ValueError(
            f"Invalid {kind} value: characters not allowed in XML"
        )
    return value


def _validate_comment(value):
    if isinstance(value, bytes):
        try:
            value = value.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("Comment text must be valid UTF-8") from exc
    if not isinstance(value, str):
        raise ValueError("Comment text must be a string")
    if "--" in value:
        raise ValueError("Comment text cannot contain '--'")
    if value.endswith("-"):
        raise ValueError("Comment text cannot end with '-'")
    return _validate_text(value, "comment")


def _process_namespace(name, namespaces, ns_sep=':', attribute=False):
    if not isinstance(name, str):
        return name
    if not namespaces:
        return name
    try:
        ns, local_name = name.rsplit(ns_sep, 1)
    except ValueError:
        return name
    if attribute and name.startswith(('xmlns:', 'xml:')) and ns not in namespaces:
        return name
    prefix = namespaces.get(ns)
    return f'{prefix}:{local_name}' if prefix else local_name


def _enter_namespace_scope(key, attrs, declared_prefixes):
    added = set()
    names = [key]
    for name, uri in attrs.items():
        if name.startswith('xmlns:'):
            prefix = name[6:]
            if not uri:
                raise ValueError(f"Empty namespace URI for prefix {prefix!r}")
            if prefix not in declared_prefixes:
                added.add(prefix)
        else:
            names.append(name)
    declared_prefixes.update(added)
    for name in names:
        prefix, colon, _ = name.partition(':')
        if colon and prefix not in declared_prefixes:
            raise ValueError(f"Undeclared namespace prefix {prefix!r} in {name!r}")
    return added


def _emit(key, value, content_handler,
          attr_prefix='@',
          cdata_key='#text',
          depth=0,
          preprocessor=None,
          pretty=False,
          newl='\n',
          indent='\t',
          namespace_separator=':',
          namespaces=None,
          full_document=True,
          expand_iter=None,
          encoding='utf-8',
          bytes_errors='replace',
          comment_key='#comment',
          declared_prefixes=None):
    if isinstance(key, str) and key == comment_key:
        comments_list = value if isinstance(value, list) else [value]
        if isinstance(indent, int):
            indent = " " * indent
        for comment_text in comments_list:
            if comment_text is None:
                continue
            comment_text = _convert_value_to_string(
                comment_text, encoding=encoding, bytes_errors=bytes_errors
            )
            if not comment_text:
                continue
            if pretty:
                content_handler.ignorableWhitespace(depth * indent)
            content_handler.comment(comment_text)
            if pretty:
                content_handler.ignorableWhitespace(newl)
        return

    key = _process_namespace(key, namespaces, namespace_separator)
    if preprocessor is not None:
        result = preprocessor(key, value)
        if result is None:
            return
        key, value = result
    # Minimal validation to avoid breaking out of tag context
    _validate_name(key, "element")
    if not hasattr(value, '__iter__') or isinstance(value, (str, bytes, bytearray, memoryview, Mapping)):
        value = [value]
    for index, v in enumerate(value):
        if full_document and depth == 0 and index > 0:
            raise ValueError('document with multiple roots')
        if v is None:
            v = {}
        elif not isinstance(v, (Mapping, str)):
            if expand_iter and hasattr(v, '__iter__') and not isinstance(v, (bytes, bytearray, memoryview)):
                v = {expand_iter: v}
            else:
                v = _convert_value_to_string(v, encoding=encoding, bytes_errors=bytes_errors)
        if isinstance(v, str):
            v = {cdata_key: v}
        cdata = None
        attrs = {}
        children = []
        for ik, iv in v.items():
            if ik == cdata_key:
                if iv is None:
                    cdata = None
                else:
                    cdata = _convert_value_to_string(iv, encoding=encoding, bytes_errors=bytes_errors)
                continue
            if isinstance(ik, str) and ik.startswith(attr_prefix):
                if ik == attr_prefix + 'xmlns' and isinstance(iv, Mapping):
                    for k, v in iv.items():
                        _validate_name(k, "attribute")
                        attr = 'xmlns{}'.format(f':{k}' if k else '')
                        uri = '' if v is None else _convert_value_to_string(
                            v, encoding=encoding, bytes_errors=bytes_errors
                        )
                        attrs[attr] = _validate_text(uri, "attribute")
                    continue
                if iv is None:
                    iv = ''
                elif not isinstance(iv, str):
                    iv = _convert_value_to_string(iv, encoding=encoding, bytes_errors=bytes_errors)
                attr_name = _process_namespace(ik[len(attr_prefix):], namespaces,
                                               namespace_separator, attribute=True)
                _validate_name(attr_name, "attribute")
                attrs[attr_name] = _validate_text(iv, "attribute")
                continue
            if isinstance(iv, list) and not iv:
                continue # Skip empty lists to avoid creating empty child elements
            children.append((ik, iv))
        if isinstance(indent, int):
            indent = ' ' * indent
        if pretty:
            content_handler.ignorableWhitespace(depth * indent)
        if declared_prefixes is not None:
            added_prefixes = _enter_namespace_scope(key, attrs, declared_prefixes)
        content_handler.startElement(key, AttributesImpl(attrs))
        if pretty and children:
            content_handler.ignorableWhitespace(newl)
        for child_key, child_value in children:
            _emit(child_key, child_value, content_handler,
                  attr_prefix, cdata_key, depth+1, preprocessor,
                  pretty, newl, indent, namespaces=namespaces,
                  namespace_separator=namespace_separator,
                  expand_iter=expand_iter, encoding=encoding,
                  bytes_errors=bytes_errors, comment_key=comment_key,
                  declared_prefixes=declared_prefixes)
        if cdata is not None:
            content_handler.characters(_validate_text(cdata, "text"))
        if pretty and children:
            content_handler.ignorableWhitespace(depth * indent)
        content_handler.endElement(key)
        if declared_prefixes is not None:
            declared_prefixes.difference_update(added_prefixes)
        if pretty and depth:
            content_handler.ignorableWhitespace(newl)


class _XMLGenerator(XMLGenerator):
    def characters(self, content):
        if content:
            self._finish_pending_start_element()
            # Literal CR and CRLF are normalized by XML parsers. A character
            # reference preserves the original text, including CRLF pairs.
            self._write(escape(content, {'\r': '&#13;'}))

    def comment(self, text):
        text = _validate_comment(text)
        self._finish_pending_start_element()
        self._write(f"<!--{text}-->")


def unparse(input_dict, output=None, encoding='utf-8', full_document=True,
            short_empty_elements=False, comment_key='#comment',
            **kwargs):
    """Emit an XML document for the given `input_dict` (reverse of `parse`).

    The resulting XML document is returned as a string, but if `output` (a
    file-like object) is specified, it is written there instead.

    Dictionary keys prefixed with `attr_prefix` (default=`'@'`) are interpreted
    as XML node attributes, whereas keys equal to `cdata_key`
    (default=`'#text'`) are treated as character data.

    Empty lists are omitted entirely: ``{"a": []}`` produces no ``<a>`` element.
    Provide a placeholder entry (for example ``{"a": [""]}``) when an explicit
    empty container element must be emitted.

    The `pretty` parameter (default=`False`) enables pretty-printing. In this
    mode, lines are terminated with `'\n'` and indented with `'\t'`, but this
    can be customized with the `newl` and `indent` parameters.
    The `bytes_errors` parameter controls decoding errors for byte values and
    defaults to `'replace'`.

    """
    bytes_errors = kwargs.pop('bytes_errors', 'replace')
    try:
        codecs.lookup_error(bytes_errors)
    except LookupError as exc:
        raise ValueError(f"Invalid bytes_errors handler: {bytes_errors}") from exc

    must_return = False
    if output is None:
        output = StringIO()
        must_return = True
    content_handler = _XMLGenerator(
        output, encoding, short_empty_elements=bool(short_empty_elements)
    )
    if full_document:
        content_handler.startDocument()
    declared_prefixes = {'xml'} if full_document and kwargs.get('namespaces') else None
    seen_root = False
    for key, value in input_dict.items():
        if key != comment_key and full_document and seen_root:
            raise ValueError("Document must have exactly one root.")
        _emit(
            key,
            value,
            content_handler,
            full_document=full_document,
            encoding=encoding,
            bytes_errors=bytes_errors,
            comment_key=comment_key,
            declared_prefixes=declared_prefixes,
            **kwargs,
        )
        if key != comment_key:
            seen_root = True
    if full_document and not seen_root:
        raise ValueError("Document must have exactly one root.")
    if full_document:
        content_handler.endDocument()
    if must_return:
        return output.getvalue()


if __name__ == '__main__':  # pragma: no cover
    import marshal
    import sys

    stdin = sys.stdin.buffer
    stdout = sys.stdout.buffer

    (item_depth,) = sys.argv[1:]
    item_depth = int(item_depth)

    def handle_item(path, item):
        marshal.dump((path, item), stdout)
        return True

    try:
        root = parse(stdin,
                     item_depth=item_depth,
                     item_callback=handle_item,
                     dict_constructor=dict)
        if item_depth == 0:
            handle_item([], root)
    except KeyboardInterrupt:
        pass
