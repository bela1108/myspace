from __future__ import annotations

import codecs
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple

from ruyaml.error import YAMLError
from ruyaml.docinfo import DocInfo, version as _yaml_version
from ruyaml.events import (
    DocumentEndEvent,
    DocumentStartEvent,
    MappingEndEvent,
    MappingStartEvent,
    SequenceEndEvent,
    SequenceStartEvent,
    StreamEndEvent,
    StreamStartEvent,
)
from ruyaml.nodes import MappingNode, SequenceNode

if False:  # MYPY
    from ruyaml.main import YAML  # NOQA


__all__ = [
    'ItemStreamError',
    'ItemStreamReader',
    'ItemStreamWriter',
    'StreamingItemReader',
    'StreamingItemWriter',
    'YAMLItemReader',
    'YAMLItemWriter',
    'dump_items',
    'dump_stream',
    'iter_load',
    'iter_items',
    'iter_dump',
    'load_items',
    'load_sequence',
    'load_stream',
    'read_items',
    'iter_sequence',
    'stream_items',
    'stream_load',
    'stream_dump',
    'stream_copy',
    'dump_sequence',
    'write_sequence',
    'write_items',
]


class ItemStreamError(YAMLError):
    pass


def _default_yaml() -> Any:
    from ruyaml.main import YAML

    yaml = YAML(typ='rt')
    # A streaming round-trip must not silently turn "value" into value.
    yaml.preserve_quotes = True
    return yaml


def _prepare_yaml(yaml: Any) -> Any:
    if yaml is None:
        return _default_yaml()
    if yaml.preserve_quotes is None:
        yaml.preserve_quotes = True
    return yaml


class _ChunkReader:
    """Turn a file-like object or an iterable of chunks into a text stream.

    ``read()`` deliberately returns at most one supplied chunk.  The YAML
    reader may ask for 4096 bytes, but a producer that hands over one item (or
    one byte) at a time must not be drained before the current item is used.
    Bytes are decoded incrementally so chunk boundaries may fall inside a
    multi-byte UTF-8 character.
    """

    def __init__(self, source: Any) -> None:
        self.exhausted = False
        self._pending = ''
        self._decoder: Any = None
        self._encoding_prefix = b''
        self._encoding_done = False
        self._file = None
        self._owns_file = False
        self._chunks: Optional[Iterator[Any]] = None
        if isinstance(source, (str, bytes)):
            self._chunks = iter((source,))
        elif hasattr(source, 'read'):
            self._file = source
        elif hasattr(source, 'open'):
            self._file = source.open('rb')
            self._owns_file = True
        else:
            self._chunks = iter(source)

    def close(self) -> None:
        if self._owns_file and self._file is not None:
            try:
                self._file.close()
            except OSError:
                pass
        self._owns_file = False

    def _choose_decoder(self, data: bytes, final: bool) -> None:
        if self._encoding_done:
            self._decoder.decode(data, final)
            return
        self._encoding_prefix += data
        if len(self._encoding_prefix) < 4 and not final:
            return
        prefix = self._encoding_prefix
        if prefix.startswith(codecs.BOM_UTF32_LE):
            encoding = 'utf-32-le'
            skip = len(codecs.BOM_UTF32_LE)
        elif prefix.startswith(codecs.BOM_UTF32_BE):
            encoding = 'utf-32-be'
            skip = len(codecs.BOM_UTF32_BE)
        elif prefix.startswith(codecs.BOM_UTF16_LE):
            encoding = 'utf-16-le'
            skip = len(codecs.BOM_UTF16_LE)
        elif prefix.startswith(codecs.BOM_UTF16_BE):
            encoding = 'utf-16-be'
            skip = len(codecs.BOM_UTF16_BE)
        elif prefix.startswith(codecs.BOM_UTF8):
            encoding = 'utf-8'
            skip = len(codecs.BOM_UTF8)
        else:
            encoding = 'utf-8'
            skip = 0
        self._decoder = codecs.getincrementaldecoder(encoding)(errors='strict')
        self._encoding_done = True
        self._encoding_prefix = b''
        self._pending += self._decoder.decode(prefix[skip:], final)

    def _decode(self, data: bytes, final: bool = False) -> str:
        if not self._encoding_done:
            self._choose_decoder(data, final)
            return ''
        return self._decoder.decode(data, final)

    def _next_chunk(self) -> str:
        if self._file is not None:
            data = self._file.read(4096)
            if not data:
                self.exhausted = True
                if not self._encoding_done:
                    self._choose_decoder(b'', True)
                if self._decoder is not None:
                    return self._decoder.decode(b'', True)
                return ''
        else:
            try:
                data = next(self._chunks)  # type: ignore
            except StopIteration:
                self.exhausted = True
                if not self._encoding_done:
                    self._choose_decoder(b'', True)
                if self._decoder is not None:
                    return self._decoder.decode(b'', True)
                return ''
        if isinstance(data, bytes):
            if self._decoder is None and not self._encoding_done:
                self._choose_decoder(data, False)
                return ''
            return self._decode(data)
        if not isinstance(data, str):
            raise TypeError('YAML input chunks must be str or bytes')
        if self._decoder is not None and not self._encoding_done:
            self._choose_decoder(b'', True)
        return data

    def read(self, size: int = 4096) -> str:
        while not self._pending:
            if self.exhausted:
                return ''
            chunk = self._next_chunk()
            self._pending += chunk
        if size is None or size < 0 or size >= len(self._pending):
            data, self._pending = self._pending, ''
            return data
        data, self._pending = self._pending[:size], self._pending[size:]
        return data


def _drain_generators(constructor: Any) -> None:
    while constructor.state_generators:
        generators = constructor.state_generators
        constructor.state_generators = []
        for generator in generators:
            for _dummy in generator:
                pass


def _prune_constructor(constructor: Any, anchors: Dict[Any, Any]) -> None:
    keep = set(anchors.values())
    constructor.constructed_objects = {
        node: value
        for node, value in constructor.constructed_objects.items()
        if node in keep
    }
    constructor.recursive_objects = {}


def _explicit_anchor(node: Any) -> Optional[str]:
    try:
        value = node.anchor.value
    except AttributeError:
        return None
    return value


def _assign_explicit_anchors(serializer: Any, node: Any, seen: Any = None) -> None:
    """Make an explicit anchor visible before a later item aliases it.

    The regular serializer only assigns an anchor when it sees the same node
    twice.  A streaming writer has already emitted the first item before it
    can see the alias, so explicit anchors must be assigned eagerly.
    """
    if seen is None:
        seen = set()
    if node in seen:
        return
    seen.add(node)
    anchor = _explicit_anchor(node)
    if anchor is not None and serializer.anchors.get(node) is None:
        serializer.anchors[node] = anchor
    if isinstance(node, SequenceNode):
        for item in node.value:
            _assign_explicit_anchors(serializer, item, seen)
    elif isinstance(node, MappingNode):
        for key, value in node.value:
            _assign_explicit_anchors(serializer, key, seen)
            _assign_explicit_anchors(serializer, value, seen)


def _prune_representer(representer: Any, serializer: Any) -> None:
    """Keep only objects/nodes that a later item can refer to by alias."""
    keep_ids = set()
    for alias_key, node in list(representer.represented_objects.items()):
        if node is None or _explicit_anchor(node) is None:
            del representer.represented_objects[alias_key]
        else:
            keep_ids.add(alias_key)
    if keep_ids:
        representer.object_keeper = [
            obj for obj in representer.object_keeper if id(obj) in keep_ids
        ]
    else:
        representer.object_keeper = []

    for node in list(serializer.anchors):
        if _explicit_anchor(node) is None:
            del serializer.anchors[node]
    for node in list(serializer.serialized_nodes):
        if _explicit_anchor(node) is None:
            del serializer.serialized_nodes[node]


class ItemStreamReader:
    """Read the items of a YAML sequence one at a time.

    The reader consumes parser events incrementally.  Each item is a normal
    round-trip object (``CommentedMap``/``CommentedSeq``/scalar), so callers
    can edit it and hand it to :class:`ItemStreamWriter`.  Anchors defined in
    earlier items remain visible to aliases in later items.

    ``stream`` may be a text/binary stream or any iterable of ``str``/``bytes``
    chunks.  Chunk boundaries are not significant.  With the default
    ``allow_truncated=True``, an incomplete trailing item is ignored after all
    complete items have been yielded; a document that cannot produce even one
    item still raises ``ItemStreamError``.

    ``key`` (or ``path`` for nested mappings) selects a sequence value in a
    top-level mapping.  Without either, a top-level sequence is used, or the
    first sequence value encountered in a top-level mapping.
    """

    def __init__(
        self,
        stream: Any,
        *,
        yaml: Any = None,
        key: Any = None,
        path: Any = None,
        allow_truncated: bool = True,
    ) -> None:
        self.yaml = _prepare_yaml(yaml)
        self.allow_truncated = allow_truncated
        self.index = 0
        self.finished = False
        self.failed: Optional[BaseException] = None
        self.container_key: Any = None
        self.metadata: Dict[str, Any] = {}
        self._input = stream if isinstance(stream, _ChunkReader) else _ChunkReader(stream)
        self._closed = False
        self._root_node: Any = None
        self._items_started = False
        self._doc_start: Optional[DocumentStartEvent] = None
        self._open((key,), path)

    @classmethod
    def from_path(cls, path: Any, **kwargs: Any) -> 'ItemStreamReader':
        return cls(path, **kwargs)

    def _peek(self) -> Any:
        return self.yaml.parser.peek_event()

    def _get(self) -> Any:
        return self.yaml.parser.get_event()

    def _open(self, key_path: Tuple[Any, ...], path: Any) -> None:
        if path is not None:
            if isinstance(path, (str, int)):
                key_path = (path,)
            else:
                key_path = tuple(path)
        elif len(key_path) == 1 and isinstance(key_path[0], (tuple, list)):
            key_path = tuple(key_path[0])
        explicit_key = bool(key_path) and key_path[0] is not None

        self.yaml.doc_infos.append(
            DocInfo(requested_version=_yaml_version(self.yaml.version))
        )
        constructor, _parser = self.yaml.get_constructor_parser(self._input)
        self._constructor = constructor
        self.yaml.tags = {}
        try:
            start = self._get()
            if not isinstance(start, StreamStartEvent):
                raise ItemStreamError('expected a YAML stream')
            if isinstance(self._peek(), StreamEndEvent):
                self.finished = True
                return
            doc_start = self._get()
            if not isinstance(doc_start, DocumentStartEvent):
                raise ItemStreamError('expected a YAML document')
            self._doc_start = doc_start
            self.metadata.update(
                explicit_start=doc_start.explicit,
                version=doc_start.version,
                tags=doc_start.tags,
            )
            event = self._peek()
            if isinstance(event, SequenceStartEvent):
                self._begin_sequence(self._get())
                return
            if not isinstance(event, MappingStartEvent):
                raise ItemStreamError(
                    'streaming item input needs a sequence or a mapping'
                )
            self._find_sequence(key_path, explicit_key)
        except YAMLError:
            self.close()
            raise

    def _new_mapping_node(self, event: MappingStartEvent) -> MappingNode:
        tag = event.ctag
        if tag is None or str(tag) == '!':
            tag = self.yaml.resolver.resolve(MappingNode, None, event.implicit)
        node = MappingNode(
            tag,
            [],
            event.start_mark,
            None,
            flow_style=event.flow_style,
            comment=event.comment,
            anchor=event.anchor,
        )
        if event.anchor is not None:
            self.yaml.composer.anchors[event.anchor] = node
        return node

    def _find_sequence(self, key_path: Tuple[Any, ...], explicit_key: bool) -> None:
        composer = self.yaml.composer
        constructor = self._constructor
        mapping_event = self._get()
        map_node = self._new_mapping_node(mapping_event)
        depth = 0
        current = map_node
        while True:
            event = self._peek()
            if isinstance(event, MappingEndEvent):
                self._get()
                break
            key_node = composer.compose_node(current, None)
            key = constructor.construct_object(key_node)
            _drain_generators(constructor)
            event = self._peek()
            wanted = not explicit_key or (
                depth < len(key_path) and key == key_path[depth]
            )
            if isinstance(event, MappingStartEvent) and wanted:
                if explicit_key and depth < len(key_path) - 1:
                    current = self._new_mapping_node(self._get())
                    depth += 1
                    continue
                if not explicit_key:
                    # Keep looking for a sequence value, but do not descend
                    # through arbitrary mappings in auto-detection mode.
                    composer.compose_node(current, key)
                    continue
            if isinstance(event, SequenceStartEvent) and wanted:
                if explicit_key and depth != len(key_path) - 1:
                    composer.compose_node(current, key)
                    continue
                self.container_key = key
                self._begin_sequence(self._get())
                return
            composer.compose_node(current, key)
            _prune_constructor(constructor, composer.anchors)
        raise ItemStreamError('no sequence value found in YAML mapping')

    def _begin_sequence(self, event: SequenceStartEvent) -> None:
        tag = event.ctag
        if tag is None or str(tag) == '!':
            tag = self.yaml.resolver.resolve(SequenceNode, None, event.implicit)
        self._root_node = SequenceNode(
            tag,
            [],
            event.start_mark,
            None,
            flow_style=event.flow_style,
            comment=event.comment,
            anchor=event.anchor,
        )
        if event.anchor is not None:
            self.yaml.composer.anchors[event.anchor] = self._root_node
        self.metadata.update(
            flow_style=event.flow_style,
            root_comment=event.comment,
            anchor=event.anchor,
            tag=tag,
        )
        self._items_started = True

    def _finish_document(self) -> None:
        if self.finished:
            return
        try:
            event = self._peek()
            if isinstance(event, SequenceEndEvent):
                self.metadata['end_comment'] = self._get().comment
            if isinstance(self._peek(), DocumentEndEvent):
                event = self._get()
                self.metadata['explicit_end'] = getattr(event, 'explicit', None)
        except YAMLError as exc:
            if not (
                self.allow_truncated and self._input.exhausted and self.index > 0
            ):
                raise
            self.failed = exc
        self.finished = True

    def __iter__(self) -> 'ItemStreamReader':
        return self

    def __next__(self) -> Any:
        if self.finished:
            raise StopIteration
        if not self._items_started:
            raise StopIteration
        try:
            event = self._peek()
            if isinstance(event, SequenceEndEvent):
                self._finish_document()
                raise StopIteration
        except YAMLError as exc:
            if self.allow_truncated and self._input.exhausted and self.index > 0:
                self.failed = exc
                self.finished = True
                raise StopIteration
            self.failed = exc
            self.finished = True
            raise

        try:
            node = self.yaml.composer.compose_node(self._root_node, self.index)
            if self._root_node.anchor is not None:
                self._root_node.value.append(node)
            value = self._constructor.construct_object(node)
            _drain_generators(self._constructor)
            self.index += 1
            _prune_constructor(self._constructor, self.yaml.composer.anchors)
            return value
        except YAMLError as exc:
            if self.allow_truncated and self._input.exhausted and self.index > 0:
                self.failed = exc
                self.finished = True
                raise StopIteration
            self.failed = exc
            self.finished = True
            raise

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self.finished = True
        try:
            self._input.close()
        except AttributeError:
            pass
        try:
            self.yaml.parser.dispose()
        except (AttributeError, YAMLError):
            pass
        for comp in ('reader', 'scanner'):
            try:
                getattr(getattr(self.yaml, '_' + comp), 'reset_' + comp)()
            except AttributeError:
                pass

    def __enter__(self) -> 'ItemStreamReader':
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


class ItemStreamWriter:
    """Write sequence items as they arrive, without buffering the file."""

    def __init__(
        self,
        stream: Any,
        *,
        yaml: Any = None,
        metadata: Optional[Dict[str, Any]] = None,
        header: Any = None,
        end_comment: Any = None,
        flow_style: Optional[bool] = None,
        explicit_start: Optional[bool] = None,
        explicit_end: Optional[bool] = None,
        version: Any = None,
        tags: Any = None,
    ) -> None:
        self.yaml = _prepare_yaml(yaml)
        self._owns_output = False
        if not hasattr(stream, 'write') and hasattr(stream, 'open'):
            stream = stream.open('wb')
            self._owns_output = True
        self.stream = stream
        self.count = 0
        self._closed = False
        self._metadata = metadata if metadata is not None else {}
        meta = dict(self._metadata)
        self._root_comment = header if header is not None else meta.get('root_comment')
        self._root_flow_style = (
            flow_style if flow_style is not None else meta.get('flow_style')
        )
        if self._root_flow_style is None:
            self._root_flow_style = False
        self._explicit_start = (
            explicit_start
            if explicit_start is not None
            else meta.get('explicit_start')
        )
        self._explicit_end = (
            explicit_end if explicit_end is not None else meta.get('explicit_end')
        )
        self._version = version if version is not None else meta.get('version')
        self._tags = tags if tags is not None else meta.get('tags')
        self._end_comment = (
            end_comment if end_comment is not None else meta.get('end_comment')
        )
        self._root_anchor = meta.get('anchor')

        if not hasattr(stream, 'write'):
            raise TypeError('output stream needs a write() method')
        self._serializer, self._representer, self._emitter = (
            self.yaml.get_serializer_representer_emitter(stream, None)
        )
        root_tag = meta.get('tag')
        if root_tag is None:
            root_tag = self.yaml.resolver.resolve(SequenceNode, None, True)
        self._root_node = SequenceNode(
            root_tag,
            [],
            flow_style=self._root_flow_style,
            comment=self._root_comment,
            anchor=self._root_anchor,
        )
        self._serializer.open()
        self._emitter.emit(
            DocumentStartEvent(
                explicit=self._explicit_start,
                version=self._version,
                tags=self._tags,
            )
        )
        implicit = str(self._root_node.ctag) == 'tag:yaml.org,2002:seq'
        self._emitter.emit(
            SequenceStartEvent(
                self._root_anchor,
                self._root_node.ctag,
                implicit,
                flow_style=self._root_flow_style,
                comment=self._root_comment,
            )
        )

    @classmethod
    def from_reader(
        cls, stream: Any, reader: ItemStreamReader, **kwargs: Any
    ) -> 'ItemStreamWriter':
        kwargs.setdefault('yaml', reader.yaml)
        kwargs.setdefault('metadata', reader.metadata)
        return cls(stream, **kwargs)

    def write(self, item: Any) -> None:
        if self._closed:
            raise ItemStreamError('cannot write to a closed item stream')
        representer = self._representer
        representer.alias_key = id(item)
        try:
            node = representer.represent_data(item)
        finally:
            representer.alias_key = None
        if self._root_node.anchor is not None:
            self._root_node.value.append(node)
        self._serializer.anchor_node(node)
        _assign_explicit_anchors(self._serializer, node)
        self._serializer.serialize_node(node, self._root_node, self.count)
        self.count += 1
        self._emitter.flush_stream()
        _prune_representer(representer, self._serializer)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        end_comment = self._end_comment
        if end_comment is None:
            end_comment = self._metadata.get('end_comment')
        explicit_end = self._explicit_end
        if explicit_end is None:
            explicit_end = self._metadata.get('explicit_end')
        self._emitter.emit(SequenceEndEvent(comment=end_comment))
        self._emitter.emit(DocumentEndEvent(explicit=explicit_end))
        self._serializer.close()
        self._emitter.flush_stream()
        if self._owns_output:
            try:
                self.stream.close()
            except OSError:
                pass

    def __enter__(self) -> 'ItemStreamWriter':
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()


def iter_items(stream: Any, **kwargs: Any) -> Iterator[Any]:
    """Yield round-trip sequence items from *stream* in input order."""
    reader = ItemStreamReader(stream, **kwargs)
    try:
        yield from reader
    finally:
        reader.close()


def load_items(stream: Any, **kwargs: Any) -> List[Any]:
    """Read all sequence items into a list (convenience wrapper)."""
    return list(iter_items(stream, **kwargs))


def write_items(items: Iterable[Any], stream: Any, **kwargs: Any) -> int:
    """Write *items* as a YAML sequence, one item at a time."""
    reader = kwargs.pop('reader', None)
    if reader is not None:
        kwargs.setdefault('yaml', reader.yaml)
        kwargs.setdefault('metadata', reader.metadata)
    writer = ItemStreamWriter(stream, **kwargs)
    try:
        for item in items:
            writer.write(item)
    finally:
        writer.close()
    return writer.count


dump_items = write_items
read_items = iter_items
iter_load = iter_items
stream_load = iter_items
load_stream = iter_items
stream_dump = write_items
dump_stream = write_items
iter_dump = write_items


def stream_items(
    source: Any,
    sink: Any,
    *,
    transform: Any = None,
    yaml: Any = None,
    reader: Optional[ItemStreamReader] = None,
    writer: Optional[ItemStreamWriter] = None,
    **kwargs: Any,
) -> int:
    """Read, optionally transform, and write items one by one.

    The next item is not requested until the current item has been handed to
    the writer and flushed.  ``transform`` may edit an item in place and/or
    return a replacement; returning ``None`` keeps the in-place item.
    """
    close_reader = reader is None
    close_writer = writer is None
    if reader is None:
        reader = ItemStreamReader(source, yaml=yaml, **kwargs)
    if writer is None:
        writer = ItemStreamWriter.from_reader(sink, reader, yaml=yaml)
    try:
        for item in reader:
            if transform is not None:
                replacement = transform(item)
                if replacement is not None:
                    item = replacement
            writer.write(item)
    finally:
        if close_writer:
            writer.close()
        if close_reader:
            reader.close()
    return writer.count


# Descriptive aliases; the shorter names above are the recommended API.
stream_copy = stream_items
load_sequence = load_items
iter_sequence = iter_items
dump_sequence = write_items
write_sequence = write_items
StreamingItemReader = ItemStreamReader
StreamingItemWriter = ItemStreamWriter
YAMLItemReader = ItemStreamReader
YAMLItemWriter = ItemStreamWriter
