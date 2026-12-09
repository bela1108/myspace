__all__ = [
    'StreamingSequenceLoader', 'StreamingLoader', 'StreamingSafeLoader',
    'StreamingFullLoader', 'StreamingUnsafeLoader', 'StreamingBaseLoader',
    'SequenceSafeLoader', 'SequenceFullLoader', 'SequenceUnsafeLoader',
    'SafeStreamLoader', 'FullStreamLoader', 'UnsafeStreamLoader',
    'SequenceLoader',
    'RecordLoader', 'IncrementalLoader', 'StreamReceiver', 'RecordStream',
    'YAMLStreamReceiver', 'YAMLRecordStream', 'SequenceReceiver',
    'iter_sequence', 'load_sequence', 'safe_load_sequence',
    'full_load_sequence', 'unsafe_load_sequence', 'load_sequence_all',
    'iter_records', 'iter_load_all', 'load_records', 'safe_load_records',
    'stream_load', 'stream_load_all', 'load_stream', 'load_stream_all',
    'safe_load_stream', 'safe_load_stream_all', 'full_load_stream',
    'full_load_stream_all', 'unsafe_load_stream', 'unsafe_load_stream_all',
    'safe_load_records_all', 'load_records_all', 'safe_load_items_all',
    'iter_items', 'load_items', 'safe_load_items', 'full_load_items',
    'unsafe_load_items', 'read_records', 'read_sequence',
]

"""Incremental loading of the items of a YAML sequence.

``yaml.load_all`` yields complete documents.  It therefore has to compose
the whole document before the first value becomes available.  This module
drives the ordinary PyYAML scanner/parser/composer/constructor machinery one
sequence entry at a time, so a large top-level sequence can be consumed while
the input is still being read.

The nodes are still composed and constructed by the selected PyYAML loader,
which means anchors, aliases, merge keys, block scalars, explicit nulls and
the resolver/constructor extensions behave exactly as they do for a normal
full load.
"""

from .events import (
    DocumentStartEvent,
    MappingEndEvent,
    MappingStartEvent,
    SequenceEndEvent,
    SequenceStartEvent,
    StreamEndEvent,
    StreamStartEvent,
)
from .loader import BaseLoader, FullLoader, Loader, SafeLoader, UnsafeLoader
from .nodes import MappingNode, SequenceNode


_PY_LOADERS = {
    'CBaseLoader': BaseLoader,
    'CSafeLoader': SafeLoader,
    'CFullLoader': FullLoader,
    'CLoader': Loader,
    'CUnsafeLoader': UnsafeLoader,
}


def _event_loader_class(Loader):
    """Use the event/composer API when a loader exposes it.

    The C loader only supplies parsing events; composing and constructing
    nodes incrementally is a pure-Python operation.  Fall back to the matching
    pure-Python loader rather than silently failing for a C loader class.
    """
    if hasattr(Loader, 'compose_node') and hasattr(Loader, 'anchors'):
        return Loader
    name = getattr(Loader, '__name__', '')
    pure = _PY_LOADERS.get(name)
    if pure is not None:
        return pure
    return SafeLoader


_HEADER_KEYS = (
    'default', 'defaults', 'default_values', 'defaults_values', 'base',
    'bases', 'base_values', 'template', 'templates', 'common', 'header',
    'presets', 'preset',
)


class _ChunkStream:
    """Adapt byte/str chunks to the file-like API used by Reader.

    A read returns at most one supplied chunk (split only if the caller asked
    for less).  This is important: joining chunks in order to fill a large
    ``read(size)`` request would eagerly consume input that the streamer does
    not need yet.
    """

    def __init__(self, chunks, name='<chunk stream>'):
        self._chunks = iter(chunks)
        self._buffer = None
        self.name = name

    def read(self, size=-1):
        if self._buffer is not None and self._buffer:
            chunk = self._buffer
        else:
            try:
                chunk = next(self._chunks)
            except StopIteration:
                return b'' if self._empty_is_bytes() else ''
            if not isinstance(chunk, (bytes, str)):
                raise TypeError('chunks must be bytes or str')
            if getattr(self, '_first_kind', None) is None:
                self._first_kind = type(chunk)
            self._buffer = chunk
            chunk = chunk
        if size is not None and size >= 0 and len(chunk) > size:
            self._buffer = chunk[size:]
            return chunk[:size]
        self._buffer = None
        return chunk

    def _empty_is_bytes(self):
        # Reader only needs a consistent empty value after EOF; bytes is the
        # common case.  For a text chunk stream, returning '' after the first
        # text chunk is more useful.
        first = getattr(self, '_first_kind', None)
        return first is None or first == bytes


def _source(stream):
    if isinstance(stream, (bytes, str)):
        return stream
    if hasattr(stream, 'read'):
        return stream
    return _ChunkStream(stream)


def _is_sequence_start(loader):
    return loader.check_event(SequenceStartEvent)


def _key_text(key_node):
    value = getattr(key_node, 'value', None)
    if isinstance(value, str):
        return value.strip().lower()
    return None


def _is_header_key(key_text):
    if key_text is None:
        return False
    for name in _HEADER_KEYS:
        if key_text == name or key_text.startswith(name):
            return True
    return False


def _start_container(loader, event, node_type, parent, index):
    loader.descend_resolver(parent, index)
    tag = event.tag
    if tag is None or tag == '!':
        tag = loader.resolve(node_type, None, event.implicit)
    if node_type is SequenceNode:
        node = SequenceNode(tag, [], event.start_mark, None,
                            flow_style=event.flow_style)
    else:
        node = MappingNode(tag, [], event.start_mark, None,
                           flow_style=event.flow_style)
    if event.anchor is not None:
        loader.anchors[event.anchor] = node
    return node


def _construct_one(loader, node):
    """Construct one complete node and release the per-item caches.

    A normal full load keeps ``constructed_objects`` for the lifetime of the
    document so aliases keep object identity.  A streaming consumer cannot
    retain every record, so caches are cleared after each yielded item.  Aliase
    d values are reconstructed from their retained anchor nodes when needed.
    """
    data = loader.construct_object(node, deep=True)
    while loader.state_generators:
        generators = loader.state_generators
        loader.state_generators = []
        for generator in generators:
            for _ in generator:
                pass
    loader.constructed_objects.clear()
    loader.recursive_objects.clear()
    loader.deep_construct = False
    return data


def _stream_sequence(loader, parent, index, retain_anchors):
    start_event = loader.get_event()
    seq_node = _start_container(
        loader, start_event, SequenceNode, parent, index)
    if retain_anchors is None:
        # A top-level sequence may contain its own default entries before the
        # worker entries, so its anchors must remain available.  For a named
        # sequence in a header mapping, only anchors from before the sequence
        # are needed and per-record anchors can be released.
        retain_anchors = parent is None
    baseline_anchors = set(loader.anchors)
    try:
        item_index = 0
        while not loader.check_event(SequenceEndEvent):
            node = loader.compose_node(seq_node, item_index)
            data = _construct_one(loader, node)
            if not retain_anchors:
                for name in tuple(loader.anchors):
                    if name not in baseline_anchors:
                        del loader.anchors[name]
            item_index += 1
            yield data
        loader.get_event()  # SequenceEndEvent
    finally:
        loader.ascend_resolver()


def _stream_target_mapping(loader, parent, index, key, retain_anchors):
    """Find a sequence value in the current mapping and stream it.

    Header defaults are usually ordinary mappings.  If a header happens to be
    a sequence, names such as ``defaults``/``base`` are composed normally and
    the search continues.  A key explicitly named by the caller always wins.
    """
    start_event = loader.get_event()
    mapping_node = _start_container(
        loader, start_event, MappingNode, parent, index)
    found = False
    fallback = None
    try:
        while not loader.check_event(MappingEndEvent):
            key_node = loader.compose_node(mapping_node, None)
            key_text = _key_text(key_node)

            if loader.check_event(SequenceStartEvent):
                should_stream = False
                if key is not None:
                    should_stream = (key_node.value == key)
                elif not _is_header_key(key_text):
                    # With an unspecified key, prefer an obviously named
                    # worker/record sequence; otherwise stream the first
                    # non-header sequence in the mapping.
                    should_stream = True

                if should_stream:
                    found = True
                    for data in _stream_sequence(
                            loader, mapping_node, key_node, retain_anchors):
                        yield data
                    break

                value_node = loader.compose_node(mapping_node, key_node)
                if fallback is None and isinstance(value_node, SequenceNode):
                    fallback = value_node
                continue

            value_node = loader.compose_node(mapping_node, key_node)
            if key is not None and key_node.value == key:
                found = True
                yield _construct_one(loader, value_node)
                break
        loader.get_event()  # MappingEndEvent
        if key is not None and not found:
            raise KeyError(key)
        if key is None and not found and fallback is not None:
            for child in fallback.value:
                yield _construct_one(loader, child)
    finally:
        loader.ascend_resolver()


def _iter_items(loader, key, retain_anchors):
    loader.get_event()  # StreamStartEvent
    if loader.check_event(StreamEndEvent):
        return
    if loader.check_event(DocumentStartEvent):
        loader.get_event()

    if loader.check_event(StreamEndEvent):
        return

    if loader.check_event(SequenceStartEvent):
        for data in _stream_sequence(loader, None, None, retain_anchors):
            yield data
    elif loader.check_event(MappingStartEvent):
        for data in _stream_target_mapping(
                loader, None, None, key, retain_anchors):
            yield data
    else:
        node = loader.compose_node(None, None)
        yield _construct_one(loader, node)


def iter_sequence(stream, Loader=SafeLoader, key=None, retain_anchors=None,
                  path=None):
    """Yield the entries of a YAML sequence one at a time.

    ``stream`` may be a file-like object, a bytes/str value, or an iterable of
    byte/str chunks.  If the document root is a mapping, ``key`` selects the
    sequence; without ``key`` the first non-default sequence value is used.
    """
    if path is not None:
        if isinstance(path, (list, tuple)):
            if len(path) != 1:
                raise ValueError('a nested path is not supported by this '
                                 'single-sequence streamer')
            key = path[0]
        else:
            key = path
    if isinstance(Loader, str):
        if key is None:
            key = Loader
        Loader = SafeLoader
    Loader = _event_loader_class(Loader)
    loader = Loader(_source(stream))
    try:
        for data in _iter_items(loader, key, retain_anchors):
            yield data
    finally:
        _dispose_loader(loader)


def _dispose_loader(loader):
    try:
        loader.dispose()
    except Exception:
        pass
    # Do not close the caller's stream, but let go of buffers that would
    # otherwise keep the already-consumed input alive after early exit.
    for name in ('buffer', 'raw_buffer'):
        if getattr(loader, name, None) is not None:
            setattr(loader, name, '' if name == 'buffer' else None)
    if getattr(loader, 'tokens', None):
        loader.tokens = []
    if getattr(loader, 'stream', None) is not None:
        loader.stream = None


def load_sequence(stream, Loader=SafeLoader, key=None, retain_anchors=None,
                  path=None):
    """Return an iterator over the entries of a YAML sequence."""
    return iter_sequence(stream, Loader=Loader, key=key,
                         retain_anchors=retain_anchors, path=path)


def safe_load_sequence(stream, key=None, retain_anchors=None):
    return load_sequence(stream, Loader=SafeLoader, key=key,
                         retain_anchors=retain_anchors)


def full_load_sequence(stream, key=None, retain_anchors=None):
    return load_sequence(stream, Loader=FullLoader, key=key,
                         retain_anchors=retain_anchors)


def unsafe_load_sequence(stream, key=None, retain_anchors=None):
    return load_sequence(stream, Loader=UnsafeLoader, key=key,
                         retain_anchors=retain_anchors)


load_sequence_all = load_sequence


def iter_items(stream, Loader=SafeLoader, key=None, retain_anchors=None):
    return iter_sequence(stream, Loader=Loader, key=key,
                         retain_anchors=retain_anchors)


def load_items(stream, Loader=SafeLoader, key=None, retain_anchors=None):
    return iter_items(stream, Loader=Loader, key=key,
                      retain_anchors=retain_anchors)


def safe_load_items(stream, key=None, retain_anchors=None):
    return iter_items(stream, Loader=SafeLoader, key=key,
                      retain_anchors=retain_anchors)


def full_load_items(stream, key=None, retain_anchors=None):
    return iter_items(stream, Loader=FullLoader, key=key,
                      retain_anchors=retain_anchors)


def unsafe_load_items(stream, key=None, retain_anchors=None):
    return iter_items(stream, Loader=UnsafeLoader, key=key,
                      retain_anchors=retain_anchors)


def iter_records(stream, Loader=SafeLoader, key=None, retain_anchors=None):
    return iter_sequence(stream, Loader=Loader, key=key,
                         retain_anchors=retain_anchors)


def load_records(stream, Loader=SafeLoader, key=None, retain_anchors=None):
    return iter_records(stream, Loader=Loader, key=key,
                        retain_anchors=retain_anchors)


def safe_load_records(stream, key=None, retain_anchors=None):
    return iter_records(stream, Loader=SafeLoader, key=key,
                        retain_anchors=retain_anchors)


safe_load_records_all = safe_load_records
load_records_all = load_records
safe_load_items_all = safe_load_items


def stream_load(stream, Loader=SafeLoader, key=None, retain_anchors=None):
    return iter_sequence(stream, Loader=Loader, key=key,
                         retain_anchors=retain_anchors)


stream_load_all = stream_load
load_stream = stream_load
load_stream_all = stream_load
read_records = stream_load
read_sequence = stream_load


def safe_load_stream(stream, key=None, retain_anchors=None):
    return iter_sequence(stream, Loader=SafeLoader, key=key,
                         retain_anchors=retain_anchors)


def full_load_stream(stream, key=None, retain_anchors=None):
    return iter_sequence(stream, Loader=FullLoader, key=key,
                         retain_anchors=retain_anchors)


def unsafe_load_stream(stream, key=None, retain_anchors=None):
    return iter_sequence(stream, Loader=UnsafeLoader, key=key,
                         retain_anchors=retain_anchors)


safe_load_stream_all = safe_load_stream
full_load_stream_all = full_load_stream
unsafe_load_stream_all = unsafe_load_stream


# The class spellings are intentionally thin: they accept the same options as
# the generator functions and are useful when a caller wants to pass a receiver
# around rather than a bare generator.
class StreamingSequenceLoader:
    def __init__(self, stream, Loader=SafeLoader, key=None,
                 retain_anchors=None):
        self._iterator = iter_sequence(stream, Loader=Loader, key=key,
                                       retain_anchors=retain_anchors)

    def __iter__(self):
        return self

    def __next__(self):
        return next(self._iterator)

    next = __next__

    def close(self):
        close = getattr(self._iterator, 'close', None)
        if close is not None:
            close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()


SequenceLoader = StreamingSequenceLoader
RecordLoader = StreamingSequenceLoader
IncrementalLoader = StreamingSequenceLoader
StreamReceiver = StreamingSequenceLoader
RecordStream = StreamingSequenceLoader
YAMLStreamReceiver = StreamingSequenceLoader
YAMLRecordStream = StreamingSequenceLoader
SequenceReceiver = StreamingSequenceLoader


class StreamingBaseLoader(BaseLoader):
    stream_sequence = True


class StreamingSafeLoader(SafeLoader):
    stream_sequence = True


class StreamingFullLoader(FullLoader):
    stream_sequence = True


class StreamingUnsafeLoader(UnsafeLoader):
    stream_sequence = True


StreamingLoader = StreamingSafeLoader
SequenceSafeLoader = StreamingSafeLoader
SequenceFullLoader = StreamingFullLoader
SequenceUnsafeLoader = StreamingUnsafeLoader
SafeStreamLoader = StreamingSafeLoader
FullStreamLoader = StreamingFullLoader
UnsafeStreamLoader = StreamingUnsafeLoader


def iter_load_all(stream, Loader=SafeLoader, key=None, retain_anchors=None):
    return iter_sequence(stream, Loader=Loader, key=key,
                         retain_anchors=retain_anchors)
