'''
Structured locations and field-based streaming authorization.
'''
from ijson import common, utils
from ijson.backends import python as python_backend


class _ListSink(list):
    send = list.append


def _backend():
    try:
        import ijson
        return ijson.get_backend(ijson.backend)
    except AttributeError:
        return python_backend


def as_path(path):
    '''Normalize a location to a tuple of object members and array indices.'''
    if isinstance(path, str):
        return tuple(part for part in path.split('.') if part != '')
    return tuple(path)


def _is_array_part(part):
    return isinstance(part, int) and not isinstance(part, bool)


def _validate_path(path):
    for part in path:
        if isinstance(part, str) or _is_array_part(part):
            continue
        raise TypeError('path parts must be strings or integers: %r' % (part,))
    return path


@utils.coroutine
def structured_parse_basecoro(target):
    '''Add immutable tuple locations to basic parse events.'''
    path = ()
    containers = []
    while True:
        event, value = yield
        if event == 'map_key':
            if containers and containers[-1] == 'map':
                path = path[:-1] + (value,)
                current = path
            else:
                current = path
        elif event == 'start_map':
            current = path
            containers.append('map')
            path = path + (None,)
        elif event == 'end_map':
            path = path[:-1]
            containers.pop()
            current = path
            if containers and containers[-1] == 'array':
                path = path[:-1] + (path[-1] + 1,)
        elif event == 'start_array':
            current = path
            containers.append('array')
            path = path + (0,)
        elif event == 'end_array':
            path = path[:-1]
            containers.pop()
            current = path
            if containers and containers[-1] == 'array':
                path = path[:-1] + (path[-1] + 1,)
        else:
            current = path
            if containers and containers[-1] == 'array':
                path = path[:-1] + (path[-1] + 1,)
        target.send((current, event, value))


def structured_parse(source, buf_size=64 * 1024, **config):
    '''Yield path, event and value tuples with structured locations.'''
    source = common._get_source(source)
    if common.is_async_file(source):
        return structured_parse_async(source, buf_size=buf_size, **config)
    if common.is_file(source):
        events = _backend().basic_parse(source, buf_size=buf_size, **config)
    else:
        events = source
    output = _ListSink()
    coroutine = structured_parse_basecoro(output)
    try:
        for event in events:
            coroutine.send(event)
            while output:
                yield output.pop(0)
    except GeneratorExit:
        coroutine.close()
        raise


def structured_parse_coro(target, **config):
    '''Push interface for structured parse events.'''
    return utils.chain(
        target,
        (structured_parse_basecoro, (), {}),
        (_backend().basic_parse_basecoro, (), config),
    )


async def structured_parse_async(source, buf_size=64 * 1024, **config):
    '''Asynchronous variant of structured_parse.'''
    output = _ListSink()
    coroutine = structured_parse_basecoro(output)
    try:
        async for event in _backend().basic_parse_async(
            source, buf_size=buf_size, **config
        ):
            coroutine.send(event)
            while output:
                yield output.pop(0)
    except GeneratorExit:
        coroutine.close()
        raise


@utils.coroutine
def authorized_events_basecoro(target, allowed_paths):
    '''Forward only events at an allowed location or inside one.'''
    allowed = frozenset(_validate_path(as_path(path)) for path in allowed_paths)
    active_depth = 0
    while True:
        path, event, value = yield
        if active_depth:
            target.send((path, event, value))
            if event in ('start_map', 'start_array'):
                active_depth += 1
            elif event in ('end_map', 'end_array'):
                active_depth -= 1
        elif path in allowed:
            target.send((path, event, value))
            if event in ('start_map', 'start_array'):
                active_depth = 1


def authorized_events(source, allowed_paths, buf_size=64 * 1024, **config):
    '''Yield structured events for explicitly allowed locations.'''
    structured = structured_parse(source, buf_size=buf_size, **config)
    output = _ListSink()
    coroutine = authorized_events_basecoro(output, allowed_paths)
    try:
        for event in structured:
            coroutine.send(event)
            while output:
                yield output.pop(0)
    except GeneratorExit:
        coroutine.close()
        raise


def authorized_events_coro(target, allowed_paths):
    '''Push interface for authorized structured events.'''
    return utils.chain(
        target,
        (authorized_events_basecoro, (allowed_paths,), {}),
        (structured_parse_basecoro, (), {}),
        (_backend().basic_parse_basecoro, (), {}),
    )


async def authorized_events_async(source, allowed_paths, buf_size=64 * 1024, **config):
    '''Asynchronous variant of authorized_events.'''
    output = _ListSink()
    coroutine = authorized_events_basecoro(output, allowed_paths)
    try:
        async for event in structured_parse_async(source, buf_size=buf_size, **config):
            coroutine.send(event)
            while output:
                yield output.pop(0)
    except GeneratorExit:
        coroutine.close()
        raise


class _RecordBuilder:
    def __init__(self, path, map_type):
        self.path = path
        self.map_type = map_type
        self.containers = []
        self.value = None
        self.key = None

    def event(self, event, value):
        if event == 'map_key':
            self.key = value
        elif event == 'start_map':
            mapped = self.map_type()
            self._add(mapped)
            self.containers.append(mapped)
        elif event == 'start_array':
            array = []
            self._add(array)
            self.containers.append(array)
        elif event in ('end_map', 'end_array'):
            self.containers.pop()
        else:
            self._add(value)

    def _add(self, value):
        if not self.containers:
            self.value = value
            return
        container = self.containers[-1]
        if isinstance(container, list):
            container.append(value)
        else:
            container[self.key] = value


def authorized_records(source, allowed_paths, map_type=None, buf_size=64 * 1024, **config):
    '''Yield path and value as each explicitly allowed field completes.'''
    map_type = map_type or dict
    builder = None
    depth = 0
    for path, event, value in authorized_events(
        source, allowed_paths, buf_size=buf_size, **config
    ):
        if builder is None:
            if event in ('start_map', 'start_array'):
                builder = _RecordBuilder(path, map_type)
                depth = 1
                builder.event(event, value)
            elif event not in ('map_key', 'end_map', 'end_array'):
                yield path, value
            continue

        builder.event(event, value)
        if event in ('start_map', 'start_array'):
            depth += 1
        elif event in ('end_map', 'end_array'):
            depth -= 1
            if depth == 0:
                yield builder.path, builder.value
                builder = None


def authorized_values(source, allowed_paths, map_type=None, buf_size=64 * 1024, **config):
    '''Yield values in document order for explicitly allowed locations.'''
    for _path, value in authorized_records(
        source, allowed_paths, map_type=map_type, buf_size=buf_size, **config
    ):
        yield value


async def authorized_records_async(source, allowed_paths, map_type=None,
                                   buf_size=64 * 1024, **config):
    '''Asynchronous variant of authorized_records.'''
    map_type = map_type or dict
    builder = None
    depth = 0
    async for path, event, value in authorized_events_async(
        source, allowed_paths, buf_size=buf_size, **config
    ):
        if builder is None:
            if event in ('start_map', 'start_array'):
                builder = _RecordBuilder(path, map_type)
                depth = 1
                builder.event(event, value)
            elif event not in ('map_key', 'end_map', 'end_array'):
                yield path, value
            continue

        builder.event(event, value)
        if event in ('start_map', 'start_array'):
            depth += 1
        elif event in ('end_map', 'end_array'):
            depth -= 1
            if depth == 0:
                yield builder.path, builder.value
                builder = None


async def authorized_values_async(source, allowed_paths, map_type=None,
                                  buf_size=64 * 1024, **config):
    '''Asynchronous variant of authorized_values.'''
    async for _path, value in authorized_records_async(
        source, allowed_paths, map_type=map_type, buf_size=buf_size, **config
    ):
        yield value
