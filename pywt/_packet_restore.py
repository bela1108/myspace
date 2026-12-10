"""Order-independent restoration of saved one-dimensional wavelet packets.

The module is intentionally small: it normalizes packet identities and keeps
the source time-domain shape attached to every reconstructed tree level.
"""

from itertools import product

import numpy as np

from ._wavelet_packets import (
    BaseNode,
    Node,
    WaveletPacket,
    _normalize_axis,
    get_graycode_order,
)

__all__ = [
    'WaveletPacketRestoreResult',
    'restore_wavelet_packets',
    'reconstruct_wavelet_packets',
    'export_wavelet_packet_bundle',
]


class WaveletPacketRestoreResult:
    """Restored signal plus stable packet and missing-band accounting."""

    def __init__(
        self,
        signal,
        packet,
        *,
        source_shape,
        axis,
        paths,
        band_ids,
        band_index,
        provided,
        missing,
        zero_bands,
        order,
    ):
        self.signal = signal
        self.data = signal
        self.packet = packet
        self.source_shape = tuple(source_shape)
        self.axis = axis
        self.paths = tuple(paths)
        self.band_ids = tuple(band_ids)
        self.band_index = dict(band_index)
        self.provided = tuple(provided)
        self.missing = tuple(missing)
        self.zero_bands = tuple(zero_bands)
        self.order = order

    def __array__(self, dtype=None, copy=None):
        return np.asarray(self.signal, dtype=dtype)

    def __repr__(self):
        return (
            'WaveletPacketRestoreResult(signal_shape='
            f'{self.signal.shape!r}, paths={self.paths!r}, '
            f'missing={self.missing!r}, zero_bands={self.zero_bands!r})'
        )


def _packet_universe(level, order):
    level = int(level)
    if level < 1:
        raise ValueError('packet level must be at least 1')
    if order == 'freq':
        return tuple(get_graycode_order(level))
    if order == 'natural':
        return tuple(''.join(parts) for parts in product(Node.PARTS, repeat=level))
    raise ValueError(f'Invalid order: {order!r}')


def _resolve_band_path(identifier, level, order):
    if isinstance(identifier, np.integer):
        identifier = int(identifier)
    if isinstance(identifier, int):
        if level is None:
            raise ValueError('Numeric band identifiers require a packet level')
        universe = _packet_universe(level, order)
        if not 0 <= identifier < len(universe):
            raise IndexError(
                f'Band identifier {identifier} is out of range for level {level}'
            )
        return universe[identifier]
    if isinstance(identifier, str):
        text = identifier.strip()
        if text.isdigit() and level is not None:
            return _resolve_band_path(int(text), level, order)
        if text and all(part in Node.PARTS for part in text):
            return text
    raise ValueError(f'Invalid wavelet packet path or band id: {identifier!r}')


def _canonical_packet_paths(paths, order='freq'):
    paths = tuple(paths)
    if not paths:
        return ()
    if order == 'natural':
        return tuple(sorted(paths))

    depths = {len(path) for path in paths}
    if len(depths) == 1:
        depth = next(iter(depths))
        rank = {
            path: index for index, path in enumerate(_packet_universe(depth, 'freq'))
        }
        return tuple(sorted(paths, key=lambda path: rank[path]))

    max_depth = max(depths)
    rank = {
        path: index for index, path in enumerate(_packet_universe(max_depth, 'freq'))
    }

    def sort_key(path):
        if len(path) == max_depth:
            return rank[path]
        extension_count = max_depth - len(path)
        block_ranks = [
            rank[path + ''.join(extensions)]
            for extensions in product(Node.PARTS, repeat=extension_count)
        ]
        return min(block_ranks)

    return tuple(sorted(paths, key=lambda path: (sort_key(path), path)))


def _validate_packet_frontier(paths):
    paths = tuple(paths)
    for index, path in enumerate(paths):
        for other in paths[:index]:
            if len(other) < len(path) and path.startswith(other):
                raise ValueError(
                    f'Packet paths overlap: {other!r} is an ancestor of '
                    f'{path!r}. Use either a node or all descendants.'
                )


def _extract_packet_records(packets, level, order):
    records = []

    if isinstance(packets, WaveletPacket):
        for node in packets.get_leaf_nodes(decompose=False):
            if node.data is not None:
                records.append((node.path, np.asarray(node.data), node.path))
        return records

    if isinstance(packets, dict):
        for identifier, value in packets.items():
            path = _resolve_band_path(identifier, level, order)
            records.append((path, value, identifier))
        return records

    if not isinstance(packets, (list, tuple)):
        raise TypeError(
            'packets must be a mapping, a sequence of records, or a WaveletPacket'
        )

    for record in packets:
        if isinstance(record, BaseNode):
            records.append((record.path, np.asarray(record.data), record.path))
        elif isinstance(record, dict):
            identifier = record.get(
                'path',
                record.get(
                    'name',
                    record.get(
                        'band_path',
                        record.get('band_id', record.get('id')),
                    ),
                ),
            )
            value = record.get(
                'coefficients',
                record.get('coeff', record.get('data', record.get('array'))),
            )
            input_id = record.get('band_id', record.get('id', identifier))
            path = _resolve_band_path(identifier, level, order)
            records.append((path, value, input_id))
        elif isinstance(record, (tuple, list)) and len(record) == 2:
            identifier, value = record
            path = _resolve_band_path(identifier, level, order)
            records.append((path, value, identifier))
        else:
            raise TypeError(
                'Packet records must be (path, coefficients) pairs or dictionaries'
            )

    return records


def restore_wavelet_packets(
    packets,
    wavelet=None,
    mode='symmetric',
    *,
    shape=None,
    length=None,
    axis=-1,
    level=None,
    order='freq',
    expected_paths=None,
    return_info=False,
):
    """Restore a time-domain projection from saved wavelet-packet bands.

    The source shape or transformed-axis length is part of the cache contract.
    It lets reconstruction trim every IDWT level to the same boundary
    coordinates used during decomposition. Records may be supplied in any
    order. A missing key or None value is distinct from an explicitly
    supplied all-zero coefficient array.
    """
    raw_packets = packets
    if isinstance(packets, WaveletPacket):
        if shape is None:
            shape = packets.source_shape or packets.data_size
        if axis == -1 and packets.axes is not None:
            axis = packets.axes

    if isinstance(packets, dict) and ('bands' in packets or 'packets' in packets):
        bundle = packets
        raw_packets = bundle.get('bands', bundle.get('packets'))
        wavelet = wavelet or bundle.get('wavelet')
        mode = bundle.get('mode', mode)
        axis = bundle.get('axis', axis)
        shape = shape if shape is not None else bundle.get('shape')
        length = (
            length
            if length is not None
            else bundle.get(
                'length',
                bundle.get('sample_length', bundle.get('source_length')),
            )
        )
        if level is None:
            level = bundle.get('level', bundle.get('depth', bundle.get('maxlevel')))
        order = bundle.get('order', order)
        if expected_paths is None:
            expected_paths = bundle.get('expected_paths', bundle.get('expected_bands'))

    if wavelet is None:
        raise ValueError('wavelet must be provided unless packets is a bundle')
    if order not in ('natural', 'freq'):
        raise ValueError(f'Invalid order: {order!r}')

    records = _extract_packet_records(raw_packets, level, order)
    if not records:
        raise ValueError('At least one wavelet packet is required')

    seen_paths = set()
    for path, _, _ in records:
        if path in seen_paths:
            raise ValueError(f'Duplicate packet path: {path!r}')
        seen_paths.add(path)

    provided_records = [record for record in records if record[1] is not None]
    explicit_missing = [path for path, value, _ in records if value is None]
    provided_paths = [path for path, _, _ in provided_records]
    _validate_packet_frontier(provided_paths)

    if expected_paths is not None:
        expected_paths = [
            _resolve_band_path(identifier, level, order)
            for identifier in expected_paths
        ]
    elif (
        level is not None
        and provided_paths
        and all(len(path) == int(level) for path in provided_paths)
    ):
        expected_paths = list(_packet_universe(level, order))
    else:
        expected_paths = list(dict.fromkeys(provided_paths + explicit_missing))

    provided_set = set(provided_paths)
    missing = [path for path in expected_paths if path not in provided_set]
    missing.extend(path for path in explicit_missing if path not in missing)
    missing = _canonical_packet_paths(missing, order)

    zero_bands = [
        path
        for path, value, _ in provided_records
        if np.count_nonzero(np.asarray(value)) == 0
    ]
    zero_bands = _canonical_packet_paths(zero_bands, order)

    if shape is not None:
        source_shape = tuple(int(size) for size in shape)
        axis_normalized = _normalize_axis(axis, len(source_shape))
    elif length is not None:
        template_shape = np.asarray(provided_records[0][1]).shape
        axis_normalized = _normalize_axis(axis, len(template_shape))
        source_shape = list(template_shape)
        source_shape[axis_normalized] = int(length)
        source_shape = tuple(source_shape)
    else:
        raise ValueError(
            'shape or length is required to recover the original sampling '
            'length from coefficient-only packets'
        )

    max_depth = max(
        [len(record[0]) for record in records]
        + ([int(level)] if level is not None else [0])
    )
    packet = WaveletPacket(
        None,
        wavelet,
        mode=mode,
        maxlevel=max_depth or None,
        axis=axis_normalized,
        source_shape=source_shape,
    )

    for path, value, _ in provided_records:
        packet[path] = value

    signal = packet.reconstruct(update=False)
    if signal.shape != source_shape:
        raise RuntimeError(
            f'Restored shape {signal.shape} does not match source shape {source_shape}'
        )

    canonical_paths = _canonical_packet_paths(provided_paths, order)
    band_index = {}
    if canonical_paths and all(
        len(path) == len(canonical_paths[0]) for path in canonical_paths
    ):
        depth = len(canonical_paths[0])
        universe = _packet_universe(depth, order)
        band_ids = [universe.index(path) for path in canonical_paths]
        band_index = dict(zip(canonical_paths, band_ids))
    else:
        band_ids = list(canonical_paths)
        band_index = {path: path for path in canonical_paths}

    result = WaveletPacketRestoreResult(
        signal,
        packet,
        source_shape=source_shape,
        axis=axis_normalized,
        paths=canonical_paths,
        band_ids=band_ids,
        band_index=band_index,
        provided=canonical_paths,
        missing=missing,
        zero_bands=zero_bands,
        order=order,
    )

    if return_info:
        return result
    return signal


reconstruct_wavelet_packets = restore_wavelet_packets


def export_wavelet_packet_bundle(wp, paths=None, *, order='freq', level=None):
    """Export selected packet nodes and their source boundary metadata."""
    if not isinstance(wp, WaveletPacket):
        raise TypeError('wp must be a WaveletPacket')

    if paths is None:
        if level is None:
            nodes = wp.get_leaf_nodes(decompose=False)
        else:
            nodes = wp.get_level(int(level), order=order, decompose=False)
    else:
        nodes = [wp[path] for path in paths]

    bands = []
    for node in nodes:
        path = node.path
        try:
            band_id = _packet_universe(len(path), order).index(path)
        except ValueError:
            band_id = None
        bands.append(
            {
                'path': path,
                'band_id': band_id,
                'coefficients': np.asarray(node.data),
            }
        )

    wavelet_name = getattr(wp.wavelet, 'name', None) or str(wp.wavelet)
    exported_level = (
        int(level)
        if level is not None
        else max((len(node.path) for node in nodes), default=0)
    )
    return {
        'format': 'pywt.wavelet_packet_bundle/1',
        'wavelet': wavelet_name,
        'mode': wp.mode,
        'axis': wp.axes,
        'shape': None if wp.data_size is None else list(wp.data_size),
        'order': order,
        'level': exported_level or None,
        'bands': bands,
    }
