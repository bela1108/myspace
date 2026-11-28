# Copyright 2026 Ryan Benson
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Attach evidence provenance to timestamp nodes in the Unfurl graph.

A timestamp in a Safe Links URL can come from the wrapper (the data field) or
from the destination itself (a query parameter, path segment, etc.). Those are
different claims. This parser records which one a converted timestamp is, the
source label it came from, and how much the value's timezone can be trusted.
The comparison view in unfurl.provenance uses the same vocabulary.
"""

from unfurl import provenance


evidence_edge = {
    'color': {
        'color': '#6b7280'
    },
    'title': 'Evidence Provenance',
    'label': 'prov'
}

_UTC_BY_FORMAT_TYPES = (
    'timestamp.epoch-',
    'timestamp.datetime-ticks',
    'timestamp.windows-filetime',
    'timestamp.webkit',
    'timestamp.uuid-time',
    'timestamp.postgresql',
    'timestamp.mac-absolute-time',
    'timestamp.fbclid-seconds',
)

_RAW_TIME_TYPES = {
    'datetime-ticks', 'epoch-seconds', 'epoch-centiseconds',
    'epoch-milliseconds', 'epoch-ten-microseconds', 'epoch-microseconds',
    'epoch-nanoseconds', 'windows-filetime', 'webkit',
    'webkit-milliseconds', 'uuid-time', 'mac-absolute-time',
    'mac-absolute-time-nanoseconds', 'postgresql-timestamp',
    'fbclid-seconds', 'epoch-hex-seconds', 'epoch-hex-milliseconds',
}

_RAW_UTC_BY_FORMAT_TYPES = _RAW_TIME_TYPES - {'datetime-ticks'}


def _ancestors(unfurl, node):
    return [node] + unfurl.get_predecessor_chain(node)


def _safe_links_layers(unfurl, node):
    """Safe Links URL ancestors, nearest (deepest) first."""

    return [
        ancestor for ancestor in _ancestors(unfurl, node)
        if ancestor.data_type == 'url'
        and provenance.is_safe_links_url(ancestor.value)
    ]


def _branch_under_wrapper(unfurl, node, wrapper):
    """Which Safe Links parameter branch leads from wrapper to node.

    Returns 'data' for the wrapper's own metadata, 'url' for the destination,
    or None when the graph shape does not say.
    """

    chain = [node] + unfurl.get_predecessor_chain(node)
    try:
        wrapper_index = chain.index(wrapper)
    except ValueError:
        return None

    for candidate in chain[:wrapper_index]:
        if candidate.data_type != 'url.query.pair':
            continue
        key = provenance.normalise_parameter(candidate.key)
        if key == 'data':
            return 'data'
        if key == 'url':
            return 'url'
    return None


def _nearest_raw_time_node(unfurl, node):
    for candidate in _ancestors(unfurl, node):
        if candidate.data_type in _RAW_TIME_TYPES:
            return candidate
        if candidate.data_type == 'timestamp.iso8601' and candidate is not node:
            return candidate
        if candidate.data_type == 'url.query.pair' \
                and provenance.is_time_parameter(candidate.key):
            return candidate
    if node.data_type == 'timestamp.iso8601':
        return node
    return None


def _timezone_for(unfurl, node):
    raw_node = _nearest_raw_time_node(unfurl, node)
    if raw_node and raw_node.data_type == 'url.query.pair':
        decoded = provenance.decode_time_value(
            raw_node.value, parameter=raw_node.key)
        if decoded:
            return decoded

    if raw_node and raw_node.data_type == 'timestamp.iso8601':
        decoded = provenance.decode_iso8601(raw_node.value)
        if decoded:
            return decoded

    if raw_node and raw_node.data_type == 'datetime-ticks':
        return {
            'timezone': '+00:00',
            'timezone_basis': provenance.TZ_UTC_BY_FORMAT,
            'timezone_confidence': provenance.CONFIDENCE_HIGH,
            'timezone_confidence_label': 'UTC by format (high confidence)',
        }

    if raw_node and raw_node.data_type in _RAW_UTC_BY_FORMAT_TYPES:
        return {
            'timezone': '+00:00',
            'timezone_basis': provenance.TZ_UTC_BY_FORMAT,
            'timezone_confidence': provenance.CONFIDENCE_HIGH,
            'timezone_confidence_label': 'UTC by format (high confidence)',
        }

    # Epoch-style formats are absolute instants expressed in UTC. The value's
    # zone is known even when its role (scan, rewrite, click) is not.
    if any(node.data_type.startswith(prefix) for prefix in _UTC_BY_FORMAT_TYPES):
        return {
            'timezone': '+00:00',
            'timezone_basis': provenance.TZ_UTC_BY_FORMAT,
            'timezone_confidence': provenance.CONFIDENCE_HIGH,
            'timezone_confidence_label': 'UTC by format (high confidence)',
        }

    # A converted display value that ends in an explicit offset came from an
    # ISO-style source, even if the raw node is no longer present.
    if isinstance(node.value, str):
        decoded = provenance.decode_iso8601(node.value.replace(' ', 'T', 1))
        if decoded:
            return decoded

    return {
        'timezone': None,
        'timezone_basis': provenance.TZ_UNKNOWN,
        'timezone_confidence': provenance.CONFIDENCE_UNKNOWN,
        'timezone_confidence_label': 'unknown (no zone evidence)',
    }


def _role_for(unfurl, node):
    wrappers = _safe_links_layers(unfurl, node)
    if not wrappers:
        return provenance.ROLE_TARGET, 0

    nearest = wrappers[0]
    branch = _branch_under_wrapper(unfurl, node, nearest)
    if branch == 'url':
        return provenance.ROLE_TARGET, 0
    return provenance.ROLE_WRAPPER, len(wrappers)


def run(unfurl, node):
    if not (node.data_type.startswith('timestamp.')
            or node.data_type in _RAW_TIME_TYPES):
        return
    if node.provenance:
        return

    role, layer = _role_for(unfurl, node)
    zone = _timezone_for(unfurl, node)
    source = getattr(unfurl, 'observation_source', 'input-1')
    observation_id = getattr(unfurl, 'observation_id', 'obs-1')
    raw_node = _nearest_raw_time_node(unfurl, node)
    raw_value = raw_node.value if raw_node else node.value

    # Safe Links field 7 warrants a second caveat: the zone is certain, but the
    # field's meaning is not. It is a wrapper-layer time, not a click time.
    field7 = False
    if raw_node is not None:
        for ancestor in unfurl.get_predecessor_chain(raw_node):
            if ancestor.data_type == 'url.query.pair':
                if provenance.normalise_parameter(ancestor.key) == 'data' \
                        and layer:
                    field7 = True
                break

    if role == provenance.ROLE_WRAPPER:
        role_text = f'wrapper layer {layer}'
        meaning = ('This is Wrapper-layer time, not the target time. '
                   'Click time is still unknown; the wrapper does not record it.')
    else:
        role_text = 'target (the destination URL itself)'
        meaning = ('This time is carried by the target URL. A target timestamp '
                   'is not evidence of when the link was clicked.')

    note = (
        f'Provenance: {role_text} time from observation {observation_id} '
        f'(source: {source}). {meaning} '
        f'Timezone confidence: {zone["timezone_confidence_label"]}.')
    if field7:
        note += (' Safe Links field 7 is commonly treated as a rewrite/scan '
                 'time, but Microsoft does not document its exact meaning.')

    node.provenance = {
        'observation_id': observation_id,
        'source': source,
        'role': role,
        'kind': ('wrapper-time' if role == provenance.ROLE_WRAPPER else 'target-time'),
        'layer': layer,
        'raw': raw_value,
        'value': node.value,
        'timezone': zone['timezone'],
        'timezone_basis': zone['timezone_basis'],
        'timezone_confidence': zone['timezone_confidence'],
        'timezone_confidence_label': zone['timezone_confidence_label'],
        'click_time': None,
        'click_time_status': 'unknown',
        'click_time_label': 'unknown (not recorded in this observation)',
    }
    unfurl.add_hover_note(node, note)
