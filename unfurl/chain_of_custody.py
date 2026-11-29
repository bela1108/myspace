"""Reconcile a new Unfurl graph with the evidence that was already signed for."""


PENDING_REVIEW = 'pending_review'
RETAINED = 'retained'
MISSING_DERIVATION = 'missing_derivation'
REVOKED_CONFIRMATION = 'revoked_confirmation'

MANUAL_SOURCE = 'manual'
PARSER_SOURCE = 'parser'
OBSERVED_SOURCE = 'observed'


def _as_dict(item):
    if item is None:
        return {}
    if isinstance(item, dict):
        return dict(item)
    if hasattr(item, 'to_dict'):
        return item.to_dict()
    return {}


def _node_id(node):
    for key in ('node_id', 'id'):
        value = node.get(key)
        if value is not None:
            return value
    return None


def _node_key(node):
    node_id = _node_id(node)
    return node_id if node_id is not None else _identity(node)


def _first_present(node, keys, default=None):
    for key in keys:
        value = node.get(key)
        if value is not None:
            return value
    return default


def _identity(node):
    return (
        _first_present(node, ('data_type', 'dataType', 'type'), ''),
        _first_present(node, ('key', 'name'), None),
        _first_present(node, ('value', 'raw_value', 'fullName'), None),
        _first_present(node, ('label',), None),
    )


def _reference(node):
    node_id = _node_id(node)
    return {
        'id': node_id,
        'node_id': node_id,
        'data_type': _first_present(node, ('data_type', 'dataType', 'type')),
        'key': node.get('key'),
        'value': _first_present(node, ('value', 'raw_value', 'fullName')),
        'label': node.get('label'),
        'identity': _identity(node),
    }


def _coerce_graph(graph):
    if graph is None:
        nodes, edges = [], []
    elif isinstance(graph, dict):
        nodes = graph.get('nodes', [])
        edges = graph.get('edges', graph.get('links', []))
    elif hasattr(graph, 'nodes') and hasattr(graph, 'graph'):
        nodes = list(graph.nodes.values())
        edges = list(graph.graph.edges())
    elif isinstance(graph, (list, tuple)):
        nodes, edges = graph, []
    else:
        nodes, edges = [], []

    normalized_nodes = [_as_dict(node) for node in nodes]
    normalized_edges = []
    for edge in edges:
        if isinstance(edge, dict):
            normalized_edges.append(_as_dict(edge))
        elif isinstance(edge, (list, tuple)) and len(edge) >= 2:
            normalized_edges.append({
                'from': _node_id(_as_dict(edge[0])),
                'to': _node_id(_as_dict(edge[1])),
                'incoming_edge_config': _as_dict(edge[1]).get('incoming_edge_config'),
            })
    return normalized_nodes, normalized_edges


def _edge_parents(edges):
    parents = {}
    for edge in edges:
        parent = edge.get(
            'from', edge.get('source', edge.get('parent_id', edge.get('parent'))))
        child = edge.get(
            'to', edge.get('target', edge.get('child_id', edge.get('child'))))
        if parent is None or child is None:
            continue
        parents.setdefault(child, []).append({
            'node_id': parent,
            'edge': edge,
        })
    return parents


def _is_truthy(value):
    if isinstance(value, str):
        return value.strip().lower() in ('1', 'true', 'yes', 'on')
    return bool(value)


def _is_manual(node):
    explicit = node.get('manual')
    if explicit is not None:
        return _is_truthy(explicit)

    source = str(node.get('source_type', node.get('origin_type', ''))).lower()
    if source in (MANUAL_SOURCE, 'human', 'analyst'):
        return True
    if source in (PARSER_SOURCE, 'plugin', 'derived', 'parsed'):
        return False

    origin = str(node.get('origin', node.get('provenance', ''))).lower()
    return 'manual' in origin or 'human' in origin or 'analyst' in origin


def _is_derived(node, parents):
    return bool(parents.get(_node_key(node))) and not _is_manual(node)


def _edge_source(edge):
    config = edge.get('incoming_edge_config') or {}
    title = edge.get('title', config.get('title'))
    label = edge.get('label', config.get('label'))
    return {
        'type': PARSER_SOURCE,
        'plugin': edge.get('parser', edge.get(
            'plugin', config.get('parser', config.get('plugin', title)))),
        'edge_title': title,
        'edge_label': label,
    }


def _node_sources(node, node_map, parents_by_child, visited=None):
    node_key = _node_key(node)
    node_id = _node_id(node)
    incoming = parents_by_child.get(node_key, [])
    if not incoming or _is_manual(node):
        source_type = MANUAL_SOURCE if _is_manual(node) else OBSERVED_SOURCE
        return [{
            'type': source_type,
            'node_id': node_id,
            'path': [_reference(node)],
            'edge': None,
        }]

    if visited is None:
        visited = set()
    if node_key in visited:
        return []
    visited = visited | {node_key}

    sources = []
    for incoming_edge in incoming:
        parent = node_map.get(incoming_edge['node_id'])
        if parent is None:
            continue
        parent_sources = _node_sources(parent, node_map, parents_by_child, visited)
        edge = incoming_edge['edge']
        if not parent_sources:
            sources.append({
                'type': MANUAL_SOURCE if _is_manual(node) else PARSER_SOURCE,
                'node_id': node_id,
                'path': [_reference(parent), _reference(node)],
                'edge': edge,
            })
            continue
        for parent_source in parent_sources:
            source = _edge_source(edge)
            if _is_manual(node):
                source['type'] = MANUAL_SOURCE
            source['node_id'] = node_id
            source['path'] = parent_source['path'] + [_reference(node)]
            source['edge'] = edge
            sources.append(source)
    return sources


def _attestation_key(attestation):
    if not isinstance(attestation, dict):
        return attestation
    node_id = attestation.get('node_id', attestation.get('id'))
    if node_id is not None:
        return ('id', node_id)
    return ('identity', (
        attestation.get(
            'data_type', attestation.get('dataType', attestation.get('type', ''))),
        attestation.get('key', attestation.get('name')),
        attestation.get(
            'value', attestation.get('raw_value', attestation.get('fullName'))),
        attestation.get('label'),
    ))


def _attestation_matches(attestation, node):
    key = _attestation_key(attestation)
    if not isinstance(key, tuple):
        return key == _node_id(node)
    if key[0] == 'id':
        return key[1] == _node_id(node)
    return key[1] == _identity(node)


def _approval_keys(approvals):
    keys = set()
    for approval in approvals or []:
        if isinstance(approval, dict):
            keys.add(_attestation_key(approval))
        else:
            keys.add(approval)
    return keys


def _is_approved(node, approvals):
    node_keys = {('identity', _identity(node))}
    if _node_id(node) is not None:
        node_keys.add(('id', _node_id(node)))
    return bool(node_keys & _approval_keys(approvals))


def reconcile_graph(current_graph, previous_graph, attestations=None, approvals=None):
    """Return custody decisions and the actual sources behind each review item."""

    previous_nodes, previous_edges = _coerce_graph(previous_graph)
    current_nodes, current_edges = _coerce_graph(current_graph)

    previous_map = {_node_key(node): node for node in previous_nodes}
    current_map = {_node_key(node): node for node in current_nodes}
    previous_identities = {_identity(node) for node in previous_nodes}
    current_parents = _edge_parents(current_edges)
    previous_parents = _edge_parents(previous_edges)

    attestations = list(attestations or [])
    retained = []
    pending_review = []
    missing_derivations = []
    revoked_confirmations = []

    def attested(node):
        return any(
            _attestation_matches(attestation, node) for attestation in attestations)

    for node in current_nodes:
        sources = _node_sources(node, current_map, current_parents)
        result = {
            'node': _reference(node),
            'review_status': RETAINED,
            'status': RETAINED,
            'sources': sources,
        }
        retained.append(result)

        was_already_observed = (
            _node_id(node) in previous_map or _identity(node) in previous_identities)
        if (_is_derived(node, current_parents) and not was_already_observed
                and not attested(node) and not _is_approved(node, approvals)):
            result['review_status'] = PENDING_REVIEW
            result['status'] = PENDING_REVIEW
            pending_review.append(result)

    for attestation in attestations:
        if not isinstance(attestation, dict):
            continue
        matched = next(
            (node for node in current_nodes
             if _attestation_matches(attestation, node)), None)
        if matched is not None:
            continue

        result = {
            'attestation': dict(attestation),
            'review_status': REVOKED_CONFIRMATION,
            'status': REVOKED_CONFIRMATION,
        }
        revoked_confirmations.append(result)

        previous_match = None
        attestation_id = attestation.get('node_id', attestation.get('id'))
        if attestation_id is not None:
            previous_match = previous_map.get(attestation_id)
        if previous_match is None:
            identity = attestation.get('identity')
            if identity is not None:
                identity = tuple(identity)
                previous_match = next(
                    (node for node in previous_nodes if _identity(node) == identity),
                    None)
        if previous_match is None:
            previous_match = next(
                (node for node in previous_nodes
                 if _identity(node) == _identity(attestation)),
                None)

        if previous_match is not None and _is_derived(previous_match, previous_parents):
            missing_derivations.append({
                'node': _reference(previous_match),
                'attestation': dict(attestation),
                'review_status': MISSING_DERIVATION,
                'status': MISSING_DERIVATION,
            })

    return {
        'statuses': retained + revoked_confirmations,
        'retained': retained,
        'review_items': pending_review,
        'pending_review': pending_review,
        'pending': pending_review,
        'missing_derivations': missing_derivations,
        'missing': missing_derivations,
        'revoked_confirmations': revoked_confirmations,
        'revoked': revoked_confirmations,
    }


checkin_graph = reconcile_graph
check_in_graph = reconcile_graph
reconcile_unfurl_graph = reconcile_graph
