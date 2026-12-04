"""Optional source receipts for YAML anchor/merge construction.

This module is opt-in.  The regular loaders (``SafeLoader``, ``safe_load``
and friends) are unchanged, so every previously valid configuration still
loads exactly as before.  ``ProvenanceSafeLoader`` produces the same Python
values as ``SafeLoader`` but additionally records, for every final field,
where the value was physically defined, through which anchor / merge chain it
was inherited, and which earlier definitions it overrode.

Tracked types
-------------
Only the safe, plain-data YAML types carry field-level receipts:

* mappings (``tag:yaml.org,2002:map``) -> ``dict``
* sequences (``tag:yaml.org,2002:seq``) -> ``list``
* scalar leaves -> ``str``, ``int``, ``float``, ``bool``, ``None``,
  ``datetime.date``/``datetime.datetime`` and ``bytes`` (binary)

The merge-specific ``!!set``, ``!!omap`` and ``!!pairs`` tags are located as
nodes but do not expose their internal elements as field-level receipts, and
custom / Python-specific tags are out of scope.  Everything is kept in memory;
nothing is written to disk.
"""

__all__ = [
    'Location',
    'FieldSource',
    'FieldProvenance',
    'Provenance',
    'ProvenanceSafeLoader',
    'safe_load_with_provenance',
    'safe_load_all_with_provenance',
    'DEFAULT_APPROVAL_KEY',
]

from .constructor import SafeConstructor
from .nodes import MappingNode, ScalarNode, SequenceNode
from .reader import Reader
from .parser import Parser
from .scanner import Scanner
from .composer import Composer
from .resolver import Resolver

DEFAULT_APPROVAL_KEY = 'x-approval'
MERGE_TAG = 'tag:yaml.org,2002:merge'


class Location:
    """A pointer back to a physical spot inside one input stream."""

    __slots__ = ('source', 'line', 'column', 'index')

    def __init__(self, mark, source):
        self.source = source
        self.line = mark.line + 1 if mark is not None else None
        self.column = mark.column + 1 if mark is not None else None
        self.index = mark.index if mark is not None else None

    def __repr__(self):
        return 'Location(source=%r, line=%r, column=%r)' % (
            self.source, self.line, self.column)

    def as_dict(self):
        return {
            'source': self.source,
            'line': self.line,
            'column': self.column,
            'index': self.index,
        }


class FieldSource:
    """A single definition that contributed (or tried to contribute) a field.

    ``inherited`` is ``False`` when the value is written directly on the
    mapping that owns the field and ``True`` when it arrived through a ``<<``
    merge.  ``via`` lists the merge path as anchor names, oldest enclosing
    merge first, so nested re-merges stay explainable.
    """

    __slots__ = (
        'location', 'anchor', 'inherited', 'via', 'approval_id', 'approval',
    )

    def __init__(self, location, anchor=None, inherited=False, via=None,
            approval_id=None, approval=None):
        self.location = location
        self.anchor = anchor
        self.inherited = inherited
        self.via = list(via) if via else []
        self.approval_id = approval_id
        self.approval = approval

    def __repr__(self):
        kind = 'inherited' if self.inherited else 'local'
        return 'FieldSource(%s, anchor=%r, via=%r, approval=%r)' % (
            kind, self.anchor, self.via, self.approval_id)

    def as_dict(self):
        return {
            'location': self.location.as_dict(),
            'anchor': self.anchor,
            'inherited': self.inherited,
            'via': list(self.via),
            'approval_id': self.approval_id,
            'approval': self.approval,
        }


class FieldProvenance:
    """Full receipt for one final field."""

    __slots__ = ('path', 'value', 'source', 'history')

    def __init__(self, path, value, source, history):
        self.path = tuple(path)
        self.value = value
        self.source = source
        self.history = list(history)

    @property
    def overridden(self):
        """Whether an earlier definition lost to the winning one."""
        return len(self.history) > 1

    def __repr__(self):
        return 'FieldProvenance(path=%r, approval=%r, overridden=%r)' % (
            list(self.path), self.source.approval_id, self.overridden)

    def as_dict(self):
        return {
            'path': list(self.path),
            'value': self.value,
            'source': self.source.as_dict(),
            'history': [entry.as_dict() for entry in self.history],
            'overridden': self.overridden,
        }


class Provenance:
    """Receipt store returned alongside the constructed document."""

    def __init__(self, source_name, fields, containers):
        self.source_name = source_name
        self._fields = fields
        self._containers = containers

    def field(self, *path):
        """Return the ``FieldProvenance`` for a keyed path (or ``None``)."""
        return self._fields.get(tuple(path))

    def fields(self):
        """All recorded leaf receipts, sorted by path."""
        return [self._fields[key] for key in sorted(self._fields, key=_path_key)]

    def approval_for(self, *path):
        """Convenience accessor for reviewers checking a permission grant."""
        receipt = self.field(*path)
        if receipt is None:
            return None
        return receipt.source.approval_id

    def to_dict(self):
        return {
            'source_name': self.source_name,
            'fields': [receipt.as_dict() for receipt in self.fields()],
        }


def _path_key(path):
    return tuple(('' if part is None else str(part)) for part in path)


class _ProvenanceConstructor(SafeConstructor):
    """SafeConstructor that remembers the node behind each built object."""

    def __init__(self):
        super().__init__()
        self.node_objects = {}
        self.merge_plans = {}

    def construct_object(self, node, deep=False):
        data = super().construct_object(node, deep=deep)
        self.node_objects[id(node)] = data
        return data

    def flatten_mapping(self, node):
        if isinstance(node, MappingNode) and id(node) not in self.merge_plans:
            self.merge_plans[id(node)] = self._collect_merge_plan(node)
        super().flatten_mapping(node)

    def _collect_merge_plan(self, node):
        """Capture merge structure before the base class mutates the node."""
        merges = []
        direct = []
        for key_node, value_node in node.value:
            if isinstance(key_node, ScalarNode) \
                    and key_node.tag == MERGE_TAG:
                if isinstance(value_node, SequenceNode):
                    targets = [
                        child for child in value_node.value
                        if isinstance(child, MappingNode)
                    ]
                elif isinstance(value_node, MappingNode):
                    targets = [value_node]
                else:
                    targets = []
                merges.append(targets)
            else:
                direct.append((key_node, value_node))
        return {'merges': merges, 'direct': direct}


class ProvenanceSafeLoader(Reader, Scanner, Parser, Composer,
        _ProvenanceConstructor, Resolver):
    """``SafeLoader`` subclass yielding plain data plus an in-memory receipt."""

    def __init__(self, stream, source_name=None, declarations=None,
            approval_key=DEFAULT_APPROVAL_KEY):
        # Same explicit mixin wiring as the stock SafeLoader; the provenance
        # constructor sits in place of SafeConstructor in the MRO.
        Reader.__init__(self, stream)
        Scanner.__init__(self)
        Parser.__init__(self)
        Composer.__init__(self)
        _ProvenanceConstructor.__init__(self)
        Resolver.__init__(self)
        self.provenance_source_name = source_name \
            or getattr(self, 'name', None) or '<stream>'
        self.provenance_declarations = dict(declarations or {})
        self.provenance_approval_key = approval_key
        self._provenance_anchors = {}
        self._provenance_document_states = []

    def construct_document(self, node):
        data = super().construct_document(node)
        # Freeze per-document bookkeeping before the next document can reuse
        # node ids. Anchors are captured incrementally during composition.
        self._provenance_document_states.append({
            'root': node,
            'data': data,
            'node_objects': dict(self.node_objects),
            'merge_plans': dict(self.merge_plans),
            'anchors': dict(self._provenance_anchors),
        })
        self.node_objects = {}
        self.merge_plans = {}
        self._provenance_anchors = {}
        return data

    def compose_node(self, parent, index):
        node = super().compose_node(parent, index)
        for anchor, anchored in self.anchors.items():
            self._provenance_anchors.setdefault(anchor, anchored)
        return node

    def get_provenance(self):
        if not self._provenance_document_states:
            return Provenance(self.provenance_source_name, {}, {})
        state = self._provenance_document_states[-1]
        root = state['root']
        data = state['data']
        builder = _ProvenanceBuilder(self, state)
        builder.walk(root, data, (), [])
        return Provenance(self.provenance_source_name, builder.fields,
            builder.containers)


class _ProvenanceBuilder:
    """Replays merge resolution on the (already flattened) representation tree.

    Resolution mirrors ``SafeConstructor.flatten_mapping``: merged entries come
    first and lose to local entries; inside a merge sequence the first mapping
    wins a given key; repeated local keys keep the last written value.
    """

    def __init__(self, loader, state=None):
        self.loader = loader
        self.fields = {}
        self.containers = {}
        self.state = state
        anchors = state['anchors'] if state is not None \
            else loader._provenance_anchors
        self.anchor_by_id = {
            id(node): anchor
            for anchor, node in anchors.items()
        }

    def walk(self, node, data, path, via_chain, inherited_context=False):
        if isinstance(node, MappingNode):
            self._walk_mapping(node, data, path, via_chain,
                inherited_context)
        elif isinstance(node, SequenceNode):
            self._walk_sequence(node, data, path, via_chain,
                inherited_context)
        elif isinstance(node, ScalarNode):
            self._record_scalar(node, data, path, via_chain,
                inherited_context)

    def _walk_mapping(self, node, data, path, via_chain,
            inherited_context=False):
        if isinstance(data, dict):
            self.containers[tuple(path)] = data
        if not isinstance(data, dict):
            return
        candidates = self._resolve(node, via_chain)
        grouped = {}
        order = []
        for key, key_node, value_node, origin_node, origin_anchor, \
                inherited, via in candidates:
            if not self._hashable(key):
                continue
            if key not in grouped:
                grouped[key] = []
                order.append(key)
            grouped[key].append(
                (key_node, value_node, origin_node, origin_anchor,
                    inherited, via))
        for key in order:
            entries = grouped[key]
            _key_node, value_node, origin_node, origin_anchor, inherited, \
                via = entries[-1]
            field_path = path + (key,)
            history = [
                self._make_source(entry_value_node, entry_origin,
                    entry_anchor,
                    entry_inherited or inherited_context, entry_via)
                for _entry_key_node, entry_value_node, entry_origin,
                    entry_anchor, entry_inherited, entry_via in entries
            ]
            winner = history[-1]
            self.fields[field_path] = FieldProvenance(
                field_path, data.get(key), winner, history)
            if key in data:
                child = data[key]
                if isinstance(child, (dict, list)):
                    self.walk(value_node, child, field_path, winner.via,
                        inherited_context=inherited or inherited_context)
                elif isinstance(value_node, MappingNode):
                    # An inherited mapping that resolved to a non-container is
                    # not expected under safe loading; guard defensively.
                    continue

    def _walk_sequence(self, node, data, path, via_chain,
            inherited_context=False):
        if isinstance(data, list):
            self.containers[tuple(path)] = data
        if not isinstance(data, list) or len(data) != len(node.value):
            return
        for index, child in enumerate(node.value):
            self.walk(child, data[index], path + (index,), list(via_chain),
                inherited_context=inherited_context)

    def _record_scalar(self, node, data, path, via_chain,
            inherited_context=False):
        anchor = self.anchor_by_id.get(id(node))
        source = self._make_source(node, node, anchor,
            inherited_context or bool(via_chain), via_chain)
        self.fields[tuple(path)] = FieldProvenance(
            tuple(path), data, source, [source])

    def _resolve(self, node, via_chain):
        """Return ordered (key, key_node, value_node, origin, anchor, inh, via).

        Merge contributions are emitted first in flatten order; the node's own
        direct pairs follow. Later candidates override earlier ones, matching
        the loader's last-wins dict construction.
        """
        result = []
        seen_merge_keys = set()
        merge_plans = self.state['merge_plans'] if self.state is not None \
            else self.loader.merge_plans
        plan = merge_plans.get(id(node))
        if plan is None:
            plan = {'merges': [], 'direct': list(node.value)}
        own_anchor = self.anchor_by_id.get(id(node))
        for targets in plan['merges']:
            for target in targets:
                target_anchor = self.anchor_by_id.get(id(target))
                target_via = list(via_chain)
                if target_anchor is not None \
                        and target_anchor not in target_via:
                    target_via.append(target_anchor)
                for sub_key, sub_key_node, sub_value, sub_origin, sub_anchor, \
                        sub_inh, sub_via in self._resolve(target, target_via):
                    if id(sub_key_node.value) in seen_merge_keys:
                        continue
                    seen_merge_keys.add(id(sub_key_node.value))
                    result.append(
                        (sub_key, sub_key_node, sub_value, sub_origin,
                            sub_anchor, True, sub_via))
        for key_node, value_node in plan['direct']:
            if not isinstance(key_node, ScalarNode):
                continue
            result.append((key_node.value, key_node, value_node, node,
                own_anchor, False, list(via_chain)))
        return result

    def _make_source(self, value_node, origin_node, origin_anchor,
            inherited, via):
        origin_id = id(origin_node)
        anchor = origin_anchor if origin_anchor is not None \
            else self.anchor_by_id.get(origin_id)
        approval_id = approval = None
        if inherited or anchor is not None:
            approval_id, approval = self._approval_for(origin_node, anchor)
        if approval_id is None and inherited:
            approval_id, approval = self._inherited_approval(via, anchor)
        location = Location(value_node.start_mark,
            self.loader.provenance_source_name)
        return FieldSource(location, anchor=anchor, inherited=inherited,
            via=via, approval_id=approval_id, approval=approval)

    def _inherited_approval(self, via, current_anchor):
        """Approval flows down the merge chain to nested inherited leaves."""
        for anchor in reversed(via):
            if anchor == current_anchor:
                continue
            declaration = self.loader.provenance_declarations.get(anchor)
            if declaration is not None:
                return self._declaration_id(declaration, anchor), declaration
            anchor_node = self._node_for_anchor(anchor)
            approval_id, approval = self._approval_for(anchor_node, anchor)
            if approval_id is not None:
                return approval_id, approval
        return None, None

    def _node_for_anchor(self, anchor):
        anchors = self.state['anchors'] if self.state is not None \
            else self.loader._provenance_anchors
        return anchors.get(anchor)

    def _approval_for(self, origin_node, anchor):
        declarations = self.loader.provenance_declarations
        if anchor is not None and anchor in declarations:
            declaration = declarations[anchor]
            return self._declaration_id(declaration, anchor), declaration
        key = self.loader.provenance_approval_key
        if isinstance(origin_node, MappingNode):
            for key_node, value_node in origin_node.value:
                if isinstance(key_node, ScalarNode) \
                        and key_node.value == key \
                        and isinstance(value_node, ScalarNode):
                    declaration = value_node.value
                    return self._declaration_id(declaration, anchor), declaration
        return None, None

    @staticmethod
    def _declaration_id(declaration, anchor):
        if isinstance(declaration, dict):
            return declaration.get('id') or declaration.get('approval_id') \
                or anchor
        return declaration

    @staticmethod
    def _hashable(value):
        try:
            hash(value)
        except TypeError:
            return False
        return True


def safe_load_with_provenance(stream, source_name=None, declarations=None,
        approval_key=DEFAULT_APPROVAL_KEY):
    """Load one document like ``safe_load`` and return ``(data, provenance)``."""
    loader = ProvenanceSafeLoader(stream, source_name=source_name,
        declarations=declarations, approval_key=approval_key)
    try:
        data = loader.get_single_data()
        return data, loader.get_provenance()
    finally:
        loader.dispose()


def safe_load_all_with_provenance(stream, source_name=None, declarations=None,
        approval_key=DEFAULT_APPROVAL_KEY):
    """Yield ``(data, provenance)`` for every document in a stream."""
    loader = ProvenanceSafeLoader(stream, source_name=source_name,
        declarations=declarations, approval_key=approval_key)
    try:
        while loader.check_data():
            data = loader.get_data()
            yield data, loader.get_provenance()
    finally:
        loader.dispose()
