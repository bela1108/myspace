"""Namespace contracts for internal joint review of STIX content.

When several sources ("parties") jointly review STIX objects and object
extensions, they may reuse the same human-readable label with different
meanings.  For example, a shared review list may carry the label "来源等级"
which one party uses as a fact level while another uses it as a personal
score.

A :class:`NamespaceContract` records, for one source namespace:

* which fields are *managed* (contract-controlled) by that source, and
* the semantics of each review label, keyed by the label's original full
  name (labels are always kept verbatim, never prefixed or rewritten).

The contract registry is kept apart from the global STIX object maps, so
two sources can register same-named extensions without colliding, and a
registration lookup that finds nothing reports ``UNKNOWN`` instead of
guessing from (and being misattributed to) the official STIX definitions.
"""

import collections.abc

import simplejson as json

from .exceptions import (
    DuplicateRegistrationError, NamespaceConflictError,
    UnregisteredNamespaceError,
)
from .parsing import parse
from .serialization import STIXJSONEncoder

#: Registration status reported when a lookup finds no registration
#: statement.  Unregistered content is always reported with this status
#: and never guessed to be an official STIX definition.
UNKNOWN = "unknown"

#: Registration status for registrations recorded in a namespace contract.
CONTRACT = "contract"


class LabelSemantics:
    """The meaning a namespace assigns to one review label.

    Attributes:
        full_name: The label's original full name, kept verbatim.
        meaning: The namespace-local semantics of the label.
        field: The managed field the label governs, if any.
    """

    def __init__(self, full_name, meaning, field=None):
        self.full_name = full_name
        self.meaning = meaning
        self.field = field

    def __repr__(self):
        return "LabelSemantics(%r, %r, field=%r)" % (
            self.full_name, self.meaning, self.field,
        )

    def to_dict(self):
        return {
            "full_name": self.full_name,
            "meaning": self.meaning,
            "field": self.field,
        }


class RegistrationRecord:
    """The registration identity of one extension or object key.

    Attributes:
        namespace: The namespace the lookup was performed under.
        key: The extension or object key that was looked up.
        status: ``CONTRACT`` when the namespace contract holds a
            registration for ``key``; ``UNKNOWN`` otherwise.  A key with
            no registration statement is never reported as an official
            STIX definition.
        registered_class: The registered class, or None when unknown.
    """

    def __init__(self, namespace, key, status, registered_class=None):
        self.namespace = namespace
        self.key = key
        self.status = status
        self.registered_class = registered_class

    def __repr__(self):
        return "RegistrationRecord(%r, %r, status=%r)" % (
            self.namespace, self.key, self.status,
        )

    def to_dict(self):
        return {
            "namespace": self.namespace,
            "key": self.key,
            "status": self.status,
            "registered_class": (
                self.registered_class.__name__
                if self.registered_class is not None else None
            ),
        }


class NamespaceContract:
    """A joint-review namespace contract for one source.

    Args:
        namespace: The source namespace this contract governs.
        managed_fields: Field names whose cross-source merging is
            controlled by this contract.
    """

    def __init__(self, namespace, managed_fields=()):
        if not namespace:
            raise ValueError("a namespace contract requires a namespace name")
        self.namespace = namespace
        self.managed_fields = frozenset(managed_fields)
        self._labels = {}
        self._extensions = {}

    def declare_label(self, full_name, meaning, field=None):
        """Declare the semantics of a review label.

        The label is stored under its original full name; it is never
        prefixed or rewritten.
        """
        if field is not None and field not in self.managed_fields:
            raise ValueError(
                "Label field '%s' is not a managed field of namespace '%s'."
                % (field, self.namespace),
            )
        semantics = LabelSemantics(full_name, meaning, field)
        self._labels[full_name] = semantics
        return semantics

    @property
    def labels(self):
        """Mapping of label full names to their declared semantics."""
        return dict(self._labels)

    def label_meaning(self, full_name):
        """The declared meaning of a label, or UNKNOWN if undeclared."""
        semantics = self._labels.get(full_name)
        return semantics.meaning if semantics is not None else UNKNOWN

    def register_extension(self, ext_type, ext_class):
        """Register an extension class under this namespace only.

        The registration lives in this contract's own registry, not in
        the global STIX extension maps, so another namespace may register
        a same-named extension without colliding.
        """
        if ext_type in self._extensions:
            raise DuplicateRegistrationError("Extension", ext_type)
        self._extensions[ext_type] = ext_class

    def extension_class(self, ext_type):
        """The extension class registered under this namespace, or None."""
        return self._extensions.get(ext_type)

    def resolve_registration(self, key):
        """Resolve the registration identity of ``key`` under this contract.

        Only registration statements recorded in this contract count.  If
        none is found, the status is UNKNOWN; user custom content is never
        misattributed to the official STIX definitions.
        """
        ext_class = self._extensions.get(key)
        if ext_class is not None:
            return RegistrationRecord(self.namespace, key, CONTRACT, ext_class)
        return RegistrationRecord(self.namespace, key, UNKNOWN)


_CONTRACTS = {}


def register_contract(contract):
    """Register a namespace contract for joint review."""
    if contract.namespace in _CONTRACTS:
        raise DuplicateRegistrationError("NamespaceContract", contract.namespace)
    _CONTRACTS[contract.namespace] = contract
    return contract


def unregister_contract(namespace):
    """Remove a registered namespace contract, if present."""
    _CONTRACTS.pop(namespace, None)


def get_contract(namespace):
    """Look up a registered namespace contract.

    Raises:
        UnregisteredNamespaceError: If no contract is registered for the
            namespace.
    """
    try:
        return _CONTRACTS[namespace]
    except KeyError:
        raise UnregisteredNamespaceError(namespace)


class SemanticConflict:
    """A label reused with different meanings across namespaces.

    Attributes:
        label: The label's original full name.
        meanings: Mapping of namespace to the meaning declared there.
    """

    def __init__(self, label, meanings):
        self.label = label
        self.meanings = dict(meanings)

    def __repr__(self):
        return "SemanticConflict(%r, %r)" % (self.label, self.meanings)


def find_semantic_conflicts(*contracts):
    """Find labels whose declared meanings differ across the contracts."""
    by_label = {}
    for contract in contracts:
        for full_name, semantics in contract.labels.items():
            by_label.setdefault(full_name, {})[contract.namespace] = \
                semantics.meaning
    return [
        SemanticConflict(full_name, meanings)
        for full_name, meanings in by_label.items()
        if len(set(meanings.values())) > 1
    ]


class ApprovedMapping:
    """An approved reconciliation mapping for a conflicting label.

    Args:
        label: The conflicting label this mapping reconciles.
        namespaces: The namespaces whose meanings are reconciled.
        rule: A human-readable description of the approved rule.
        resolver: An optional callable ``(current, incoming) -> value``
            used to combine managed field values during a merge.
        approved_by: Optional approver identity, for audit.
    """

    def __init__(self, label, namespaces, rule, resolver=None, approved_by=None):
        self.label = label
        self.namespaces = tuple(namespaces)
        self.rule = rule
        self.resolver = resolver
        self.approved_by = approved_by

    def resolve(self, current, incoming):
        """Combine two managed field values per the approved rule."""
        if self.resolver is not None:
            return self.resolver(current, incoming)
        return current


class JointReviewSession:
    """A joint review session over two or more namespace contracts."""

    def __init__(self, *contracts):
        if len(contracts) < 2:
            raise ValueError("a joint review session needs at least two contracts")
        self.contracts = contracts
        self.conflicts = find_semantic_conflicts(*contracts)
        self.approved_mappings = {}

    def conflict_for(self, label):
        """The SemanticConflict for a label, or None if uncontested."""
        for conflict in self.conflicts:
            if conflict.label == label:
                return conflict
        return None

    def approve_mapping(self, label, rule, resolver=None, approved_by=None):
        """Record an approved mapping for a conflicting label."""
        conflict = self.conflict_for(label)
        if conflict is None:
            raise ValueError(
                "No cross-source semantic conflict for label %r; "
                "nothing to map." % (label,),
            )
        mapping = ApprovedMapping(
            label, conflict.meanings, rule, resolver, approved_by,
        )
        self.approved_mappings[label] = mapping
        return mapping

    @property
    def managed_fields(self):
        """The union of all managed fields across the session."""
        fields = set()
        for contract in self.contracts:
            fields.update(contract.managed_fields)
        return fields

    def _label_for_field(self, field):
        for contract in self.contracts:
            for semantics in contract.labels.values():
                if semantics.field == field:
                    return semantics.full_name
        return None

    def merge(self, into, other):
        """Merge review fields from ``other`` into a copy of ``into``.

        Unmanaged fields merge freely.  A managed field governed by a
        conflicting label is blocked until a mapping for that label has
        been approved; only those managed fields are held back.

        Raises:
            NamespaceConflictError: If any managed field is blocked.  The
                exception carries the blocked ``(field, label)`` pairs and
                the partially merged mapping.
        """
        managed = self.managed_fields
        merged = dict(into)
        blocked = []
        for field, value in dict(other).items():
            if field in managed:
                label = self._label_for_field(field)
                conflict = label is not None and self.conflict_for(label)
                if conflict:
                    mapping = self.approved_mappings.get(label)
                    if mapping is None:
                        blocked.append((field, label))
                        continue
                    value = mapping.resolve(merged.get(field), value)
            merged[field] = value
        if blocked:
            raise NamespaceConflictError(blocked, merged)
        return merged


class ReviewedObject:
    """A STIX object parsed under a namespace contract.

    Attributes:
        obj: The parsed STIX object.
        namespace: The namespace it was parsed under.
        registrations: One RegistrationRecord per extension key found.
        extensions: Mapping of extension key to the extension instance
            parsed with the namespace-registered class (only for
            contract-registered extensions).
    """

    def __init__(self, obj, namespace, registrations=None, extensions=None):
        self.obj = obj
        self.namespace = namespace
        self.registrations = list(registrations or [])
        self.extensions = dict(extensions or {})

    def review_fields(self):
        """The field mapping contributed by this object's extensions."""
        fields = {}
        for ext in self.extensions.values():
            fields.update(dict(ext))
        return fields


def parse_reviewed(data, namespace, allow_custom=True, version=None):
    """Parse STIX content under a registered namespace contract.

    The content is parsed with the regular STIX parser; each extension key
    is then resolved against the namespace contract and, when the contract
    holds a registration, parsed again with the registered class.  Keys
    without a registration statement are recorded as UNKNOWN.
    """
    contract = get_contract(namespace)
    obj = parse(data, allow_custom=allow_custom, version=version)
    registrations = []
    extensions = {}
    extension_dicts = {}
    if isinstance(obj, collections.abc.Mapping):
        extension_dicts = obj.get("extensions", {}) or {}
    for key, ext_data in extension_dicts.items():
        record = contract.resolve_registration(key)
        registrations.append(record)
        if record.status == CONTRACT and isinstance(ext_data, collections.abc.Mapping):
            extensions[key] = record.registered_class(
                allow_custom=True, **dict(ext_data),
            )
    return ReviewedObject(obj, namespace, registrations, extensions)


def review_envelope(reviewed):
    """A serializable envelope preserving an object's registration identity."""
    try:
        contract = get_contract(reviewed.namespace)
    except UnregisteredNamespaceError:
        contract = None
    return {
        "x_joint_review": {
            "namespace": reviewed.namespace,
            "registrations": [
                record.to_dict() for record in reviewed.registrations
            ],
            "labels": [
                semantics.to_dict()
                for semantics in (contract.labels.values() if contract else [])
            ],
        },
        "object": reviewed.obj,
    }


def serialize_reviewed(reviewed, pretty=False, **kwargs):
    """Serialize a reviewed object, preserving its registration identity.

    Labels keep their original full names and the object itself is
    serialized unchanged; the identity travels in an "x_joint_review"
    envelope next to it.
    """
    if pretty:
        kwargs.update({"indent": 4, "separators": (",", ": ")})
    return json.dumps(review_envelope(reviewed), cls=STIXJSONEncoder, **kwargs)
