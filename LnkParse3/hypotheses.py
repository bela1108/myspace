"""Investigator-supplied hypotheses kept separate from parsed LNK data.

An attribution hypothesis is an analyst's interpretation of what a target
node belongs to.  It must never be mixed into the byte-derived fields exported
by the parser: a report consumer needs to know which values are evidence and
which values are human input.  This module therefore provides a small,
stand-alone store that can be moved between reports without touching the
``TargetTree`` nodes.
"""

import json
import uuid
from datetime import datetime
from datetime import timezone


__all__ = [
    "AttributionHypothesis",
    "Hypothesis",
    "HypothesisStore",
    "ManualHypothesis",
    "export_hypotheses",
    "from_json",
    "import_hypotheses",
    "to_json",
]


def _utc_now():
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


class Hypothesis(dict):
    """A single human attribution for one stable target-node index."""

    def __init__(self, node_index=None, attribution=None, id=None, **fields):
        super().__init__()
        source = fields
        if isinstance(node_index, dict):
            fields = {**node_index, **fields}
            source = fields
            node_index = source.get("node_index", source.get("index"))
            attribution = attribution or source.get(
                "attribution", source.get("hypothesis", source.get("label"))
            )
            id = id or source.get("id")
        if node_index is None:
            node_index = source.get("node_index", source.get("index"))
        if attribution is None:
            for alias in ("hypothesis", "label", "text", "owner", "value"):
                if source.get(alias) is not None:
                    attribution = source[alias]
                    break
        self["id"] = id or f"hyp-{uuid.uuid4().hex}"
        self["node_index"] = node_index
        if attribution is not None:
            self["attribution"] = attribution
        for key, value in fields.items():
            if key in {"index", "id", "node_index", "attribution"}:
                continue
            if value is not None:
                self[key] = value

    @property
    def id(self):
        return self["id"]

    @property
    def node_index(self):
        return self.get("node_index")

    @property
    def attribution(self):
        return self.get("attribution", self.get("hypothesis", self.get("label")))

    def to_dict(self):
        return dict(self)

    @classmethod
    def from_dict(cls, data):
        if isinstance(data, cls):
            return data
        return cls(dict(data or {}))


class HypothesisStore:
    """Ordered collection of hypotheses with delete/import support."""

    def __init__(self, hypotheses=None):
        self._items = []
        if hypotheses is not None:
            self.import_(hypotheses)

    def __iter__(self):
        return iter(self._items)

    def __len__(self):
        return len(self._items)

    def __getitem__(self, index):
        if isinstance(index, int):
            return self._items[index]
        return self.get(index)

    def __bool__(self):
        return bool(self._items)

    def add(self, hypothesis=None, node_index=None, attribution=None, **fields):
        if isinstance(hypothesis, Hypothesis):
            entry = Hypothesis(dict(hypothesis))
        elif isinstance(hypothesis, dict):
            entry = Hypothesis(hypothesis)
        else:
            entry = Hypothesis(node_index=node_index, attribution=attribution, **fields)
        if entry.node_index is None and node_index is not None:
            entry["node_index"] = node_index
        if entry.attribution is None and attribution is not None:
            entry["attribution"] = attribution
        entry.setdefault("created_at", _utc_now())
        self._items.append(entry)
        return entry.id

    def get(self, hypothesis_id):
        if isinstance(hypothesis_id, Hypothesis):
            hypothesis_id = hypothesis_id.id
        if isinstance(hypothesis_id, dict):
            hypothesis_id = hypothesis_id.get("id")
        for entry in self._items:
            if entry.id == hypothesis_id:
                return entry
        return None

    def find(self, node_index=None, attribution=None):
        result = []
        for entry in self._items:
            if node_index is not None and entry.node_index != int(node_index):
                continue
            if attribution is not None and entry.attribution != attribution:
                continue
            result.append(entry)
        return result

    def remove(self, hypothesis_id=None, node_index=None):
        """Delete by id, or by node index when no id is supplied."""
        if isinstance(hypothesis_id, Hypothesis):
            hypothesis_id = hypothesis_id.id
        if isinstance(hypothesis_id, dict):
            if node_index is None:
                node_index = hypothesis_id.get("node_index", hypothesis_id.get("index"))
            hypothesis_id = hypothesis_id.get("id")
        if hypothesis_id is not None and node_index is None:
            known = self.get(hypothesis_id)
            if known is None and isinstance(hypothesis_id, int):
                node_index = hypothesis_id
                hypothesis_id = None
        before = len(self._items)
        if hypothesis_id is not None:
            self._items = [entry for entry in self._items if entry.id != hypothesis_id]
        elif node_index is not None:
            self._items = [entry for entry in self._items if entry.node_index != int(node_index)]
        else:
            return False
        return len(self._items) != before

    delete = remove
    remove_hypothesis = remove
    delete_hypothesis = remove

    def remove_by_node(self, node_index):
        return self.remove(node_index=node_index)

    def clear(self):
        self._items = []

    def as_list(self):
        return [entry.to_dict() for entry in self._items]

    to_list = as_list
    list = as_list
    all = as_list

    def export(self, path=None):
        data = self.as_list()
        if path is not None:
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(data, handle, indent=2)
        return data

    save = export

    def to_dict(self):
        return self.as_list()

    def to_json(self, **kwargs):
        return json.dumps(self.as_list(), **kwargs)

    @classmethod
    def from_json(cls, text):
        return cls(json.loads(text))

    def import_(self, data, replace=False):
        """Import hypotheses from a list or a report-like mapping.

        Importing is an upsert by id by default.  This makes it possible to
        delete a manual hypothesis and later re-import the original report
        without creating a duplicate.
        """
        if data is None:
            return self
        if isinstance(data, str):
            data = json.loads(data)
        if isinstance(data, HypothesisStore):
            data = data.as_list()
        if isinstance(data, dict):
            for key in ("hypotheses", "manual_hypotheses", "attributions"):
                if key in data:
                    data = data[key]
                    break
            else:
                if {"node_index", "attribution", "id"} & set(data):
                    data = [data]
                else:
                    data = [
                        {"id": key, **value}
                        if isinstance(value, dict)
                        else {"id": key, "attribution": value}
                        for key, value in data.items()
                    ]
        if replace:
            self._items = []
        for item in data or []:
            entry = Hypothesis.from_dict(item)
            existing = self.get(entry.id)
            if existing is None:
                self._items.append(entry)
            else:
                index = self._items.index(existing)
                self._items[index] = entry
        return self

    import_hypotheses = import_
    load = import_

    def __eq__(self, other):
        if isinstance(other, HypothesisStore):
            return self.as_list() == other.as_list()
        if isinstance(other, list):
            return self.as_list() == other
        return NotImplemented

    def __repr__(self):
        return f"HypothesisStore({self._items!r})"


AttributionHypothesis = Hypothesis
ManualHypothesis = Hypothesis


def export_hypotheses(store):
    return HypothesisStore(store).as_list()


def import_hypotheses(data, replace=False):
    return HypothesisStore().import_(data, replace=replace)


def to_json(store, **kwargs):
    return json.dumps(HypothesisStore(store).as_list(), **kwargs)


def from_json(data):
    return HypothesisStore(json.loads(data))
