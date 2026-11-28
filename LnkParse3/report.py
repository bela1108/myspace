"""Portable forensic report containing a target tree and manual hypotheses.

The report deliberately keeps two independent sections:

* ``target.tree`` -- byte-derived nodes with stable indexes; and
* ``hypotheses`` -- investigator input keyed by those indexes.

That separation makes it safe to delete a hypothesis, export the report and
later re-import the original hypothesis without changing any parsed evidence.
"""

import json
from datetime import datetime

from LnkParse3.hypotheses import HypothesisStore
from LnkParse3.target_tree import TargetTree


__all__ = [
    "ForensicReport",
    "LnkReport",
    "Report",
    "TargetReport",
    "export_report",
    "import_report",
]


def _json_default(value):
    if isinstance(value, datetime):
        return value.replace(microsecond=0).isoformat()
    if isinstance(value, bytes):
        return value.hex()
    return str(value)


class _TargetSection(dict):
    """Target section with read-only aliases for old report consumers."""

    def __missing__(self, key):
        if key in {"items", "target_tree"}:
            return self.get("tree", [])
        if key in {"nodes", "flat_nodes"}:
            return getattr(self, "_flat", self.get("tree", []))
        raise KeyError(key)

    def __contains__(self, key):
        return key in {"items", "nodes", "flat_nodes", "target_tree"} or super().__contains__(key)


class Report(dict):
    VERSION = 1

    def __init__(self, target_tree=None, hypotheses=None, **extra):
        super().__init__()
        self._tree = TargetTree.from_dict(target_tree or [])
        self._hypotheses = HypothesisStore(hypotheses)
        self._extra = dict(extra)
        self._target_meta = {}
        self._sync()

    def __call__(self):
        return self

    def get(self, key, default=None):
        if key in self:
            return self[key]
        return default

    def _sync(self):
        self.clear()
        self.update(self._extra)
        target = _TargetSection({"tree": self._tree.as_list(flat=False)})
        target._flat = self._tree.as_list(flat=True)  # noqa: SLF001
        target.update(self._target_meta)
        self["target"] = target
        self["hypotheses"] = self._hypotheses.as_list()

    def __missing__(self, key):
        if key in {"tree", "target_tree", "items"}:
            return self._tree.as_list(flat=False)
        if key in {"nodes", "flat_nodes"}:
            return self._tree.as_list(flat=True)
        if key in {"manual_hypotheses", "attribution_hypotheses", "attributions"}:
            return self._hypotheses.as_list()
        raise KeyError(key)

    def __contains__(self, key):
        if key in {"tree", "target_tree", "items", "nodes", "flat_nodes"}:
            return True
        if key in {"manual_hypotheses", "attribution_hypotheses", "attributions"}:
            return True
        return super().__contains__(key)

    @property
    def target_tree(self):
        return self._tree

    @property
    def tree(self):
        return self._tree

    @property
    def nodes(self):
        return self._tree.flat_nodes

    @property
    def flat_nodes(self):
        return self._tree.flat_nodes

    @property
    def flat_tree(self):
        return self._tree.as_list(flat=True)

    @property
    def hypotheses(self):
        return self._hypotheses.as_list()

    @property
    def manual_hypotheses(self):
        return self._hypotheses.as_list()

    @property
    def attributions(self):
        return self._hypotheses.as_list()

    @property
    def hypothesis_store(self):
        return self._hypotheses

    def add_hypothesis(self, node_index=None, attribution=None, **fields):
        hypothesis_id = self._hypotheses.add(
            node_index=node_index, attribution=attribution, **fields
        )
        self._sync()
        return hypothesis_id

    def remove_hypothesis(self, hypothesis_id=None, node_index=None):
        if hypothesis_id is not None and node_index is None:
            known = self._hypotheses.get(hypothesis_id)
            if known is None and isinstance(hypothesis_id, int):
                node_index = hypothesis_id
                hypothesis_id = None
        removed = self._hypotheses.remove(hypothesis_id=hypothesis_id, node_index=node_index)
        self._sync()
        return removed

    delete_hypothesis = remove_hypothesis
    delete = remove_hypothesis
    add_manual_hypothesis = add_hypothesis
    remove_manual_hypothesis = remove_hypothesis
    delete_manual_hypothesis = remove_hypothesis

    def import_hypotheses(self, data, replace=False):
        if hasattr(data, "__fspath__"):
            with open(data, encoding="utf-8") as handle:
                data = handle.read()
        if isinstance(data, str):
            data = json.loads(data)
        self._hypotheses.import_(data, replace=replace)
        self._sync()
        return self

    import_ = import_hypotheses

    def export_hypotheses(self, path=None):
        return self._hypotheses.export(path=path)

    def to_dict(self):
        return dict(self)

    def export(self):
        return self.to_dict()

    def to_json(self, **kwargs):
        kwargs.setdefault("indent", 2)
        kwargs.setdefault("sort_keys", True)
        return json.dumps(self.to_dict(), default=_json_default, **kwargs)

    def save(self, path):
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(self.to_json())
        return path

    @classmethod
    def from_dict(cls, data):
        if isinstance(data, cls):
            return data
        if isinstance(data, list):
            return cls(target_tree=data)
        data = dict(data or {})

        target = data.get("target")
        target_meta = {}
        tree_data = None
        if isinstance(target, dict):
            target_meta = {
                key: value for key, value in target.items() if key not in {"tree", "items"}
            }
            tree_data = target.get("tree", target.get("items"))
        elif isinstance(target, list):
            tree_data = target
        if tree_data is None:
            for key in ("target_tree", "tree", "nodes", "items"):
                if key in data:
                    tree_data = data[key]
                    break

        hypotheses = None
        for key in ("hypotheses", "manual_hypotheses", "attribution_hypotheses", "attributions"):
            if key in data:
                hypotheses = data[key]
                break

        excluded = {
            "target",
            "target_tree",
            "tree",
            "nodes",
            "items",
            "hypotheses",
            "manual_hypotheses",
            "attribution_hypotheses",
            "attributions",
        }
        extra = {key: value for key, value in data.items() if key not in excluded}
        report = cls(target_tree=tree_data or [], hypotheses=hypotheses, **extra)
        report._target_meta = target_meta
        report._sync()
        return report

    @classmethod
    def from_json(cls, text):
        return cls.from_dict(json.loads(text))

    @classmethod
    def load(cls, path):
        with open(path, encoding="utf-8") as handle:
            return cls.from_json(handle.read())

    @classmethod
    def from_lnk(cls, lnk):
        report = cls(target_tree=lnk.target_tree, hypotheses=lnk.export_hypotheses())
        return report


ForensicReport = Report
LnkReport = Report
TargetReport = Report


def export_report(target_tree=None, hypotheses=None, **extra):
    return Report(target_tree=target_tree, hypotheses=hypotheses, **extra)


def import_report(data, replace=True):
    del replace  # Kept for API compatibility; there is no existing store here.
    return Report.from_dict(data)
