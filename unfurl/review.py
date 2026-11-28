#!/usr/bin/env python3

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

"""Content-addressed review queues for competing Unfurl branches.

Several parsers can describe the same field (two ``url.query.pair`` nodes both
named ``q``), and the interesting difference is usually *why* each value was
produced, not just what it is.  An :class:`Observation` therefore keeps the
value, its explanation path, and its parent identity together.  A
:class:`ReviewQueue` accepts one branch at a time, but never discards the other
observations or earlier decisions.

The numeric node id is deliberately not part of an observation's identity.
Node ids depend on the order parsers happen to run in; deciding which branch is
correct must not.  The id is kept as an alias for graph lookup and for the
audit trail.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, replace
from typing import Any, Iterator


ID_PREFIX = 'sha256:'

# Distinguishes "no filter" from a legitimate None key or parent id.
UNSET = object()


class ReviewError(ValueError):
    """Base error for an observation that cannot be selected for review."""


class AmbiguousBranch(ReviewError):
    """More than one observation matches a content-based selector."""


def _normalise(value: Any) -> Any:
    """Convert a value to a deterministic JSON-compatible representation."""
    if isinstance(value, bytes):
        return {'__bytes__': value.hex()}
    if isinstance(value, bytearray):
        return {'__bytes__': bytes(value).hex()}
    if isinstance(value, memoryview):
        return {'__bytes__': value.tobytes().hex()}
    if isinstance(value, tuple):
        return {'__tuple__': [_normalise(item) for item in value]}
    if isinstance(value, list):
        return [_normalise(item) for item in value]
    if isinstance(value, dict):
        items = sorted(
            value.items(), key=lambda pair: (type(pair[0]).__name__, str(pair[0])))
        return {'__dict__': [
            {'key': _normalise(key), 'value': _normalise(item)}
            for key, item in items]}
    if isinstance(value, (set, frozenset)):
        items = [_normalise(item) for item in value]
        return {'__set__': sorted(items, key=lambda item: json.dumps(
            item, sort_keys=True, separators=(',', ':'), ensure_ascii=False))}
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return {'__repr__': repr(value)}


def _content_id(payload: dict) -> str:
    """A stable identifier for a JSON-compatible content description."""
    canonical = json.dumps(
        payload, sort_keys=True, separators=(',', ':'), ensure_ascii=False)
    return ID_PREFIX + hashlib.sha256(canonical.encode('utf-8')).hexdigest()


@dataclass(frozen=True)
class ExplanationStep:
    """One level in the path that explains how a value was produced.

    ``parser`` names the parser module (or offline parser) that added this
    level, ``edge`` is Unfurl's human-readable edge title, and ``explanation``
    is the node's hover text.  ``node_id`` is an alias, not part of the step's
    identity.
    """

    data_type: str
    key: Any = None
    value: Any = None
    parser: str | None = None
    explanation: str | None = None
    edge: str | None = None
    node_id: int | None = None
    parent_id: int | tuple[int, ...] | None = None

    @property
    def content_id(self) -> str:
        return _content_id({
            'parser': self.parser,
            'data_type': self.data_type,
            'key': _normalise(self.key),
            'value': _normalise(self.value),
            'explanation': self.explanation,
            'edge': self.edge,
        })

    def to_dict(self, include_aliases: bool = True) -> dict:
        data = {
            'content_id': self.content_id,
            'data_type': self.data_type,
            'key': self.key,
            'value': self.value,
            'parser': self.parser,
            'explanation': self.explanation,
            'edge': self.edge,
        }
        if include_aliases:
            data['node_id'] = self.node_id
            data['parent_id'] = self.parent_id
        return data


@dataclass(frozen=True)
class Observation:
    """One parser's version of a value, with the evidence behind it.

    The identity used by the review queue is derived from ``value``,
    ``explanation_path``, and the parent identity.  Two observations that
    happen to have the same ``data_type`` and ``key`` remain distinct when
    their paths or parent branches differ.
    """

    data_type: str
    value: Any
    key: Any = None
    parent_id: int | tuple[int, ...] | None = None
    explanation_path: tuple[ExplanationStep, ...] = ()
    parser: str | None = None
    label: str | None = None
    hover: str | None = None
    node_id: int | None = None
    parent_content_id: str | None = None
    sources: tuple[str, ...] = ()
    node_ids: tuple[int, ...] = ()

    def __post_init__(self):
        path = tuple(self.explanation_path)
        if not path:
            path = (ExplanationStep(
                data_type=self.data_type, key=self.key, value=self.value,
                parser=self.parser, explanation=self.hover,
                node_id=self.node_id, parent_id=self.parent_id),)
        object.__setattr__(self, 'explanation_path', path)

        node_ids = tuple(self.node_ids)
        if not node_ids and self.node_id is not None:
            node_ids = (self.node_id,)
        object.__setattr__(self, 'node_ids', tuple(sorted(set(node_ids))))

        sources = tuple(sorted({source for source in self.sources if source}))
        if not sources and self.parser:
            sources = (self.parser,)
        object.__setattr__(self, 'sources', sources)

    @property
    def content_id(self) -> str:
        parent = self.parent_content_id
        if parent is None:
            parent = _normalise(self.parent_id)

        return _content_id({
            'data_type': self.data_type,
            'key': _normalise(self.key),
            'value': _normalise(self.value),
            'parent': parent,
            'explanation_path': [step.content_id for step in self.explanation_path],
        })

    @property
    def original_input(self) -> ExplanationStep | None:
        return self.explanation_path[0] if self.explanation_path else None

    def walk_to_input(self) -> Iterator[ExplanationStep]:
        """Yield this observation, then each parent, ending at the input."""
        yield from reversed(self.explanation_path)

    def trace_to_input(self) -> tuple[ExplanationStep, ...]:
        return tuple(self.walk_to_input())

    def values_to_input(self) -> tuple[Any, ...]:
        """The values along the path, starting with this observation."""
        return tuple(step.value for step in self.walk_to_input())

    def merged_with(self, other: 'Observation') -> 'Observation':
        """Merge another copy of the same content, preserving every source."""
        if self.content_id != other.content_id:
            raise ReviewError('only observations with the same content can be merged')

        return replace(
            self,
            sources=tuple(sorted(set(self.sources) | set(other.sources))),
            node_ids=tuple(sorted(set(self.node_ids) | set(other.node_ids))))

    def matches(
            self, *, data_type=UNSET, key=UNSET, value=UNSET,
            parent_id=UNSET, parser=UNSET) -> bool:
        for expected, actual in (
                (data_type, self.data_type), (key, self.key),
                (value, self.value), (parent_id, self.parent_id),
                (parser, self.parser)):
            if expected is not UNSET and expected != actual:
                return False
        return True

    def to_dict(self, include_aliases: bool = True) -> dict:
        data = {
            'content_id': self.content_id,
            'data_type': self.data_type,
            'key': self.key,
            'value': self.value,
            'parent_content_id': self.parent_content_id,
            'parser': self.parser,
            'sources': list(self.sources),
            'label': self.label,
            'hover': self.hover,
            'explanation_path': [
                step.to_dict(include_aliases=include_aliases)
                for step in self.explanation_path],
        }
        if include_aliases:
            data['parent_id'] = self.parent_id
            data['node_id'] = self.node_id
            data['node_ids'] = list(self.node_ids)
        return data

    @classmethod
    def from_node(cls, unfurl, node, parser: str | None = None,
                  source: str | None = None) -> 'Observation':
        """Build an observation from a node already in an Unfurl graph."""
        if not hasattr(node, 'node_id'):
            node = unfurl.nodes.get(int(node))
        if node is None:
            raise KeyError(f'node {node!r} is not in this Unfurl graph')

        ancestors = [node] + list(unfurl.get_predecessor_chain(node))
        ancestors.reverse()

        steps = []
        for ancestor in ancestors:
            edge_config = getattr(ancestor, 'incoming_edge_config', None)
            edge = edge_config.get('title') if isinstance(edge_config, dict) else None
            steps.append(ExplanationStep(
                data_type=ancestor.data_type,
                key=ancestor.key,
                value=ancestor.value,
                parser=getattr(ancestor, 'parser', None),
                explanation=ancestor.hover,
                edge=edge,
                node_id=ancestor.node_id,
                parent_id=ancestor.parent_id))

        if parser and steps:
            steps[-1] = replace(steps[-1], parser=parser)

        chosen_parser = parser or getattr(node, 'parser', None)
        parent_content_id = steps[-2].content_id if len(steps) > 1 else None
        sources = (source,) if source else (chosen_parser,) if chosen_parser else ()

        return cls(
            data_type=node.data_type,
            key=node.key,
            value=node.value,
            parent_id=node.parent_id,
            explanation_path=tuple(steps),
            parser=chosen_parser,
            label=node.label,
            hover=node.hover,
            node_id=node.node_id,
            parent_content_id=parent_content_id,
            sources=sources)


@dataclass(frozen=True)
class ReviewBranch:
    """An observation together with its path back to the original input."""

    observation: Observation

    @property
    def content_id(self) -> str:
        return self.observation.content_id

    @property
    def value(self) -> Any:
        return self.observation.value

    @property
    def data_type(self) -> str:
        return self.observation.data_type

    @property
    def key(self) -> Any:
        return self.observation.key

    @property
    def parent_id(self) -> int | tuple[int, ...] | None:
        return self.observation.parent_id

    @property
    def explanation_path(self) -> tuple[ExplanationStep, ...]:
        return self.observation.explanation_path

    @property
    def original_input(self) -> ExplanationStep | None:
        return self.observation.original_input

    @property
    def ancestry(self) -> tuple[ExplanationStep, ...]:
        """The explanation path in input-to-branch order."""
        return self.observation.explanation_path

    def walk_to_input(self) -> Iterator[ExplanationStep]:
        """Yield the accepted value one level at a time, back to the input."""
        yield from self.observation.walk_to_input()

    def trace_to_input(self) -> tuple[ExplanationStep, ...]:
        return tuple(self.walk_to_input())

    def values_to_input(self) -> tuple[Any, ...]:
        return self.observation.values_to_input()

    def to_dict(self, include_aliases: bool = True) -> dict:
        return {
            'content_id': self.content_id,
            'value': self.value,
            'data_type': self.data_type,
            'key': self.key,
            'observation': self.observation.to_dict(include_aliases=include_aliases),
            'ancestry': [step.to_dict(include_aliases=include_aliases)
                         for step in self.ancestry],
        }


@dataclass(frozen=True)
class ReviewDecision:
    """One recorded human decision.  Earlier decisions are never rewritten."""

    sequence: int
    branch: ReviewBranch
    previous_branch_id: str | None = None
    reviewer: str | None = None
    note: str | None = None
    action: str = 'accept'

    @property
    def branch_id(self) -> str:
        return self.branch.content_id

    def to_dict(self, include_aliases: bool = True) -> dict:
        return {
            'sequence': self.sequence,
            'action': self.action,
            'branch_id': self.branch_id,
            'previous_branch_id': self.previous_branch_id,
            'reviewer': self.reviewer,
            'note': self.note,
            'branch': self.branch.to_dict(include_aliases=include_aliases),
        }


class ReviewQueue:
    """Order-independent review of competing parser observations.

    ``submit()`` records every observation.  Identical content is merged into
    one candidate (with all parser/node aliases preserved), while different
    evidence remains a separate candidate.  ``accept()`` selects a candidate
    by its content id, so swapping parser order changes node numbers but not
    the branch that is accepted.
    """

    def __init__(self, unfurl=None):
        self.unfurl = unfurl
        self._records: list[Observation] = []
        self._by_content: dict[str, Observation] = {}
        self._decisions: list[ReviewDecision] = []
        self._accepted_id: str | None = None
        self._rejected_ids: set[str] = set()

    def __len__(self) -> int:
        return len(self._by_content)

    def __contains__(self, identifier) -> bool:
        try:
            self.get(identifier)
            return True
        except (KeyError, ReviewError, TypeError, ValueError):
            return False

    def submit(self, observation, explanation_path=None, parent_id=None,
               **kwargs) -> Observation:
        """Add an observation and return its canonical, merged candidate.

        The normal form is ``submit(Observation(...))``.  For callers holding
        the three review fields directly, ``submit(value, explanation_path,
        parent_id)`` is accepted and delegates to :meth:`enqueue`.
        """
        if not isinstance(observation, Observation):
            if explanation_path is None:
                raise TypeError('submit() expects an Observation, or a value and explanation_path')
            return self.enqueue(observation, explanation_path, parent_id, **kwargs)
        if explanation_path is not None or parent_id is not None or kwargs:
            raise TypeError('extra review fields are only valid with a raw value')

        self._records.append(observation)
        existing = self._by_content.get(observation.content_id)
        if existing is None:
            self._by_content[observation.content_id] = observation
            return observation

        merged = existing.merged_with(observation)
        self._by_content[observation.content_id] = merged
        return merged

    def enqueue(
            self, value, explanation_path, parent_id=None, *,
            data_type: str = 'string', key: Any = None,
            parser: str | None = None, label: str | None = None,
            hover: str | None = None, node_id: int | None = None,
            parent_content_id: str | None = None, source: str | None = None) -> Observation:
        """Queue one value with its explanation path and parent identity.

        This is the explicit form of the review contract: callers that are not
        building observations from an Unfurl graph still submit all three
        pieces together, so two branches with the same value but different
        evidence cannot collide.
        """
        path = tuple(explanation_path)
        if not path:
            raise ReviewError('explanation_path must contain at least the input step')
        if not all(isinstance(step, ExplanationStep) for step in path):
            raise TypeError('explanation_path must contain ExplanationStep objects')

        sources = (source,) if source else (parser,) if parser else ()
        observation = Observation(
            data_type=data_type, value=value, key=key, parent_id=parent_id,
            explanation_path=path, parser=parser, label=label, hover=hover,
            node_id=node_id, parent_content_id=parent_content_id,
            sources=sources)
        return self.submit(observation)

    def submit_node(self, node, parser: str | None = None,
                    source: str | None = None) -> Observation:
        if self.unfurl is None:
            raise ReviewError('this queue has no Unfurl instance')
        return self.submit(Observation.from_node(
            self.unfurl, node, parser=parser, source=source))

    def submit_nodes(self, nodes, parser: str | None = None) -> tuple[Observation, ...]:
        return tuple(self.submit_node(node, parser=parser) for node in nodes)

    def candidates(self) -> tuple[Observation, ...]:
        """Distinct candidates, sorted by content id rather than arrival order."""
        return tuple(sorted(self._by_content.values(), key=lambda item: item.content_id))

    def history(self) -> tuple[Observation, ...]:
        """Every submitted observation, including ones superseded by a decision."""
        return tuple(self._records)

    def decisions(self) -> tuple[ReviewDecision, ...]:
        return tuple(self._decisions)

    @property
    def accepted_id(self) -> str | None:
        return self._accepted_id

    @property
    def accepted(self) -> Observation | None:
        if self._accepted_id is None:
            return None
        return self._by_content.get(self._accepted_id)

    @property
    def accepted_branch(self) -> ReviewBranch | None:
        observation = self.accepted
        return ReviewBranch(observation) if observation is not None else None

    @property
    def rejected_ids(self) -> tuple[str, ...]:
        return tuple(sorted(self._rejected_ids))

    def get(self, identifier) -> Observation:
        """Look up an observation by content id, node id, or observation."""
        if isinstance(identifier, ReviewBranch):
            identifier = identifier.content_id
        elif isinstance(identifier, Observation):
            for record in self._records:
                if record == identifier:
                    return record
            identifier = identifier.content_id

        if isinstance(identifier, str):
            if identifier in self._by_content:
                return self._by_content[identifier]

            prefix = identifier if identifier.startswith(ID_PREFIX) else ID_PREFIX + identifier
            matches = {content_id: observation
                       for content_id, observation in self._by_content.items()
                       if content_id.startswith(prefix)}
            if len(matches) == 1:
                return next(iter(matches.values()))
            if len(matches) > 1:
                raise AmbiguousBranch(f'content id prefix {identifier!r} matches several branches')
            raise KeyError(identifier)

        if isinstance(identifier, (int, tuple)):
            matches = [
                record for record in self._records
                if record.node_id == identifier or identifier in record.node_ids
            ]
            if len(matches) == 1:
                return matches[0]
            if len(matches) > 1:
                # The same node is normally one observation. If a caller built two
                # records for it, prefer the newest without hiding the older history.
                return matches[-1]
            raise KeyError(identifier)

        raise TypeError(f'unsupported branch identifier: {identifier!r}')

    def find(
            self, *, data_type=UNSET, key=UNSET, value=UNSET,
            parent_id=UNSET, parser=UNSET) -> tuple[Observation, ...]:
        """Candidates matching content fields, still sorted by content id."""
        return tuple(
            observation for observation in self.candidates()
            if observation.matches(
                data_type=data_type, key=key, value=value,
                parent_id=parent_id, parser=parser))

    def _select(
            self, identifier=None, *, data_type=UNSET, key=UNSET, value=UNSET,
            parent_id=UNSET, parser=UNSET) -> Observation:
        if identifier is not None:
            return self.get(identifier)

        if all(item is UNSET for item in (data_type, key, value, parent_id, parser)):
            raise ReviewError('a branch id or at least one content field is required')

        matches = self.find(
            data_type=data_type, key=key, value=value,
            parent_id=parent_id, parser=parser)
        if not matches:
            raise KeyError('no observation matches those content fields')
        if len(matches) > 1:
            raise AmbiguousBranch(
                f'{len(matches)} branches match those content fields; select by content id')
        return matches[0]

    def accept(
            self, identifier=None, *, reviewer: str | None = None,
            note: str | None = None, data_type=UNSET, key=UNSET,
            value=UNSET, parent_id=UNSET, parser=UNSET) -> ReviewDecision:
        """Accept a branch while retaining every earlier observation/decision."""
        observation = self._select(
            identifier, data_type=data_type, key=key, value=value,
            parent_id=parent_id, parser=parser)
        branch = ReviewBranch(observation)

        previous = self._accepted_id
        self._accepted_id = branch.content_id
        self._rejected_ids.discard(branch.content_id)

        decision = ReviewDecision(
            sequence=len(self._decisions) + 1,
            branch=branch,
            previous_branch_id=previous,
            reviewer=reviewer,
            note=note,
            action='accept')
        self._decisions.append(decision)
        return decision

    def reject(
            self, identifier=None, *, reviewer: str | None = None,
            note: str | None = None, data_type=UNSET, key=UNSET,
            value=UNSET, parent_id=UNSET, parser=UNSET) -> ReviewDecision:
        """Record a rejection without deleting the observation."""
        observation = self._select(
            identifier, data_type=data_type, key=key, value=value,
            parent_id=parent_id, parser=parser)
        branch = ReviewBranch(observation)

        previous = self._accepted_id
        self._rejected_ids.add(branch.content_id)
        if self._accepted_id == branch.content_id:
            self._accepted_id = None

        decision = ReviewDecision(
            sequence=len(self._decisions) + 1,
            branch=branch,
            previous_branch_id=previous,
            reviewer=reviewer,
            note=note,
            action='reject')
        self._decisions.append(decision)
        return decision

    def reset(self) -> None:
        """Forget this queue entirely.  Callers normally create a new one instead."""
        self._records.clear()
        self._by_content.clear()
        self._decisions.clear()
        self._accepted_id = None
        self._rejected_ids.clear()

    def to_dict(self, include_aliases: bool = True) -> dict:
        branch = self.accepted_branch
        return {
            'accepted_id': self._accepted_id,
            'rejected_ids': list(self.rejected_ids),
            'candidates': [candidate.to_dict(include_aliases=include_aliases)
                           for candidate in self.candidates()],
            'history': [record.to_dict(include_aliases=include_aliases)
                        for record in self.history()],
            'decisions': [decision.to_dict(include_aliases=include_aliases)
                          for decision in self._decisions],
            'accepted_branch': branch.to_dict(include_aliases=include_aliases)
            if branch is not None else None,
        }


def observation_from_node(unfurl, node, parser: str | None = None,
                          source: str | None = None) -> Observation:
    """Convenience wrapper around :meth:`Observation.from_node`."""
    return Observation.from_node(unfurl, node, parser=parser, source=source)


def trace_to_input(unfurl, node, parser: str | None = None) -> ReviewBranch:
    """Return a branch whose path walks from ``node`` back to the input."""
    return ReviewBranch(Observation.from_node(unfurl, node, parser=parser))
