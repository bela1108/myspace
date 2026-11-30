from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping

import networkx


def _as_frozenset(values: Iterable[str] | str | None) -> frozenset[str]:
    if values is None:
        return frozenset()
    if isinstance(values, str):
        return frozenset({values})
    return frozenset(str(value) for value in values)


@dataclass(frozen=True)
class ParseHypothesis:
    hypothesis_id: str
    description: str = ""
    mutex_group: str | None = None
    conflicts: frozenset[str] = field(default_factory=frozenset)

    def __post_init__(self) -> None:
        if not self.hypothesis_id:
            raise ValueError("hypothesis_id is required")
        object.__setattr__(self, "conflicts", _as_frozenset(self.conflicts))


@dataclass(frozen=True)
class LicensedEvidence:
    evidence_id: str
    source: str
    license_id: str
    allowed_scopes: frozenset[str] = field(default_factory=frozenset)
    description: str = ""

    def __post_init__(self) -> None:
        if not self.evidence_id:
            raise ValueError("evidence_id is required")
        if not self.source:
            raise ValueError("evidence source is required")
        if not self.license_id:
            raise ValueError("license_id is required for external corroboration")
        object.__setattr__(self, "allowed_scopes", _as_frozenset(self.allowed_scopes))
        if not self.allowed_scopes:
            raise ValueError("allowed_scopes is required for licensed corroboration")


@dataclass(frozen=True)
class Observation:
    observation_id: str
    address_field: str
    label: str
    hypotheses: frozenset[str]
    evidence_ids: frozenset[str] = field(default_factory=frozenset)
    parser_supported: bool = True


class OfflineHypothesisGraph:
    """A small, explicitly scoped graph for offline parser ambiguity.

    The graph never fetches evidence. External corroboration is supplied as local,
    already-collected records with a license identifier and scopes. A query receives
    the licenses that may be used for that output and fails closed when a required
    record is outside that permission set.
    """

    def __init__(self, address_field: str | None = None):
        self.address_field = address_field
        self.graph = networkx.DiGraph()
        self.hypotheses: dict[str, ParseHypothesis] = {}
        self.evidence: dict[str, LicensedEvidence] = {}
        self.observations: dict[str, Observation] = {}
        if address_field is not None:
            self.graph.add_node(address_field, node_type="address-field")

    def declare_hypothesis(
            self, hypothesis_id: str | ParseHypothesis, description: str = "",
            mutex_group: str | None = None, conflicts: Iterable[str] | None = None) -> ParseHypothesis:
        if isinstance(hypothesis_id, ParseHypothesis):
            hypothesis = hypothesis_id
        else:
            hypothesis = ParseHypothesis(
                hypothesis_id=hypothesis_id,
                description=description,
                mutex_group=mutex_group,
                conflicts=_as_frozenset(conflicts))

        if hypothesis.hypothesis_id in self.hypotheses:
            raise ValueError(f"hypothesis {hypothesis.hypothesis_id!r} is already declared")

        self.hypotheses[hypothesis.hypothesis_id] = hypothesis
        return hypothesis

    def declare_evidence(
            self, evidence_id: str | LicensedEvidence, source: str | None = None,
            license_id: str | None = None, allowed_scopes: Iterable[str] | str | None = None,
            description: str = "") -> LicensedEvidence:
        if isinstance(evidence_id, LicensedEvidence):
            evidence = evidence_id
        else:
            evidence = LicensedEvidence(
                evidence_id=evidence_id,
                source=source or "",
                license_id=license_id or "",
                allowed_scopes=allowed_scopes or (),
                description=description)

        if evidence.evidence_id in self.evidence:
            raise ValueError(f"evidence {evidence.evidence_id!r} is already declared")

        self.evidence[evidence.evidence_id] = evidence
        return evidence

    def add_observation(
            self, observation_id: str, label: str, hypotheses: Iterable[str] | str,
            address_field: str | None = None, evidence_ids: Iterable[str] | str | None = None,
            parser_supported: bool = True, source_node: str | None = None,
            target_node: str | None = None) -> Observation:
        field_name = address_field or self.address_field
        if not field_name:
            raise ValueError("address_field is required")
        if observation_id in self.observations:
            raise ValueError(f"observation {observation_id!r} is already declared")

        hypothesis_ids = _as_frozenset(hypotheses)
        if not hypothesis_ids:
            raise ValueError("an observation must be supported by at least one hypothesis")
        unknown_hypotheses = hypothesis_ids.difference(self.hypotheses)
        if unknown_hypotheses:
            raise ValueError(f"undeclared hypotheses: {sorted(unknown_hypotheses)}")

        evidence_id_set = _as_frozenset(evidence_ids)
        unknown_evidence = evidence_id_set.difference(self.evidence)
        if unknown_evidence:
            raise ValueError(f"undeclared evidence: {sorted(unknown_evidence)}")

        observation = Observation(
            observation_id=observation_id,
            address_field=field_name,
            label=label,
            hypotheses=hypothesis_ids,
            evidence_ids=evidence_id_set,
            parser_supported=parser_supported)
        self.observations[observation_id] = observation

        source = source_node or field_name
        target = target_node or observation_id
        self.graph.add_node(source, node_type="address-field")
        self.graph.add_node(
            target, node_type="observation", observation_id=observation_id, label=label)
        self.graph.add_edge(
            source, target,
            hypotheses=hypothesis_ids,
            evidence_ids=evidence_id_set,
            parser_supported=parser_supported)
        return observation

    def are_mutex(self, left_id: str, right_id: str) -> bool:
        if left_id == right_id:
            return False
        left = self.hypotheses[left_id]
        right = self.hypotheses[right_id]
        if left.mutex_group and left.mutex_group == right.mutex_group:
            return True
        return right_id in left.conflicts or left_id in right.conflicts

    def _evidence_is_permitted(self, evidence: LicensedEvidence, observation: Observation,
                               hypothesis_id: str, licenses: frozenset[str]) -> bool:
        if evidence.license_id not in licenses:
            return False

        permitted_scopes = {
            "global",
            f"field:{observation.address_field}",
            f"hypothesis:{hypothesis_id}",
            f"label:{observation.label}",
        }
        return bool(evidence.allowed_scopes.intersection(permitted_scopes))

    def supports_observation(self, observation_id: str, hypothesis_id: str,
                             licenses: Iterable[str] | str | None = None,
                             require_evidence: bool = False) -> bool:
        observation = self.observations[observation_id]
        if hypothesis_id not in observation.hypotheses:
            return False

        license_set = _as_frozenset(licenses)
        if not observation.parser_supported and not observation.evidence_ids:
            return False
        if require_evidence and not observation.evidence_ids:
            return False

        for evidence_id in observation.evidence_ids:
            evidence = self.evidence[evidence_id]
            if not self._evidence_is_permitted(evidence, observation, hypothesis_id, license_set):
                return False

        return True

    def interpretations_for_observation(
            self, observation_id: str, licenses: Iterable[str] | str | None = None,
            require_evidence: bool = False) -> list[str]:
        observation = self.observations[observation_id]
        return sorted(
            hypothesis_id for hypothesis_id in observation.hypotheses
            if self.supports_observation(observation_id, hypothesis_id, licenses, require_evidence))

    def observation_support(
            self, licenses: Iterable[str] | str | None = None,
            require_evidence: bool = False) -> dict[str, list[str]]:
        return {
            observation_id: self.interpretations_for_observation(
                observation_id, licenses=licenses, require_evidence=require_evidence)
            for observation_id in sorted(self.observations)
        }

    def labels_for_hypothesis(
            self, hypothesis_id: str, licenses: Iterable[str] | str | None = None,
            require_evidence: bool = False) -> list[str]:
        labels = {
            observation.label
            for observation in self.observations.values()
            if self.supports_observation(
                observation.observation_id, hypothesis_id, licenses, require_evidence)
        }
        return sorted(labels)

    def common_labels(
            self, licenses: Iterable[str] | str | None = None,
            require_evidence: bool = False) -> list[str]:
        if not self.hypotheses:
            return []
        label_sets = [
            set(self.labels_for_hypothesis(
                hypothesis_id, licenses=licenses, require_evidence=require_evidence))
            for hypothesis_id in sorted(self.hypotheses)
        ]
        return sorted(set.intersection(*label_sets))

    def hypothesis_dependent_labels(
            self, licenses: Iterable[str] | str | None = None,
            require_evidence: bool = False) -> dict[str, list[str]]:
        common = set(self.common_labels(licenses=licenses, require_evidence=require_evidence))
        return {
            hypothesis_id: sorted(set(
                self.labels_for_hypothesis(
                    hypothesis_id, licenses=licenses, require_evidence=require_evidence)
            ).difference(common))
            for hypothesis_id in sorted(self.hypotheses)
        }

    def view(self, hypothesis_id: str, licenses: Iterable[str] | str | None = None,
             require_evidence: bool = False) -> dict[str, Any]:
        if hypothesis_id not in self.hypotheses:
            raise KeyError(hypothesis_id)

        observations = [
            observation for observation in self.observations.values()
            if self.supports_observation(
                observation.observation_id, hypothesis_id, licenses, require_evidence)
        ]
        node_ids = set()
        edges = []
        for source, target, edge_data in self.graph.edges(data=True):
            if hypothesis_id not in edge_data["hypotheses"]:
                continue
            target_observation = self.graph.nodes[target].get("observation_id")
            if target_observation and not self.supports_observation(
                    target_observation, hypothesis_id, licenses, require_evidence):
                continue
            node_ids.update((source, target))
            edges.append({
                "from": source,
                "to": target,
                "hypothesis": hypothesis_id,
                "evidence_ids": sorted(edge_data["evidence_ids"]),
            })

        return {
            "hypothesis": hypothesis_id,
            "nodes": [self.graph.nodes[node_id] | {"id": node_id} for node_id in sorted(node_ids)],
            "edges": edges,
            "labels": sorted(observation.label for observation in observations),
            "observations": [observation.observation_id for observation in observations],
        }

    def views(self, licenses: Iterable[str] | str | None = None,
              require_evidence: bool = False) -> dict[str, dict[str, Any]]:
        return {
            hypothesis_id: self.view(
                hypothesis_id, licenses=licenses, require_evidence=require_evidence)
            for hypothesis_id in sorted(self.hypotheses)
        }


OfflineGraphQuery = OfflineHypothesisGraph


def build_offline_hypothesis_graph(
        address_field: str, hypotheses: Iterable[str | ParseHypothesis | Mapping[str, Any]],
        observations: Iterable[Mapping[str, Any]],
        evidence: Iterable[LicensedEvidence | Mapping[str, Any]] | None = None,
        mutex_group: str | None = None) -> OfflineHypothesisGraph:
    graph = OfflineHypothesisGraph(address_field=address_field)

    for item in hypotheses:
        if isinstance(item, ParseHypothesis):
            graph.declare_hypothesis(item)
        elif isinstance(item, Mapping):
            graph.declare_hypothesis(**item)
        else:
            graph.declare_hypothesis(item, mutex_group=mutex_group)

    for item in evidence or ():
        if isinstance(item, LicensedEvidence):
            graph.declare_evidence(item)
        else:
            graph.declare_evidence(**item)

    for item in observations:
        graph.add_observation(**item)

    return graph


def query_offline_graph(
        graph: OfflineHypothesisGraph, licenses: Iterable[str] | str | None = None,
        require_evidence: bool = False) -> dict[str, Any]:
    return {
        "observations": graph.observation_support(
            licenses=licenses, require_evidence=require_evidence),
        "common_labels": graph.common_labels(
            licenses=licenses, require_evidence=require_evidence),
        "hypothesis_dependent_labels": graph.hypothesis_dependent_labels(
            licenses=licenses, require_evidence=require_evidence),
        "views": graph.views(licenses=licenses, require_evidence=require_evidence),
    }


__all__ = [
    "LicensedEvidence",
    "Observation",
    "OfflineGraphQuery",
    "OfflineHypothesisGraph",
    "ParseHypothesis",
    "build_offline_hypothesis_graph",
    "query_offline_graph",
]
