# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""Read-only assessment of redundant in-toto inspection steps.

The assessor never rewrites a layout or a link. It verifies the layout and its
step links with in-toto's normal verification workflow, extracts review duties
from the signed link byproducts, and then computes the most expensive set of
omittable steps that can be removed without losing release-required coverage.

A review duty is the pair ``(material, duty)``. Its token representation is
``"<material>::<duty>"``. Duties are deliberately *not shareable* across
materials: a receipt that records ``dist/a.whl::license`` cannot discharge
``dist/b.whl::license``. The material must also be present in the signed
link's ``materials`` map, otherwise the claim is rejected as unsupported.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

import securesystemslib.exceptions

from in_toto.exceptions import InvalidMetadata
from in_toto.models.layout import Layout
from in_toto.models.link import Link
from in_toto.models.metadata import Metadata
from in_toto.verifylib import in_toto_verify, load_links_for_layout

_DUTY_BYPRODUCT = "review_duties"
_TOKEN_SEPARATOR = "::"  # noqa: S105 - not a credential


class AssessmentError(ValueError):
    """Raised when an assessment input is malformed or unsupported."""


@dataclass(frozen=True)
class RequiredDuty:
    """A release-required, material-bound evidence duty."""

    material: str
    duty: str

    def __post_init__(self) -> None:
        if not isinstance(self.material, str) or not self.material:
            raise AssessmentError("duty material must be a non-empty string")
        if not isinstance(self.duty, str) or not self.duty:
            raise AssessmentError("duty name must be a non-empty string")
        if _TOKEN_SEPARATOR in self.material:
            raise AssessmentError(
                f"duty material must not contain {_TOKEN_SEPARATOR!r}: "
                f"{self.material!r}"
            )
        if _TOKEN_SEPARATOR in self.duty:
            raise AssessmentError(
                f"duty name must not contain {_TOKEN_SEPARATOR!r}: "
                f"{self.duty!r}"
            )

    @property
    def token(self) -> str:
        """Return the stable ``material::duty`` token."""
        return f"{self.material}{_TOKEN_SEPARATOR}{self.duty}"

    @classmethod
    def from_value(cls, value: Any) -> RequiredDuty:
        """Parse a token string or ``{material, duty}`` object."""
        if isinstance(value, str):
            material, separator, duty = value.partition(_TOKEN_SEPARATOR)
            if not separator:
                raise AssessmentError(
                    "required coverage token must use material::duty: "
                    f"{value!r}"
                )
            return cls(material, duty)

        if isinstance(value, Mapping) and set(value) == {"material", "duty"}:
            return cls(value["material"], value["duty"])

        raise AssessmentError(
            "required coverage entries must be material::duty strings or "
            f"{{material, duty}} objects, got {value!r}"
        )


@dataclass(frozen=True)
class OmissionPolicy:
    """Caller-supplied costs and release coverage requirements."""

    omittable: Mapping[str, Decimal]
    required_coverage: frozenset[RequiredDuty]

    def __post_init__(self) -> None:
        for name, cost in self.omittable.items():
            if not isinstance(name, str) or not name:
                raise AssessmentError("omittable step names must be non-empty")
            if not isinstance(cost, Decimal):
                raise AssessmentError("omittable costs must be Decimal values")
            if not cost.is_finite() or cost < 0:
                raise AssessmentError(
                    f"omittable cost for {name!r} must be finite and >= 0"
                )

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> OmissionPolicy:
        """Build a policy from its JSON-compatible representation."""
        if not isinstance(data, Mapping):
            raise AssessmentError("policy must be a JSON object")
        unexpected = set(data) - {"omittable", "required_coverage"}
        if unexpected:
            raise AssessmentError(
                "unknown policy field(s): " + ", ".join(sorted(unexpected))
            )

        omittable_data = data.get("omittable", {})
        if not isinstance(omittable_data, Mapping):
            raise AssessmentError("policy.omittable must be an object")

        omittable: dict[str, Decimal] = {}
        for name, value in omittable_data.items():
            omittable[name] = _parse_cost(name, value)

        coverage_data = data.get("required_coverage", [])
        if isinstance(coverage_data, (str, bytes)) or not isinstance(
            coverage_data, (list, tuple, set, frozenset)
        ):
            raise AssessmentError(
                "policy.required_coverage must be a list of duties"
            )
        required = frozenset(
            RequiredDuty.from_value(value) for value in coverage_data
        )

        return cls(omittable=omittable, required_coverage=required)

    @classmethod
    def from_json_file(cls, path: str | Path) -> OmissionPolicy:
        """Load a policy from a JSON file."""
        with open(path, encoding="utf8") as file_object:
            return cls.from_dict(json.load(file_object))


@dataclass(frozen=True)
class Decision:
    """The assessment decision for a single layout step."""

    step: str
    action: str
    cost: Decimal | None
    reasons: tuple[str, ...]


@dataclass(frozen=True)
class Assessment:
    """Result of a read-only omission assessment."""

    status: str
    verified: bool
    deletions: tuple[Decision, ...]
    retentions: tuple[Decision, ...]
    required_coverage: tuple[str, ...]
    missing_coverage: tuple[str, ...]
    total_omittable_cost: Decimal
    deleted_cost: Decimal
    retained_cost: Decimal
    diagnostics: tuple[str, ...]

    @property
    def ok(self) -> bool:
        """Return whether the layout verified and a deletion set was found."""
        return self.status == "ok"

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-compatible representation of the assessment."""
        return {
            "status": self.status,
            "verified": self.verified,
            "deletions": [_decision_to_dict(item) for item in self.deletions],
            "retentions": [_decision_to_dict(item) for item in self.retentions],
            "required_coverage": list(self.required_coverage),
            "missing_coverage": list(self.missing_coverage),
            "costs": {
                "omittable": _cost_to_json(self.total_omittable_cost),
                "deleted": _cost_to_json(self.deleted_cost),
                "retained": _cost_to_json(self.retained_cost),
            },
            "diagnostics": list(self.diagnostics),
        }


@dataclass(frozen=True)
class _StepEvidence:
    """Verified evidence for one layout step."""

    name: str
    duties: frozenset[str]
    opaque: bool


@dataclass(frozen=True)
class _Candidate:
    """An omittable step and the subset of residual coverage it provides."""

    name: str
    cost: Decimal
    duties: frozenset[str]


def _parse_cost(name: str, value: Any) -> Decimal:
    """Parse a non-negative finite cost without going through binary float."""
    if isinstance(value, bool):
        raise AssessmentError(f"omittable cost for {name!r} must be numeric")
    if isinstance(value, (int, float, Decimal)):
        raw = str(value)
    elif isinstance(value, str):
        raw = value
    else:
        raise AssessmentError(f"omittable cost for {name!r} must be numeric")

    try:
        cost = Decimal(raw)
    except InvalidOperation as exc:
        raise AssessmentError(
            f"omittable cost for {name!r} is not a number: {value!r}"
        ) from exc

    if not cost.is_finite() or cost < 0:
        raise AssessmentError(
            f"omittable cost for {name!r} must be finite and >= 0"
        )
    return cost


def _cost_to_json(cost: Decimal) -> int | float | str:
    """Render a Decimal as an integer when exact, otherwise as a float."""
    if cost == cost.to_integral_value():
        return int(cost)
    return float(cost)


def _decision_to_dict(decision: Decision) -> dict[str, Any]:
    """Render one decision as JSON-compatible data."""
    return {
        "step": decision.step,
        "action": decision.action,
        "cost": (
            None if decision.cost is None else _cost_to_json(decision.cost)
        ),
        "reasons": list(decision.reasons),
    }


def _validate_policy_steps(layout: Layout, policy: OmissionPolicy) -> None:
    """Reject caller registrations that do not name a layout step."""
    step_names = {step.name for step in layout.steps}
    unknown = set(policy.omittable) - step_names
    if unknown:
        raise AssessmentError(
            "omittable registration names unknown step(s): "
            + ", ".join(sorted(unknown))
        )


def _parse_claims(link: Link) -> tuple[frozenset[str], bool, tuple[str, ...]]:
    """Extract supported duties from one verified link.

    Returns the supported token set, whether the receipt is opaque (so that
    omission cannot be justified), and human-readable diagnostics.
    """
    raw_claims = link.byproducts.get(_DUTY_BYPRODUCT)
    if raw_claims is None:
        return frozenset(), False, ()

    if not isinstance(raw_claims, list):
        return (
            frozenset(),
            True,
            (f"step {link.name!r} has a non-list review_duties byproduct",),
        )

    supported: set[str] = set()
    diagnostics: list[str] = []
    opaque = False
    for claim in raw_claims:
        if not isinstance(claim, Mapping) or set(claim) != {"material", "duty"}:
            opaque = True
            diagnostics.append(
                f"step {link.name!r} has a malformed review duty: {claim!r}"
            )
            continue

        try:
            duty = RequiredDuty(claim["material"], claim["duty"])
        except AssessmentError as exc:
            opaque = True
            diagnostics.append(f"step {link.name!r}: {exc}")
            continue

        if duty.material not in link.materials:
            opaque = True
            diagnostics.append(
                f"step {link.name!r} claims {duty.token!r} but does not "
                "record that material; claim rejected"
            )
            continue

        supported.add(duty.token)

    return frozenset(supported), opaque, tuple(diagnostics)


def _collect_evidence(
    layout: Layout, steps_metadata: Mapping[str, Mapping[str, Metadata]]
) -> tuple[dict[str, _StepEvidence], tuple[str, ...]]:
    """Collect materially supported duties from all links for each step."""
    evidence: dict[str, _StepEvidence] = {}
    diagnostics: list[str] = []
    for step in layout.steps:
        claims_per_link: list[frozenset[str]] = []
        opaque = False
        for metadata in steps_metadata.get(step.name, {}).values():
            payload = metadata.get_payload()
            if not isinstance(payload, Link):
                opaque = True
                diagnostics.append(
                    f"step {step.name!r} is backed by a sublayout, not a "
                    "link; its review duties cannot be assessed read-only"
                )
                continue

            if payload.name != step.name:
                opaque = True
                diagnostics.append(
                    f"step {step.name!r} has a link named {payload.name!r}; "
                    "name mismatch makes the receipt opaque"
                )

            duties, link_opaque, link_diagnostics = _parse_claims(payload)
            claims_per_link.append(duties)
            opaque = opaque or link_opaque
            diagnostics.extend(link_diagnostics)

        if not claims_per_link:
            duties = frozenset()
        else:
            duties = frozenset.intersection(*claims_per_link)
            if len(set(claims_per_link)) > 1:
                diagnostics.append(
                    f"step {step.name!r} links disagree on review duties; "
                    "only the intersection is trusted"
                )

        evidence[step.name] = _StepEvidence(step.name, duties, opaque)

    return evidence, tuple(diagnostics)


def _minimum_cost_cover(
    candidates: tuple[_Candidate, ...], required: frozenset[str]
) -> tuple[Decimal, tuple[str, ...]] | None:
    """Return the exact minimum-cost cover of required tokens.

    The solver branches on the first uncovered token. The state is the set of
    still-uncovered tokens, so the search is memoized and remains exact for the
    small layouts this read-only assessor is meant for.
    """
    if not required:
        return Decimal(0), ()

    ordered_tokens = tuple(sorted(required))
    token_bits = {
        token: 1 << index for index, token in enumerate(ordered_tokens)
    }
    candidate_bits = tuple(
        (
            candidate,
            sum(token_bits[token] for token in candidate.duties & required),
        )
        for candidate in candidates
        if candidate.duties & required
    )
    full_mask = (1 << len(ordered_tokens)) - 1
    memo: dict[int, tuple[Decimal, tuple[str, ...]] | None] = {
        0: (Decimal(0), ())
    }

    def solve(mask: int) -> tuple[Decimal, tuple[str, ...]] | None:
        if mask in memo:
            return memo[mask]

        lowest_bit = mask & -mask
        best: tuple[Decimal, tuple[str, ...]] | None = None
        for candidate, bits in candidate_bits:
            if not bits & lowest_bit:
                continue
            remainder = solve(mask & ~bits)
            if remainder is None:
                continue
            option = (
                candidate.cost + remainder[0],
                (candidate.name,) + remainder[1],
            )
            if best is None or _cover_key(option) < _cover_key(best):
                best = option

        memo[mask] = best
        return best

    return solve(full_mask)


def _cover_key(
    option: tuple[Decimal, tuple[str, ...]],
) -> tuple[Decimal, int, tuple[str, ...]]:
    """Order covers by cost, then by fewer retained steps, then by name."""
    return option[0], len(option[1]), option[1]


def _retain_all(
    layout: Layout,
    policy: OmissionPolicy,
    reason: str,
    evidence: Mapping[str, _StepEvidence] | None = None,
) -> tuple[Decision, ...]:
    """Build conservative retention decisions for every step."""
    decisions: list[Decision] = []
    for step in layout.steps:
        cost = policy.omittable.get(step.name)
        if cost is None:
            decisions.append(
                Decision(
                    step.name,
                    "retain",
                    None,
                    ("not registered as omittable",),
                )
            )
            continue

        reasons = [reason]
        if evidence is not None and evidence[step.name].opaque:
            reasons.append("receipt evidence is opaque or malformed")
        decisions.append(Decision(step.name, "retain", cost, tuple(reasons)))

    return tuple(decisions)


def _load_layout(
    layout_path: str | Path,
) -> tuple[Metadata, Layout]:
    """Load a layout and reject the wrong metadata type."""
    try:
        metadata = Metadata.load(layout_path)
        payload = metadata.get_payload()
    except (OSError, InvalidMetadata, ValueError) as exc:
        raise AssessmentError(f"cannot load layout: {exc}") from exc

    if not isinstance(payload, Layout):
        raise AssessmentError("layout metadata does not contain a layout")
    return metadata, payload


def _verification_failed(
    layout: Layout,
    policy: OmissionPolicy,
    total_omittable: Decimal,
    required_tokens: tuple[str, ...],
    exc: Exception,
) -> Assessment:
    """Return the conservative result for failed layout/link verification."""
    detail = f"{type(exc).__name__}: {exc}"
    return Assessment(
        status="verification_failed",
        verified=False,
        deletions=(),
        retentions=_retain_all(
            layout,
            policy,
            f"layout/link verification failed ({detail}); omission cannot be "
            "certified",
        ),
        required_coverage=required_tokens,
        missing_coverage=required_tokens,
        total_omittable_cost=total_omittable,
        deleted_cost=Decimal(0),
        retained_cost=total_omittable,
        diagnostics=(detail,),
    )


def _split_evidence(
    layout: Layout,
    policy: OmissionPolicy,
    evidence: Mapping[str, _StepEvidence],
) -> tuple[set[str], set[str], set[str], tuple[_Candidate, ...]]:
    """Split fixed, opaque-forced, and selectable evidence."""
    fixed_names = {
        step.name for step in layout.steps if step.name not in policy.omittable
    }
    forced_names = {
        name
        for name, item in evidence.items()
        if item.opaque and name in policy.omittable
    }
    fixed_coverage: set[str] = set()
    for name in fixed_names | forced_names:
        fixed_coverage.update(evidence[name].duties)

    candidates = tuple(
        _Candidate(
            name=name,
            cost=policy.omittable[name],
            duties=evidence[name].duties - fixed_coverage,
        )
        for name in sorted(policy.omittable)
        if name not in forced_names and name not in fixed_names
    )
    return fixed_names, forced_names, fixed_coverage, candidates


def _missing_coverage(
    required: frozenset[str], candidates: tuple[_Candidate, ...]
) -> tuple[str, ...]:
    """Return required tokens that no candidate or fixed evidence covers."""
    provided: set[str] = set()
    for candidate in candidates:
        provided.update(candidate.duties)
    return tuple(sorted(required - provided))


def _evidence_shortfall(  # noqa: PLR0913
    layout: Layout,
    policy: OmissionPolicy,
    evidence: Mapping[str, _StepEvidence],
    total_omittable: Decimal,
    required_tokens: tuple[str, ...],
    missing: tuple[str, ...],
    diagnostics: list[str],
) -> Assessment:
    """Return no deletions when release coverage cannot be proven."""
    gap = ", ".join(missing)
    diagnostics.append(
        "release-required coverage has no verified, material-bound receipt: "
        + gap
    )
    return Assessment(
        status="evidence_insufficient",
        verified=True,
        deletions=(),
        retentions=_retain_all(
            layout,
            policy,
            f"evidence gap for {gap}; conservative retention until release "
            "coverage is proven",
            evidence,
        ),
        required_coverage=required_tokens,
        missing_coverage=missing,
        total_omittable_cost=total_omittable,
        deleted_cost=Decimal(0),
        retained_cost=total_omittable,
        diagnostics=tuple(diagnostics),
    )


def _decision_for_retained(  # noqa: PLR0913
    name: str,
    cost: Decimal,
    evidence: Mapping[str, _StepEvidence],
    retained_omittable: set[str],
    forced_names: set[str],
    fixed_coverage: set[str],
    required_tokens: set[str],
) -> Decision:
    """Explain why one omittable step is retained in the chosen cover."""
    if name in forced_names:
        return Decision(
            name,
            "retain",
            cost,
            (
                "receipt evidence is opaque or malformed; omission cannot be "
                "certified",
            ),
        )

    others: set[str] = set(fixed_coverage)
    for other in retained_omittable - {name}:
        others.update(evidence[other].duties)
    unique = sorted(evidence[name].duties & (required_tokens - others))
    if unique:
        return Decision(
            name,
            "retain",
            cost,
            ("sole retained verified source for: " + ", ".join(unique),),
        )
    return Decision(
        name,
        "retain",
        cost,
        ("selected as the cheapest verified cover for residual coverage",),
    )


def _optimal_decisions(  # noqa: PLR0913
    layout: Layout,
    policy: OmissionPolicy,
    evidence: Mapping[str, _StepEvidence],
    fixed_coverage: set[str],
    forced_names: set[str],
    kept_names: tuple[str, ...],
    required_tokens: set[str],
) -> tuple[tuple[Decision, ...], tuple[Decision, ...]]:
    """Build retention and deletion decisions for the chosen cover."""
    kept = set(kept_names)
    retained_omittable = kept | forced_names
    deleted_names = set(policy.omittable) - retained_omittable
    retained: list[Decision] = []
    deleted: list[Decision] = []

    for step in layout.steps:
        name = step.name
        cost = policy.omittable.get(name)
        if cost is None:
            duties = sorted(evidence[name].duties & required_tokens)
            reasons = ["not registered as omittable"]
            if duties:
                reasons.append("fixed evidence covers: " + ", ".join(duties))
            retained.append(Decision(name, "retain", None, tuple(reasons)))
        elif name in deleted_names:
            deleted.append(
                Decision(
                    name,
                    "delete",
                    cost,
                    (
                        "all release-required duties remain covered by "
                        "verified retained receipts",
                    ),
                )
            )
        else:
            retained.append(
                _decision_for_retained(
                    name,
                    cost,
                    evidence,
                    retained_omittable,
                    forced_names,
                    fixed_coverage,
                    required_tokens,
                )
            )

    return tuple(retained), tuple(deleted)


def _verified_assessment(
    layout: Layout,
    policy: OmissionPolicy,
    link_dir_path: str | Path,
    total_omittable: Decimal,
    required_tokens: tuple[str, ...],
) -> Assessment:
    """Assess omission candidates after layout and links have verified."""
    steps_metadata = load_links_for_layout(layout, str(link_dir_path))
    evidence, evidence_diagnostics = _collect_evidence(layout, steps_metadata)
    diagnostics = list(evidence_diagnostics)
    _fixed_names, forced_names, fixed_coverage, candidates = _split_evidence(
        layout, policy, evidence
    )
    residual = frozenset(required_tokens) - fixed_coverage
    missing = _missing_coverage(residual, candidates)
    if missing:
        return _evidence_shortfall(
            layout,
            policy,
            evidence,
            total_omittable,
            required_tokens,
            missing,
            diagnostics,
        )

    cover = _minimum_cost_cover(candidates, residual)
    if cover is None:  # pragma: no cover - _missing_coverage is stronger
        raise AssessmentError("internal error: no cover despite providers")

    kept_cost, kept_names = cover
    retained, deleted = _optimal_decisions(
        layout,
        policy,
        evidence,
        fixed_coverage,
        forced_names,
        kept_names,
        set(required_tokens),
    )
    deleted_cost = sum(
        (item.cost for item in deleted if item.cost is not None), Decimal(0)
    )
    retained_cost = kept_cost + sum(
        (policy.omittable[name] for name in forced_names), Decimal(0)
    )
    return Assessment(
        status="ok",
        verified=True,
        deletions=deleted,
        retentions=retained,
        required_coverage=required_tokens,
        missing_coverage=(),
        total_omittable_cost=total_omittable,
        deleted_cost=deleted_cost,
        retained_cost=retained_cost,
        diagnostics=tuple(diagnostics),
    )


def assess(
    layout_path: str | Path,
    link_dir_path: str | Path,
    layout_key_dict: Mapping[str, Mapping[str, Any]],
    policy: OmissionPolicy,
) -> Assessment:
    """Verify in-toto evidence and select the maximum-cost safe omission set.

    The function only reads metadata. It never rewrites the layout or links,
    and it disables persisted inspection links during verification.
    """
    metadata, layout = _load_layout(layout_path)
    if layout.inspect:
        raise AssessmentError(
            "layout declares dynamic inspections; they have no persisted link "
            "receipts and would execute commands during verification, so a "
            "read-only assessment cannot accept them"
        )
    _validate_policy_steps(layout, policy)
    total_omittable = sum(policy.omittable.values(), Decimal(0))
    required_tokens = tuple(
        sorted(item.token for item in policy.required_coverage)
    )

    try:
        in_toto_verify(
            metadata,
            dict(layout_key_dict),
            link_dir_path=str(link_dir_path),
            persist_inspection_links=False,
        )
    except (
        securesystemslib.exceptions.Error,
        OSError,
        ValueError,
        KeyError,
        TypeError,
    ) as exc:
        return _verification_failed(
            layout, policy, total_omittable, required_tokens, exc
        )

    return _verified_assessment(
        layout, policy, link_dir_path, total_omittable, required_tokens
    )


def render_text(assessment: Assessment) -> str:
    """Render a human-readable assessment report."""
    lines = [
        f"status: {assessment.status}",
        f"layout and links verified: {assessment.verified}",
        "required coverage: "
        + (", ".join(assessment.required_coverage) or "none"),
    ]
    if assessment.missing_coverage:
        lines.append(
            "missing coverage: " + ", ".join(assessment.missing_coverage)
        )

    lines.append(
        f"deletion set (total {_display_cost(assessment.deleted_cost)}):"
    )
    if assessment.deletions:
        lines.extend(
            [
                f"  {decision.step} ({_display_cost(decision.cost)}): "
                + "; ".join(decision.reasons)
                for decision in assessment.deletions
            ]
        )
    else:
        lines.append("  none")

    lines.append("retained:")
    for decision in assessment.retentions:
        cost = (
            "fixed" if decision.cost is None else _display_cost(decision.cost)
        )
        lines.append(
            f"  {decision.step} ({cost}): " + "; ".join(decision.reasons)
        )

    lines.append(
        "costs: omittable "
        f"{_display_cost(assessment.total_omittable_cost)}, deleted "
        f"{_display_cost(assessment.deleted_cost)}, retained "
        f"{_display_cost(assessment.retained_cost)}"
    )
    if assessment.diagnostics:
        lines.append("diagnostics:")
        lines.extend(f"  {item}" for item in assessment.diagnostics)
    return "\n".join(lines)


def _display_cost(cost: Decimal | None) -> str:
    """Render a cost for text output."""
    if cost is None:
        return "n/a"
    return format(cost, "f")
