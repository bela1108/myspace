"""Tests for rfc3986.annotations: component semantics, propagation,
removal authority and review reports."""

import dataclasses
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

from rfc3986 import annotations as ann
from rfc3986.annotations import Actor
from rfc3986.annotations import Annotation
from rfc3986.annotations import AnnotationDecision
from rfc3986.annotations import AnnotationError
from rfc3986.annotations import AnnotationLedger
from rfc3986.annotations import AnnotationNotFound
from rfc3986.annotations import AnnotationRevocationDenied
from rfc3986.annotations import AnnotationSource
from rfc3986.annotations import AnnotatedURIReference
from rfc3986.annotations import ChainStep
from rfc3986.annotations import Component
from rfc3986.annotations import PermissionEvent
from rfc3986.annotations import RemovalPolicy
from rfc3986.annotations import ReviewChain
from rfc3986.annotations import ReviewReport
from rfc3986.annotations import Revocation
from rfc3986.annotations import annotate
from rfc3986.annotations import component_semantics
from rfc3986.annotations import evaluate_annotation
from rfc3986.annotations import propagate_annotations
from rfc3986.annotations import read_target_value
from rfc3986.exceptions import RFC3986Exception
from rfc3986.iri import IRIReference
from rfc3986.uri import URIReference

REPO_ROOT = Path(__file__).resolve().parent.parent
DEMO_SCRIPT = REPO_ROOT / "demo" / "archive_annotation_review.py"
BACKSLASH = chr(92)


def make_source(
    actor="lin.archivist",
    role="archivist",
    approval_id="ARC-1",
    **kwargs,
):
    kwargs.setdefault("timestamp", "2026-12-05T00:00:00+08:00")
    return AnnotationSource(
        actor=actor, role=role, approval_id=approval_id, **kwargs
    )


def make_annotation(
    annotation_id="a1",
    component=Component.SCHEME,
    note="a reviewed note",
    binding="https",
    selector=None,
    source=None,
    **kwargs,
):
    return Annotation(
        id=annotation_id,
        component=component,
        note=note,
        source=source or make_source(),
        binding=binding,
        selector=selector,
        **kwargs,
    )


URL_ALL = (
    "https://lin:secret@archive.example:8443/records/2026/py140-019/demo"
    "?review=approved&case=py140-019#decision"
)


def all_component_annotations():
    return (
        make_annotation("scheme", Component.SCHEME, binding="https"),
        make_annotation(
            "authority",
            Component.AUTHORITY,
            binding="lin:secret@archive.example:8443",
        ),
        make_annotation("userinfo", Component.USERINFO, binding="lin:secret"),
        make_annotation("host", Component.HOST, binding="archive.example"),
        make_annotation("port", Component.PORT, binding="8443"),
        make_annotation(
            "path",
            Component.PATH,
            binding="/records/2026/py140-019/demo",
        ),
        make_annotation(
            "case-segment",
            Component.PATH,
            selector="3",
            binding="py140-019",
        ),
        make_annotation(
            "query-review",
            Component.QUERY,
            selector="review",
            binding="approved",
        ),
        make_annotation("fragment", Component.FRAGMENT, binding="decision"),
    )


# ---------------------------------------------------------------------------
# Component semantics and target reading
# ---------------------------------------------------------------------------


def test_component_enum_values_and_semantics():
    assert Component("scheme") is Component.SCHEME
    assert Component.PORT.value == "port"
    semantics = component_semantics(Component.HOST)
    assert semantics.parent is Component.AUTHORITY
    assert Component.PORT in component_semantics(Component.AUTHORITY).affected_targets
    assert component_semantics("query").component is Component.QUERY


def test_read_target_value_for_all_components():
    ref = URIReference.from_string(URL_ALL)
    expected = {
        Component.SCHEME: (True, "https"),
        Component.AUTHORITY: (True, "lin:secret@archive.example:8443"),
        Component.USERINFO: (True, "lin:secret"),
        Component.HOST: (True, "archive.example"),
        Component.PORT: (True, "8443"),
        Component.PATH: (True, "/records/2026/py140-019/demo"),
        Component.QUERY: (True, "review=approved&case=py140-019"),
        Component.FRAGMENT: (True, "decision"),
    }
    for component, expected_value in expected.items():
        assert read_target_value(ref, component) == expected_value


def test_read_path_selector_indices_and_literals():
    ref = URIReference.from_string("https://example.com/a/b/c")
    assert read_target_value(ref, Component.PATH, "0") == (True, "")
    assert read_target_value(ref, Component.PATH, "1") == (True, "a")
    assert read_target_value(ref, Component.PATH, "2") == (True, "b")
    assert read_target_value(ref, Component.PATH, "9") == (False, None)
    assert read_target_value(ref, Component.PATH, "b") == (True, "b")
    assert read_target_value(ref, Component.PATH, "missing") == (False, None)


def test_read_query_selector_handles_blank_value_and_missing():
    ref = URIReference.from_string("https://example.com/p?flag&a=b")
    assert read_target_value(ref, Component.QUERY, "flag") == (True, "")
    assert read_target_value(ref, Component.QUERY, "a") == (True, "b")
    assert read_target_value(ref, Component.QUERY, "nope") == (False, None)
    assert read_target_value(URIReference.from_string("about:"), Component.QUERY) == (
        False,
        None,
    )
    empty_pairs = URIReference.from_string("https://example.com/p?a=1&&b=2")
    assert read_target_value(empty_pairs, Component.QUERY, "b") == (True, "2")
    assert read_target_value(
        URIReference.from_string("about:"), Component.QUERY, "any"
    ) == (False, None)


def test_read_absent_components_and_invalid_authority():
    bare = URIReference.from_string("about:")
    assert read_target_value(bare, Component.PATH) == (False, None)
    assert read_target_value(bare, Component.FRAGMENT) == (False, None)

    invalid = URIReference.from_string("http://256.256.256.256/")
    assert read_target_value(invalid, Component.HOST) == (False, None)
    assert read_target_value(invalid, Component.PORT) == (False, None)
    assert read_target_value(invalid, Component.USERINFO) == (False, None)


# ---------------------------------------------------------------------------
# Annotation value objects and serialization
# ---------------------------------------------------------------------------


def test_annotation_validation_and_default_timestamp():
    source = make_source(timestamp="")
    annotation = Annotation(
        id="x", component="host", note="n", source=source, binding="h"
    )
    assert annotation.component is Component.HOST
    assert annotation.timestamp  # auto-generated
    assert annotation.target_key == ("host", None)

    with pytest.raises(ValueError):
        Annotation(id="", component=Component.SCHEME, note="n", source=source)
    with pytest.raises(ValueError):
        Annotation(id="x", component=Component.SCHEME, note="", source=source)


def test_annotation_and_source_round_trip():
    annotation = make_annotation(
        tags=("audit", "final"),
        source=make_source(origin="archive://dossier/1"),
    )
    data = annotation.to_dict()
    restored = Annotation.from_dict(json.loads(json.dumps(data)))
    assert restored == annotation
    assert restored.tags == ("audit", "final")

    source_data = make_source().to_dict()
    source_data.pop("origin")
    rebuilt_source = AnnotationSource.from_dict(source_data)
    assert rebuilt_source.origin == ""


def test_actor_and_decision_and_record_serialization():
    assert Actor("lin", "archivist").to_dict() == {
        "name": "lin",
        "role": "archivist",
    }
    decision = AnnotationDecision(
        annotation_id="a1",
        component="scheme",
        selector=None,
        verdict=ann.VERDICT_RETAINED,
        reason_code=ann.REASON_STILL_APPLICABLE,
        reason="ok",
        before_value="https",
        after_value="https",
        source=make_source(),
        timestamp="t",
    )
    assert decision.retained and not decision.revoked
    assert decision.to_dict()["verdict"] == "retained"

    revoked_decision = dataclasses.replace(
        decision, verdict=ann.VERDICT_REVOKED
    )
    assert revoked_decision.revoked and not revoked_decision.retained

    revocation = Revocation(
        annotation_id="a1",
        actor="sys",
        role="system",
        reason_code="x",
        reason="r",
        timestamp="t",
    )
    assert revocation.to_dict()["annotation_id"] == "a1"

    allowed_event = PermissionEvent(
        "a1", "lin", "archivist", True, "RemovalPolicy", "owner", "t"
    )
    denied_event = PermissionEvent(
        "a1", "qian", "reviewer", False, "RemovalPolicy", "no", "t"
    )
    assert allowed_event.outcome == "allowed"
    assert denied_event.outcome == "denied"
    assert denied_event.to_dict()["outcome"] == "denied"

# ---------------------------------------------------------------------------
# Removal policy and ledger
# ---------------------------------------------------------------------------


def test_removal_policy_allows_owner_and_admin_denies_reviewer():
    annotation = make_annotation(source=make_source(actor="zhou.archivist"))
    policy = RemovalPolicy()
    allowed, reason = policy.permits(annotation, Actor("zhou.archivist", "archivist"))
    assert allowed and "source owner" in reason

    allowed, _ = policy.permits(annotation, Actor("boss", "archive-admin"))
    assert allowed

    allowed, reason = policy.permits(annotation, Actor("qian.reviewer", "reviewer"))
    assert not allowed and "neither" in reason

    strict_policy = RemovalPolicy(
        authorized_roles=frozenset(), allow_source_owner=False
    )
    allowed, _ = strict_policy.permits(
        annotation, Actor("zhou.archivist", "archivist")
    )
    assert not allowed


def test_ledger_revoke_permission_flow_and_audit_trail():
    first = make_annotation("a1", source=make_source(actor="zhou.archivist"))
    second = make_annotation("a2", Component.FRAGMENT, binding="f")
    ledger = AnnotationLedger([first, second])

    assert len(ledger.annotations) == 2
    assert ledger.get("a1") is first
    with pytest.raises(AnnotationNotFound) as exc_info:
        ledger.get("missing")
    assert exc_info.value.annotation_id == "missing"
    assert issubclass(AnnotationRevocationDenied, AnnotationError)
    assert issubclass(AnnotationError, RFC3986Exception)

    with pytest.raises(AnnotationError):
        ledger.add(make_annotation("a1"))

    reviewer = Actor("qian.reviewer", "reviewer")
    with pytest.raises(AnnotationRevocationDenied) as denied:
        ledger.revoke("a2", reviewer, "reviewer tries removal", timestamp="t1")
    assert denied.value.actor == "qian.reviewer"
    assert ledger.permission_events[-1].allowed is False
    assert "a2" in [item.id for item in ledger.active()]

    revocation = ledger.revoke(
        "a1",
        Actor("zhou.archivist", "archivist"),
        "owner revokes",
        timestamp="t2",
    )
    assert revocation.actor == "zhou.archivist"
    assert revocation.approval_id == "ARC-1"
    assert [item.id for item in ledger.active()] == ["a2"]
    assert len(ledger.revocations) == 1
    assert len(ledger.permission_events) == 2

    # Repeated revocation is idempotent and adds no permission event.
    again = ledger.revoke(
        "a1",
        Actor("zhou.archivist", "archivist"),
        "owner revokes again",
        timestamp="t3",
    )
    assert again is revocation
    assert len(ledger.permission_events) == 2

    admin_revocation = ledger.revoke(
        "a2",
        Actor("root", "archive-admin"),
        "admin removes",
        timestamp="t4",
        approval_id="ARC-ADMIN",
    )
    assert admin_revocation.approval_id == "ARC-ADMIN"
    assert ledger.active() == ()

    system_record = Revocation(
        "sys1", ann.SYSTEM_ACTOR, ann.SYSTEM_ROLE,
        "component_value_changed", "stale", "t5", "ARC-1", "copy_with",
    )
    ledger.record_system_revocations([system_record])
    ledger.record_system_revocations([system_record])
    assert len(ledger.revocations) == 3


# ---------------------------------------------------------------------------
# Propagation engine
# ---------------------------------------------------------------------------


def test_propagate_identity_keeps_every_annotation():
    ref = URIReference.from_string(URL_ALL)
    annotations = all_component_annotations()
    result = propagate_annotations(ref, ref, annotations, timestamp="T")
    assert result.retained_ids == tuple(item.id for item in annotations)
    assert result.revoked_ids == ()
    assert result.revocations == ()
    assert all(decision.retained for decision in result.decisions)
    assert result.to_dict()["retained_ids"] == list(result.retained_ids)


def test_propagate_copy_with_revokes_changed_and_missing_targets():
    old = URIReference.from_string(URL_ALL)
    new = URIReference.from_string("http://other.example:9000/new/path?x=1#newf")
    annotations = all_component_annotations()
    result = propagate_annotations(
        old, new, annotations, context=ann.CONTEXT_COPY_WITH, timestamp="T"
    )
    by_id = {decision.annotation_id: decision for decision in result.decisions}

    assert by_id["scheme"].reason_code == ann.REASON_COMPONENT_CHANGED
    assert by_id["authority"].reason_code == ann.REASON_COMPONENT_CHANGED
    assert by_id["host"].reason_code == ann.REASON_COMPONENT_CHANGED
    assert by_id["port"].reason_code == ann.REASON_COMPONENT_CHANGED
    # The new authority carries no userinfo, so that target is removed.
    assert by_id["userinfo"].reason_code == ann.REASON_COMPONENT_REMOVED
    assert by_id["path"].reason_code == ann.REASON_COMPONENT_CHANGED
    # The review=approved selector is absent from the new query string.
    assert by_id["query-review"].reason_code == ann.REASON_SELECTOR_MISSING
    assert by_id["fragment"].reason_code == ann.REASON_COMPONENT_CHANGED
    # The case segment index 3 does not exist in /new/path.
    assert by_id["case-segment"].reason_code == ann.REASON_SELECTOR_MISSING
    assert set(result.revoked_ids) == {item.id for item in annotations}
    assert len(result.revocations) == len(annotations)
    assert all(record.timestamp == "T" for record in result.revocations)
    assert all(record.role == ann.SYSTEM_ROLE for record in result.revocations)


def test_selector_value_change_and_component_removal_decisions():
    annotation = make_annotation(
        "seg", Component.PATH, selector="3", binding="py140-019"
    )
    changed = URIReference.from_string(
        "https://example.com/records/2026/OTHER/demo"
    )
    decision = evaluate_annotation(annotation, changed, timestamp="T")
    assert decision.revoked
    assert decision.reason_code == ann.REASON_SELECTOR_CHANGED
    assert decision.before_value == "py140-019"
    assert decision.after_value == "OTHER"

    scheme_annotation = make_annotation("scheme", Component.SCHEME, binding="https")
    relative = URIReference.from_string("/only/path")
    removed = evaluate_annotation(scheme_annotation, relative, timestamp="T")
    assert removed.revoked
    assert removed.reason_code == ann.REASON_COMPONENT_REMOVED

    unbound_absent = make_annotation(
        "free", Component.SCHEME, binding=None
    )
    kept_absent = evaluate_annotation(
        unbound_absent, URIReference.from_string("/relative"), timestamp="T"
    )
    assert kept_absent.retained
    assert kept_absent.reason_code == ann.REASON_STILL_APPLICABLE

    unbound_present = make_annotation(
        "free2", Component.SCHEME, binding=None
    )
    kept_present = evaluate_annotation(
        unbound_present, URIReference.from_string("https://example.com"),
        timestamp="T",
    )
    assert kept_present.retained


def test_propagate_defaults_to_reference_annotations_and_clock():
    annotated = AnnotatedURIReference.from_string(
        "https://example.com", annotations=[make_annotation()]
    )
    result = propagate_annotations(annotated, annotated)
    assert result.retained_ids == ("a1",)
    assert result.decisions[0].timestamp  # auto timestamp supplied


# ---------------------------------------------------------------------------
# AnnotatedURIReference integration with copy_with / resolve_with / normalize
# ---------------------------------------------------------------------------


def test_annotated_reference_is_a_uri_reference_and_stock_class_unchanged():
    annotation = make_annotation()
    annotated = AnnotatedURIReference.from_string(
        "https://example.com/a", annotations=[annotation]
    )
    assert isinstance(annotated, URIReference)
    assert type(URIReference.from_string("https://example.com/a")) is URIReference
    assert annotated == URIReference.from_string("https://example.com/a")
    assert hash(annotated) == hash(URIReference.from_string("https://example.com/a"))
    assert len({annotated, URIReference.from_string("https://example.com/a")}) == 1

    wrapped = annotate(URIReference.from_string("https://example.com"), [annotation])
    assert isinstance(wrapped, AnnotatedURIReference)
    assert wrapped.annotations == (annotation,)

    carried = AnnotatedURIReference.from_reference(annotated)
    assert carried.annotations == (annotation,)
    plain_wrapped = AnnotatedURIReference.from_reference(
        URIReference.from_string("https://example.com")
    )
    assert plain_wrapped.annotations == ()

    from_bytes = AnnotatedURIReference.from_string(
        b"https://example.com/b", annotations=[annotation]
    )
    assert from_bytes.path == "/b"


def test_annotated_copy_with_preserves_and_revokes():
    scheme_note = make_annotation(
        "scheme", Component.SCHEME, binding="https"
    )
    path_note = make_annotation(
        "path", Component.PATH, binding="/old"
    )
    ref = AnnotatedURIReference.from_string(
        "https://example.com/old", annotations=[scheme_note, path_note]
    )

    identity = ref.copy_with()
    assert identity.unsplit() == "https://example.com/old"
    assert set(identity.annotations) == {scheme_note, path_note}
    assert all(d.retained for d in identity.decisions)
    assert identity.revocations == ()

    moved = ref.copy_with(path="/new")
    assert moved.unsplit() == "https://example.com/new"
    assert moved.annotations == (scheme_note,)
    assert moved.decisions[1].reason_code == ann.REASON_COMPONENT_CHANGED
    assert len(moved.revocations) == 1
    assert moved.revocations[0].annotation_id == "path"
    assert moved.decisions[0].context == ann.CONTEXT_COPY_WITH


def test_annotated_resolve_with_propagates_holistically():
    stable_segment = make_annotation(
        "seg", Component.PATH, selector="3", binding="py140-019",
        source=make_source(actor="zhou.archivist"),
    )
    draft = AnnotatedURIReference.from_string(
        "/archives/2026/py140-019/old?draft=1#old-top",
        annotations=[
            stable_segment,
            make_annotation(
                "draft-param", Component.QUERY, selector="draft", binding="1"
            ),
            make_annotation(
                "old-frag", Component.FRAGMENT, binding="old-top"
            ),
        ],
    )
    replaced = draft.copy_with(
        path="/archives/2026/py140-019/demo",
        query="review=approved",
        fragment="decision",
    )
    assert [item.id for item in replaced.annotations] == ["seg"]
    assert {d.annotation_id for d in replaced.decisions if d.revoked} == {
        "draft-param",
        "old-frag",
    }

    expected = (
        "https://archive.example/archives/2026/py140-019/demo"
        "?review=approved#decision"
    )
    for base in (
        "https://archive.example",
        URIReference.from_string("https://archive.example"),
        IRIReference.from_string("https://archive.example"),
        b"https://archive.example",
    ):
        resolved = replaced.resolve_with(base)
        assert resolved.unsplit() == expected
        assert [item.id for item in resolved.annotations] == ["seg"]
        assert resolved.decisions[0].context == ann.CONTEXT_RESOLVE_WITH
        assert resolved.decisions[0].retained

    strict_resolved = replaced.resolve_with("https://archive.example", strict=True)
    assert strict_resolved.unsplit() == expected

    stock = URIReference.from_string(
        "/archives/2026/py140-019/demo?review=approved#decision"
    ).resolve_with(URIReference.from_string("https://archive.example"))
    assert stock.unsplit() == expected


def test_annotated_normalize_propagates_by_binding():
    retained = make_annotation(
        "scheme-ok", Component.SCHEME, binding="http"
    )
    ref = AnnotatedURIReference.from_string(
        "HTTP://EXAMPLE.COM/Path", annotations=[retained]
    )
    normalized = ref.normalize()
    assert normalized.scheme == "http"
    assert normalized.annotations == (retained,)
    assert normalized.decisions[0].context == ann.CONTEXT_NORMALIZE
    assert normalized.decisions[0].retained

    stale = make_annotation(
        "scheme-stale", Component.SCHEME, binding="https"
    )
    stale_ref = AnnotatedURIReference.from_string(
        "HTTP://EXAMPLE.COM/Path", annotations=[stale]
    )
    normalized_stale = stale_ref.normalize()
    assert normalized_stale.annotations == ()
    assert normalized_stale.decisions[0].revoked


# ---------------------------------------------------------------------------
# Review report model and rendering
# ---------------------------------------------------------------------------


def _decision(
    annotation_id="a1",
    verdict=ann.VERDICT_RETAINED,
    reason_code=ann.REASON_STILL_APPLICABLE,
    component="scheme",
):
    return AnnotationDecision(
        annotation_id=annotation_id,
        component=component,
        selector=None,
        verdict=verdict,
        reason_code=reason_code,
        reason="reason text",
        before_value="old",
        after_value="new",
        source=make_source(),
        timestamp="t",
    )


def _sample_report(converged=True, with_events=True, with_revocations=True):
    step = ChainStep(
        operation="copy_with",
        description="replace components",
        before_url="http://old.example/a",
        after_url="https://new.example/b",
        decisions=(_decision(), _decision("a2", ann.VERDICT_REVOKED,
                                          ann.REASON_COMPONENT_CHANGED, "path")),
    )
    chain = ReviewChain(
        chain_id="chain-1",
        title="决定一：示例链",
        decision="adopt_original_audited_path",
        start_url="http://old.example/a",
        final_url="https://new.example/b",
        steps=(step,),
        initial_annotations=(make_annotation(),),
    )
    events = (
        PermissionEvent("a2", "qian", "reviewer", False, "RemovalPolicy",
                        "denied reason", "t"),
        PermissionEvent("a1", "lin", "archivist", True, "RemovalPolicy",
                        "owner reason", "t"),
    ) if with_events else ()
    revocations = (
        Revocation("a2", ann.SYSTEM_ACTOR, ann.SYSTEM_ROLE,
                   ann.REASON_COMPONENT_CHANGED, "stale", "t", "ARC-1",
                   "copy_with"),
    ) if with_revocations else ()
    return ReviewReport(
        title="档案审批注释复核报告",
        generated_at="t",
        demo_address="https://new.example/b",
        chains=(chain,),
        permission_events=events,
        revocations=revocations,
        convergence_confirmed=converged,
        convergence_note="both chains agree",
    )


def test_markdown_and_json_report_preserve_decisions(tmp_path):
    report = _sample_report()
    markdown = report.to_markdown()
    assert "档案审批注释复核报告" in markdown
    assert "决定一：示例链" in markdown
    assert "adopt_original_audited_path" in markdown
    assert "保留 retained" in markdown
    assert "撤销 revoked" in markdown
    assert "qian" in markdown and "denied reason" in markdown
    assert "rfc3986-annotation-propagation" in markdown
    assert "review_report.json" in markdown
    assert "✅" in markdown

    data = json.loads(report.to_json())
    assert data["convergence_confirmed"] is True
    assert data["counts"]["retained"] == 1
    assert data["counts"]["revoked"] == 1
    assert data["counts"]["permission_denied"] == 1
    assert data["chains"][0]["steps"][0]["decisions"][1]["annotation_id"] == "a2"

    md_path, json_path = report.write(tmp_path)
    assert md_path == tmp_path / "review_report.md"
    assert json_path == tmp_path / "review_report.json"
    assert (tmp_path / "review_report.md").read_text(encoding="utf-8") == markdown
    assert json.loads((tmp_path / "review_report.json").read_text(encoding="utf-8"))


def test_report_renders_failure_and_empty_sections():
    report = _sample_report(
        converged=False, with_events=False, with_revocations=False
    )
    markdown = report.to_markdown()
    assert "❌" in markdown
    assert "没有人工移除权限检查" in markdown
    assert "没有注释被显式撤销" in markdown
    assert report.counts()["chains"] == 1

    empty = ReviewReport(
        title="empty",
        generated_at="t",
        demo_address="u",
        chains=(),
    )
    assert empty.counts() == {
        "chains": 0,
        "decisions": 0,
        "retained": 0,
        "revoked": 0,
        "permission_events": 0,
        "permission_allowed": 0,
        "permission_denied": 0,
        "revocation_records": 0,
    }
    assert "没有人工移除权限检查" in empty.to_markdown()


def test_markdown_cell_escaping():
    assert ann._markdown_cell(None) == ""
    assert ann._markdown_cell("a|b" + chr(10) + "c") == (
        "a" + BACKSLASH + "|b c"
    )


def test_review_chain_collects_decisions_and_dict():
    step = ChainStep("op", "desc", "before", "after", decisions=(_decision(),))
    chain = ReviewChain("c", "title", "decision-code", "start", "final", (step,))
    assert len(chain.decisions) == 1
    assert chain.to_dict()["steps"][0]["operation"] == "op"
    assert step.to_dict()["description"] == "desc"


# ---------------------------------------------------------------------------
# The shipped two-chain demo
# ---------------------------------------------------------------------------


def load_demo_module():
    spec = importlib.util.spec_from_file_location(
        "archive_annotation_review_demo", DEMO_SCRIPT
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_demo_builds_two_converging_chains_with_both_decisions():
    demo = load_demo_module()
    report = demo.build_archive_review()

    assert report.convergence_confirmed is True
    assert report.demo_address == demo.DEMO_ADDRESS
    assert len(report.chains) == 2
    assert report.chains[0].decision == "adopt_original_audited_path"
    assert report.chains[1].decision == "replace_components_then_converge"
    assert report.chains[0].final_url == demo.DEMO_ADDRESS
    assert report.chains[1].final_url == demo.DEMO_ADDRESS
    assert report.chains[0].start_url == demo.DEMO_ADDRESS
    assert report.chains[1].start_url == demo.DRAFT_ADDRESS

    markdown = report.to_markdown()
    assert "决定一：沿用原审核过的路径" in markdown
    assert "决定二：替换组件后恰好收敛到同一演示地址" in markdown
    assert "adopt_original_audited_path" in markdown
    assert "replace_components_then_converge" in markdown

    ids = {event.annotation_id: event.outcome for event in report.permission_events}
    assert ids["b-fragment-old-top"] == "denied"
    assert ids["b-query-draft-flag"] == "allowed"
    ledger_actors = {record.annotation_id: record.actor for record in report.revocations}
    assert ledger_actors["b-query-draft-flag"] == "zhou.archivist"
    assert ledger_actors["b-path-old-entry"] == ann.SYSTEM_ACTOR

    reason_codes = {
        decision.reason_code
        for chain in report.chains
        for decision in chain.decisions
    }
    assert ann.REASON_STILL_APPLICABLE in reason_codes
    assert ann.REASON_COMPONENT_CHANGED in reason_codes


def test_demo_cli_writes_report_artifacts(tmp_path):
    result = subprocess.run(
        [sys.executable, str(DEMO_SCRIPT), "--output-dir", str(tmp_path)],
        capture_output=True,
        text=True,
        cwd=str(REPO_ROOT),
        timeout=120,
    )
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "review_report.md").exists()
    assert (tmp_path / "review_report.json").exists()
    assert (tmp_path / "复核报告.md").exists()
    data = json.loads((tmp_path / "review_report.json").read_text(encoding="utf-8"))
    assert data["convergence_confirmed"] is True
    assert [chain["decision"] for chain in data["chains"]] == [
        "adopt_original_audited_path",
        "replace_components_then_converge",
    ]
    markdown = (tmp_path / "review_report.md").read_text(encoding="utf-8")
    assert "决定一" in markdown and "决定二" in markdown


# ---------------------------------------------------------------------------
# Stock rfc3986 behaviour remains unchanged
# ---------------------------------------------------------------------------


def test_stock_uri_reference_behaviour_unchanged():
    assert (
        URIReference.from_string("HTTP://EXAMPLE.COM").normalize().unsplit()
        == "http://example.com"
    )
    copied = URIReference.from_string(
        "http://example.com/a?b=c#d"
    ).copy_with(path="/x")
    assert copied.unsplit() == "http://example.com/x?b=c#d"
    merged = URIReference.from_string("a/b").resolve_with(
        "http://example.com/root/"
    )
    assert merged.unsplit() == "http://example.com/root/a/b"
    absolute = URIReference.from_string("/a/b").resolve_with(
        "http://example.com/root/"
    )
    assert absolute.unsplit() == "http://example.com/a/b"
