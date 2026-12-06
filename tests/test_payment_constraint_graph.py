"""Acceptance tests for the payment-order cross-field constraint graph.

Covers graph queryability, Marshmallow schema-level validation, partial
updates, nested contact errors, the low-privilege non-interference
guarantee, the authorized reviewer path and exact field traceability.
"""

from __future__ import annotations

import copy
import json

import pytest

import payment_constraints as pc
from marshmallow import ValidationError
from payment_constraints.cli import main
from payment_constraints.graph import Access, Role
from payment_constraints.schemas import (
    GRAPH,
    PublicPaymentOrderSchema,
    ReviewerPaymentOrderSchema,
)
from payment_constraints.services import (
    OPERATOR_ROLE,
    REVIEWER_ROLE,
    Actor,
    AuthorizedReviewService,
    PaymentAuthorizationError,
    PaymentRepository,
    PublicRevisionService,
    deep_merge,
    strip_restricted_fields,
)

PHONE = "13800138000"
GOOD_NOTE = f"现金交收-CASH8F3K2Q-{PHONE[-4:]}"
BAD_TAIL_NOTE = "现金交收-CASH8F3K2Q-1234"
BAD_FORMAT_NOTE = "内部已复核，同意付款"
EMPTY_NOTE = "   "
BT = chr(96)

CASH_RULE_IDS = {
    "PUB-CASH-CONTACT-NAME",
    "PUB-CASH-CONTACT-PHONE",
    "INT-CASH-NOTE-REQUIRED",
    "INT-CASH-NOTE-FORMAT",
    "INT-CASH-NOTE-PHONE-TAIL",
}
PUBLIC_RULE_IDS = {
    "PUB-CASH-CONTACT-NAME",
    "PUB-CASH-CONTACT-PHONE",
    "PUB-CHECK-CONTACT-COMPANY",
}


def cash_payload(**overrides):
    payload = {
        "order_id": "PAY-001",
        "payment_method": pc.OFFLINE_CASH,
        "contact": {"name": "张伟", "phone": PHONE, "company": None},
    }
    payload.update(overrides)
    return payload


@pytest.fixture
def graph():
    return pc.build_payment_graph()


@pytest.fixture
def operator():
    return Actor("operator-1", frozenset({OPERATOR_ROLE}), "普通经办人")


@pytest.fixture
def reviewer():
    return Actor("reviewer-1", frozenset({REVIEWER_ROLE}), "审签员")


# ---------------------------------------------------------------------------
# Graph structure and queryability
# ---------------------------------------------------------------------------


def test_graph_has_seven_nodes_with_correct_access(graph):
    paths = {node.path for node in graph.nodes}
    assert paths == {
        "order_id",
        "payment_method",
        "contact",
        "contact.name",
        "contact.phone",
        "contact.company",
        "internal_note",
    }
    note = graph.node("internal_note")
    assert note.access is Access.RESTRICTED
    assert note.group.value == "internal"
    for path in ("contact.name", "contact.phone", "contact.company", "payment_method"):
        assert graph.node(path).access is Access.PUBLIC


def test_all_rules_and_edges_reference_registered_fields(graph):
    for rule in graph.rules:
        assert graph.has_node(rule.responsible_field)
        for field_path in rule.source_fields:
            assert graph.has_node(field_path), rule.rule_id
    for edge in graph.edges:
        assert graph.has_node(edge.source)
        assert graph.has_node(edge.target)


def test_cash_selection_activates_different_relations_for_two_field_groups(graph):
    cash_rules = graph.rules_for_method(pc.OFFLINE_CASH)
    assert {rule.rule_id for rule in cash_rules} == CASH_RULE_IDS
    contact_rules = [
        r for r in cash_rules if r.responsible_field.startswith("contact.")
    ]
    internal_rules = [r for r in cash_rules if r.responsible_field == "internal_note"]
    assert len(contact_rules) == 2
    assert len(internal_rules) == 3
    check_rules = graph.rules_for_method(pc.OFFLINE_CHECK)
    assert [r.rule_id for r in check_rules] == ["PUB-CHECK-CONTACT-COMPANY"]
    assert graph.rules_for_method(pc.ONLINE_BANK) == ()


def test_graph_is_queryable_by_field_and_neighbors(graph):
    note_rules = {r.rule_id for r in graph.rules_for_field("internal_note")}
    assert note_rules == {
        "INT-CASH-NOTE-REQUIRED",
        "INT-CASH-NOTE-FORMAT",
        "INT-CASH-NOTE-PHONE-TAIL",
    }
    phone_rules = {r.rule_id for r in graph.rules_for_field("contact.phone")}
    assert "PUB-CASH-CONTACT-PHONE" in phone_rules
    assert "INT-CASH-NOTE-PHONE-TAIL" in phone_rules

    method_targets = {target for target, _relation in graph.neighbors("payment_method")}
    assert {
        "contact.name",
        "contact.phone",
        "contact.company",
        "internal_note",
    } <= method_targets
    phone_neighbors = dict(graph.neighbors("contact.phone"))
    assert "internal_note" in phone_neighbors


def test_public_projection_is_a_confidentiality_boundary(graph):
    public_graph = graph.project(Role.PUBLIC)
    public_paths = {node.path for node in public_graph.nodes}
    assert "internal_note" not in public_paths
    assert {rule.rule_id for rule in public_graph.rules} == PUBLIC_RULE_IDS
    for rule in public_graph.rules:
        assert rule.access is Access.PUBLIC
        assert rule.responsible_field in public_paths
        assert set(rule.source_fields) <= public_paths

    reviewer_graph = graph.project(Role.REVIEWER)
    assert len(reviewer_graph.rules) == 6
    assert reviewer_graph.has_node("internal_note")

    bad_note_payload = cash_payload(internal_note=BAD_TAIL_NOTE)
    assert graph.evaluate(bad_note_payload, role=Role.PUBLIC) == []
    assert graph.error_tree(bad_note_payload, role=Role.PUBLIC) == {}
    full_violations = graph.evaluate(bad_note_payload)
    assert any(v.rule_id == "INT-CASH-NOTE-PHONE-TAIL" for v in full_violations)


def test_public_service_uses_public_schema_only():
    service = PublicRevisionService(PaymentRepository())
    assert service.schema_cls is PublicPaymentOrderSchema
    reviewer_service = AuthorizedReviewService(PaymentRepository())
    assert reviewer_service.schema_cls is ReviewerPaymentOrderSchema


def test_graph_serializes_to_queryable_catalog(graph, tmp_path):
    catalog = graph.to_dict()
    encoded = json.dumps(catalog, ensure_ascii=False)
    assert "INT-CASH-NOTE-PHONE-TAIL" in encoded
    assert "internal_note" in encoded
    json_path = tmp_path / "constraint_graph.json"
    json_path.write_text(graph.to_json(), encoding="utf-8")
    reloaded = json.loads(json_path.read_text(encoding="utf-8"))
    assert len(reloaded["rules"]) == 6

    markdown = graph.to_markdown()
    assert "INT-CASH-NOTE-PHONE-TAIL" in markdown
    assert f"| {BT}internal_note{BT} |" in markdown
    assert "mermaid" in markdown
    assert "n_internal_note" in graph.to_mermaid()


# ---------------------------------------------------------------------------
# Marshmallow schema-level validation and nested data
# ---------------------------------------------------------------------------


def test_public_schema_omits_restricted_field_and_excludes_unknown():
    assert "internal_note" not in PublicPaymentOrderSchema().fields
    assert "internal_note" in ReviewerPaymentOrderSchema().fields
    loaded = PublicPaymentOrderSchema().load(cash_payload(internal_note=GOOD_NOTE))
    assert "internal_note" not in loaded


def test_reviewer_schema_accepts_compliant_cash_material():
    loaded = ReviewerPaymentOrderSchema().load(cash_payload(internal_note=GOOD_NOTE))
    assert loaded["internal_note"] == GOOD_NOTE
    assert loaded["contact"]["phone"] == PHONE


@pytest.mark.parametrize(
    ("note", "expected_rule"),
    [
        (EMPTY_NOTE, "INT-CASH-NOTE-REQUIRED"),
        (BAD_FORMAT_NOTE, "INT-CASH-NOTE-FORMAT"),
        (BAD_TAIL_NOTE, "INT-CASH-NOTE-PHONE-TAIL"),
    ],
)
def test_reviewer_schema_localizes_each_internal_note_violation(note, expected_rule):
    with pytest.raises(ValidationError) as exc_info:
        ReviewerPaymentOrderSchema().load(cash_payload(internal_note=note))
    messages = exc_info.value.messages
    assert "internal_note" in messages, messages
    rule = GRAPH.rule(expected_rule)
    assert rule.responsible_field == "internal_note"
    violations = GRAPH.evaluate(cash_payload(internal_note=note))
    assert any(
        v.rule_id == expected_rule and v.responsible_field == "internal_note"
        for v in violations
    )


def test_nested_contact_errors_use_nested_field_paths():
    payload = cash_payload(
        contact={"name": "张", "phone": "123", "company": None},
        internal_note=GOOD_NOTE,
    )
    with pytest.raises(ValidationError) as exc_info:
        ReviewerPaymentOrderSchema().load(payload)
    messages = exc_info.value.messages
    assert "contact" in messages
    assert "name" in messages["contact"]
    assert "phone" in messages["contact"]
    violations = GRAPH.evaluate(payload)
    owners = {v.rule_id: v.responsible_field for v in violations}
    assert owners["PUB-CASH-CONTACT-NAME"] == "contact.name"
    assert owners["PUB-CASH-CONTACT-PHONE"] == "contact.phone"


def test_offline_check_requires_company_at_nested_field():
    payload = {
        "order_id": "PAY-2",
        "payment_method": pc.OFFLINE_CHECK,
        "contact": {"name": "李", "phone": PHONE, "company": None},
    }
    with pytest.raises(ValidationError) as exc_info:
        PublicPaymentOrderSchema().load(payload)
    assert exc_info.value.messages["contact"]["company"]


def test_partial_patch_then_merge_validates_full_document(operator):
    repo = PaymentRepository(
        {
            "order_id": "PAY-9",
            "payment_method": pc.ONLINE_BANK,
            "contact": {"name": "张伟", "phone": PHONE, "company": None},
        }
    )
    service = PublicRevisionService(repo)

    # Switching to cash via a sparse patch is valid because the stored contact
    # already satisfies the cash relationships after merge.
    result = service.revise(operator, "PAY-9", {"payment_method": pc.OFFLINE_CASH})
    assert result.accepted, result.errors
    assert repo.get("PAY-9")["payment_method"] == pc.OFFLINE_CASH

    # A bad nested phone in a partial patch is caught on the merged document
    # and reported at contact.phone; the invalid value is never persisted.
    bad = service.revise(operator, "PAY-9", {"contact": {"phone": "123"}})
    assert not bad.accepted
    assert bad.errors["contact"]["phone"]
    assert repo.get("PAY-9")["contact"]["phone"] == PHONE

    # A single nested field update preserves its siblings.
    good = service.revise(operator, "PAY-9", {"contact": {"name": "王芳"}})
    assert good.accepted, good.errors
    stored_contact = repo.get("PAY-9")["contact"]
    assert stored_contact["name"] == "王芳"
    assert stored_contact["phone"] == PHONE


# ---------------------------------------------------------------------------
# Low-privilege non-interference (the confidentiality guarantee)
# ---------------------------------------------------------------------------


def test_public_revisions_differing_only_in_note_get_identical_external_result(
    operator,
):
    note_variants = [
        None,
        "",
        EMPTY_NOTE,
        GOOD_NOTE,
        BAD_TAIL_NOTE,
        BAD_FORMAT_NOTE,
        "X" * 500,
        "现金交收-CASH8F3K2Q-9999",
    ]
    surfaces = []
    for index, note in enumerate(note_variants):
        seed = cash_payload(internal_note=f"SEED-NOTE-{index}")
        repo = PaymentRepository(copy.deepcopy(seed))
        service = PublicRevisionService(repo)
        changes = cash_payload()
        if note is not None:
            changes = {**changes, "internal_note": note}
        result = service.revise(operator, "PAY-001", changes)
        surfaces.append(result.external_surface())
        assert repo.get("PAY-001")["internal_note"] == f"SEED-NOTE-{index}"

    assert surfaces[0]["status"] == "accepted"
    assert surfaces[0]["errors"] == {}
    first = surfaces[0]
    for surface in surfaces[1:]:
        assert surface == first
    blob = json.dumps(surfaces, ensure_ascii=False)
    for secret in (GOOD_NOTE, BAD_TAIL_NOTE, BAD_FORMAT_NOTE, "X" * 500):
        assert secret not in blob


def test_two_stored_orders_differing_only_in_note_have_same_public_result(operator):
    order_a = cash_payload(internal_note="NOTE-ALPHA-SECRET-VALUE")
    order_b = cash_payload(internal_note="NOTE-BETA-DIFFERENT-VALUE")
    repo_a = PaymentRepository(order_a)
    repo_b = PaymentRepository(order_b)
    service_a = PublicRevisionService(repo_a)
    service_b = PublicRevisionService(repo_b)

    patch = {"contact": {"phone": PHONE}}
    surface_a = service_a.revise(operator, "PAY-001", patch).external_surface()
    surface_b = service_b.revise(operator, "PAY-001", patch).external_surface()

    assert surface_a == surface_b
    assert "NOTE-ALPHA-SECRET-VALUE" not in json.dumps(surface_a, ensure_ascii=False)
    assert "NOTE-BETA-DIFFERENT-VALUE" not in json.dumps(surface_b, ensure_ascii=False)
    assert repo_a.get("PAY-001")["internal_note"] == "NOTE-ALPHA-SECRET-VALUE"
    assert repo_b.get("PAY-001")["internal_note"] == "NOTE-BETA-DIFFERENT-VALUE"


def test_public_path_has_no_restricted_branch_or_field():
    schema = PublicPaymentOrderSchema()
    assert "internal_note" not in schema.fields
    public_graph = GRAPH.project(Role.PUBLIC)
    assert all(rule.access is Access.PUBLIC for rule in public_graph.rules)
    for note in (GOOD_NOTE, BAD_TAIL_NOTE, BAD_FORMAT_NOTE):
        loaded = PublicPaymentOrderSchema().load(cash_payload(internal_note=note))
        assert "internal_note" not in loaded


def test_merge_and_strip_helpers():
    merged = deep_merge(
        {"a": 1, "contact": {"name": "A", "phone": "1"}},
        {"contact": {"phone": "2"}, "b": 2},
    )
    assert merged == {"a": 1, "b": 2, "contact": {"name": "A", "phone": "2"}}
    stripped = strip_restricted_fields(
        {"a": 1, "internal_note": "secret", "contact": {"name": "x"}}
    )
    assert "internal_note" not in stripped
    assert stripped == {"a": 1, "contact": {"name": "x"}}


def test_public_service_requires_revision_role():
    repo = PaymentRepository(cash_payload())
    nobody = Actor("nobody", frozenset())
    service = PublicRevisionService(repo)
    with pytest.raises(PaymentAuthorizationError):
        service.revise(nobody, "PAY-001", {"contact": {"name": "x"}})


# ---------------------------------------------------------------------------
# Authorized review path and exact field traceability
# ---------------------------------------------------------------------------


def test_reviewer_path_distinguishes_note_variants_while_public_does_not(
    operator, reviewer
):
    materials = [GOOD_NOTE, BAD_TAIL_NOTE, BAD_FORMAT_NOTE]
    review_service = AuthorizedReviewService(PaymentRepository())
    outcomes = {
        note: review_service.submit(reviewer, cash_payload(internal_note=note))
        for note in materials
    }
    assert outcomes[GOOD_NOTE].accepted
    assert outcomes[GOOD_NOTE].order["internal_note"] == GOOD_NOTE

    bad_tail = outcomes[BAD_TAIL_NOTE]
    assert not bad_tail.accepted
    assert set(bad_tail.errors) == {"internal_note"}
    assert [v.rule_id for v in bad_tail.violations] == ["INT-CASH-NOTE-PHONE-TAIL"]
    assert bad_tail.violations[0].responsible_field == "internal_note"

    bad_format = outcomes[BAD_FORMAT_NOTE]
    assert not bad_format.accepted
    assert any(
        violation["rule_id"] == "INT-CASH-NOTE-FORMAT"
        for violation in bad_format.audit["violations"]
    )

    surfaces = []
    for note in materials:
        repo = PaymentRepository(cash_payload(internal_note="SEED"))
        public_service = PublicRevisionService(repo)
        result = public_service.revise(
            operator, "PAY-001", cash_payload(internal_note=note)
        )
        assert result.accepted, result.errors
        surfaces.append(result.external_surface())
    assert surfaces[0] == surfaces[1] == surfaces[2]


def test_authorized_violation_traces_to_exact_responsible_field(graph, reviewer):
    service = AuthorizedReviewService(PaymentRepository(), graph=graph)
    result = service.submit(reviewer, cash_payload(internal_note=BAD_TAIL_NOTE))
    assert result.status == "rejected"
    assert set(result.errors) == {"internal_note"}

    fired = result.violations[0]
    rule = graph.rule(fired.rule_id)
    assert rule.responsible_field == fired.responsible_field == "internal_note"
    node = graph.node(rule.responsible_field)
    assert node.access is Access.RESTRICTED
    assert node.group.value == "internal"

    contact_payload = cash_payload(
        contact={"name": "张", "phone": "bad"},
        internal_note=GOOD_NOTE,
    )
    contact_result = service.submit(reviewer, contact_payload)
    assert contact_result.errors["contact"]["phone"]
    phone_rule = graph.rule("PUB-CASH-CONTACT-PHONE")
    assert phone_rule.responsible_field == "contact.phone"
    name_rule = graph.rule("PUB-CASH-CONTACT-NAME")
    assert name_rule.responsible_field == "contact.name"


def test_reviewer_role_is_required_for_authorized_path(operator):
    service = AuthorizedReviewService(PaymentRepository())
    with pytest.raises(PaymentAuthorizationError):
        service.submit(operator, cash_payload(internal_note=GOOD_NOTE))
    nobody = Actor("nobody", frozenset())
    with pytest.raises(PaymentAuthorizationError):
        AuthorizedReviewService(PaymentRepository()).submit(nobody, cash_payload())


def test_end_to_end_pair_equivalence_and_authorized_trace(operator, reviewer):
    order_good = cash_payload(internal_note=GOOD_NOTE)
    order_bad = cash_payload(internal_note=BAD_TAIL_NOTE)

    repo_good = PaymentRepository(order_good)
    repo_bad = PaymentRepository(order_bad)
    patch = {"contact": {"phone": PHONE}}
    surface_good = (
        PublicRevisionService(repo_good)
        .revise(operator, "PAY-001", patch)
        .external_surface()
    )
    surface_bad = (
        PublicRevisionService(repo_bad)
        .revise(operator, "PAY-001", patch)
        .external_surface()
    )
    assert surface_good == surface_bad
    assert surface_good["status"] == "accepted"
    assert "internal_note" not in json.dumps(surface_good, ensure_ascii=False)

    review_service = AuthorizedReviewService(PaymentRepository())
    good_result = review_service.submit(reviewer, order_good)
    bad_result = review_service.submit(reviewer, order_bad)
    assert good_result.accepted, good_result.errors
    assert not bad_result.accepted
    assert bad_result.errors["internal_note"]
    assert bad_result.violations[0].responsible_field == "internal_note"
    assert bad_result.audit["decision"] == "rejected"
    assert good_result.audit["decision"] == "approved"


# ---------------------------------------------------------------------------
# CLI query interface and exported catalog artifacts
# ---------------------------------------------------------------------------


def test_cli_rules_show_for_method_and_neighbors(capsys):
    assert main(["rules"]) == 0
    output = capsys.readouterr().out
    assert "INT-CASH-NOTE-PHONE-TAIL" in output
    assert "internal_note" in output

    assert main(["rules", "--access", "restricted"]) == 0
    restricted_output = capsys.readouterr().out
    assert "INT-CASH-NOTE-REQUIRED" in restricted_output
    assert "PUB-CASH-CONTACT-PHONE" not in restricted_output

    assert main(["show", "INT-CASH-NOTE-FORMAT"]) == 0
    shown = json.loads(capsys.readouterr().out)
    assert shown["responsible_field"] == "internal_note"
    assert shown["access"] == "restricted"

    assert main(["for-method", "offline_cash"]) == 0
    method_output = capsys.readouterr().out
    assert "PUB-CASH-CONTACT-PHONE" in method_output
    assert "INT-CASH-NOTE-PHONE-TAIL" in method_output

    assert main(["neighbors", "contact.phone"]) == 0
    neighbors_output = capsys.readouterr().out
    assert "internal_note" in neighbors_output


def test_cli_export_json_and_markdown(tmp_path):
    json_path = tmp_path / "constraint_graph.json"
    markdown_path = tmp_path / "constraint_graph.md"
    assert main(["export-json", str(json_path)]) == 0
    assert main(["export-md", str(markdown_path)]) == 0

    catalog = json.loads(json_path.read_text(encoding="utf-8"))
    assert len(catalog["rules"]) == 6
    assert catalog["nodes"][-1]["path"] == "internal_note"
    markdown = markdown_path.read_text(encoding="utf-8")
    assert "payment-order-cross-field-constraints" in markdown
    assert "INT-CASH-NOTE-PHONE-TAIL" in markdown
