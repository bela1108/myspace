import math

from micrograd.engine import Report, Snapshot, Value


def explain_score(x, w):
    y = (w * x + 1.0).relu()
    return y, y * w + x**2


def test_delayed_explanation_uses_the_bound_snapshot():
    x = Value(0.5)
    w = Value(-2.0)
    old_x = x.data
    old_w = w.data
    _, old_score = explain_score(x, w)
    report = Report(old_score)

    x.data = 1.5
    w.data = 0.25
    explanation = report.verify()

    assert explanation.verified
    assert explanation.snapshot.value_of(x) == old_x
    assert explanation.snapshot.value_of(w) == old_w
    assert x.grad == 0
    assert w.grad == 0

    assert math.isclose(explanation.gradient_of(x), 1.0, abs_tol=1e-12)
    assert math.isclose(explanation.gradient_of(w), 0.0, abs_tol=1e-12)


def test_shared_leaf_reports_have_independent_gradients():
    shared = Value(2.0)
    first = shared * 3.0
    second = shared**2
    first_report = Report(first)
    second_report = Report(second)

    shared.data = 4.0
    first_explanation = first_report.explain()
    second_explanation = second_report.explain()

    assert first_explanation.gradient_of(shared) == 3.0
    assert second_explanation.gradient_of(shared) == 4.0
    assert shared.grad == 0


def test_snapshot_missing_a_required_leaf_is_pending_verification():
    x = Value(1.5)
    w = Value(2.0)
    score = w * x
    incomplete_snapshot = Snapshot([w])
    report = Report(score, incomplete_snapshot)

    x.data = -1.0
    explanation = report.verify()

    assert explanation.pending
    assert explanation.issues
    assert explanation.gradients == {}


def test_snapshot_created_after_an_update_cannot_explain_an_old_score():
    x = Value(2.0)
    score = x**2
    x.data = 3.0
    explanation = Report(score).explain()

    assert explanation.pending
    assert explanation.status == 'pending'


def test_leaf_updates_are_legal_but_intermediate_nodes_are_immutable():
    leaf = Value(2.0)
    intermediate = leaf**2
    leaf.update(3.0)
    assert leaf.version == 1

    try:
        intermediate.data = 9.0
    except ValueError:
        pass
    else:
        raise AssertionError("intermediate update must be rejected")


def test_a_new_forward_has_an_independent_snapshot_and_explanation():
    x = Value(2.0)
    first_score = x**2
    first_report = Report(first_score)

    x.data = 3.0
    second_score = x**2
    second_report = Report(second_score)
    first_explanation = first_report.verify()
    second_explanation = second_report.verify()

    assert first_explanation.verified
    assert second_explanation.verified
    assert first_explanation.gradient_of(x) == 4.0
    assert second_explanation.gradient_of(x) == 6.0
    assert first_explanation.snapshot.id != second_explanation.snapshot.id


def test_sixteen_interleaved_snapshots_stay_within_scalar_budget():
    leaves = [Value(float(index)) for index in range(1, 5)]
    reports = []
    scalar_ops = 0

    for _ in range(16):
        score = sum((leaf**2 for leaf in leaves), Value(0.0))
        reports.append(Report(score))
        scalar_ops += len(leaves) * 4
        for leaf in leaves:
            leaf.data += 1.0

    replay_ops = 0
    for report in reports:
        explanation = report.verify()
        assert explanation.verified
        replay_ops += len(leaves) * 8

    assert scalar_ops + replay_ops < 120_000
    assert len(reports) == 16


def test_legacy_backward_still_populates_value_gradients():
    x = Value(-4.0)
    score = x**2 + 3.0 * x
    gradients = score.backward()

    assert x.grad == -5.0
    assert gradients[x] == -5.0
