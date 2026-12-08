import json
import math
import tracemalloc

from micrograd.audit import AuditProgram, Authorization, ExplanationRequest, project_gradients
from micrograd.engine import Value


def close_enough(actual, expected):
    return math.isclose(actual, expected, rel_tol=1e-12, abs_tol=1e-9)


def assert_projection(report, expected):
    assert set(report.gradients) == set(expected)
    for leaf, expected_gradient in expected.items():
        actual_gradient = report.gradients[leaf]
        assert close_enough(actual_gradient, expected_gradient), (leaf, actual_gradient, expected_gradient)


def build_multi_head_graph():
    graph = {
        "x": Value(2.0),
        "h": Value(3.0),
        "weight_a": Value(4.0),
        "weight_b": Value(5.0),
        "secret_a": Value(7.0),
        "secret_b": Value(11.0),
    }
    graph["backbone"] = graph["x"] * graph["h"]
    graph["head_a"] = graph["backbone"] * graph["weight_a"] + graph["backbone"] * graph["secret_a"]
    graph["head_b"] = graph["backbone"] * graph["weight_b"] + graph["backbone"] * graph["secret_b"]
    graph["total"] = graph["head_a"] + graph["head_b"]
    return graph


A_ALLOWED_KEYS = ("x", "h", "weight_a")
B_ALLOWED_KEYS = ("x", "h", "weight_b")
LEAF_KEYS = ("x", "h", "weight_a", "weight_b", "secret_a", "secret_b")


def test_fresh_projection_matches_independent_backward_and_restores_state():
    graph = build_multi_head_graph()
    for key, name in (("x", "public_x"), ("h", "shared_h"), ("weight_a", "head_a_weight"),
                      ("weight_b", "head_b_weight"), ("secret_a", "private_a"),
                      ("secret_b", "private_b")):
        graph[key].name = name

    graph["total"].backward()
    total_gradients = {key: graph[key].grad for key in LEAF_KEYS}

    auditor = AuditProgram()
    report_a = auditor.explain(graph["head_a"], [graph[key] for key in A_ALLOWED_KEYS])
    report_b = auditor.explain(graph["head_b"], [graph[key] for key in B_ALLOWED_KEYS])
    report_a_again = auditor.explain(graph["head_a"], Authorization([graph[key] for key in A_ALLOWED_KEYS]))

    assert_projection(report_a, {
        graph["x"]: 33.0,
        graph["h"]: 22.0,
        graph["weight_a"]: 6.0,
    })
    assert_projection(report_b, {
        graph["x"]: 48.0,
        graph["h"]: 32.0,
        graph["weight_b"]: 6.0,
    })
    assert_projection(report_a_again, {
        graph["x"]: 33.0,
        graph["h"]: 22.0,
        graph["weight_a"]: 6.0,
    })

    reference_a = build_multi_head_graph()
    reference_a["head_a"].backward()
    for key in A_ALLOWED_KEYS:
        assert close_enough(report_a.gradients[graph[key]], reference_a[key].grad)

    reference_b = build_multi_head_graph()
    reference_b["head_b"].backward()
    for key in B_ALLOWED_KEYS:
        assert close_enough(report_b.gradients[graph[key]], reference_b[key].grad)

    for key in LEAF_KEYS:
        assert graph[key].grad == total_gradients[key]

    serialized_a = json.dumps(report_a.to_report(), ensure_ascii=False)
    assert "private_a" not in serialized_a
    assert str(id(graph["secret_a"])) not in serialized_a
    assert set(report_a.gradients) == {graph[key] for key in A_ALLOWED_KEYS}


def test_request_order_does_not_change_second_explanation():
    graph = build_multi_head_graph()
    graph["total"].backward()

    first_auditor = AuditProgram()
    first_b = first_auditor.explain(graph["head_b"], [graph[key] for key in B_ALLOWED_KEYS])
    first_a = first_auditor.explain(graph["head_a"], [graph[key] for key in A_ALLOWED_KEYS])

    second_auditor = AuditProgram()
    second_a = second_auditor.explain(graph["head_a"], [graph[key] for key in A_ALLOWED_KEYS])
    second_b = second_auditor.explain(graph["head_b"], [graph[key] for key in B_ALLOWED_KEYS])

    assert first_a.gradients == second_a.gradients
    assert first_b.gradients == second_b.gradients
    assert first_a.sequence == 2
    assert second_a.sequence == 1

    for key in LEAF_KEYS:
        assert graph[key].grad == graph[key].grad


def test_interleaved_requests_are_each_independently_consistent():
    graph = build_multi_head_graph()
    requests = [
        ExplanationRequest(graph["head_a"], [graph[key] for key in A_ALLOWED_KEYS], request_id="a1"),
        {"target": graph["head_b"], "allowed": [graph[key] for key in B_ALLOWED_KEYS], "request_id": "b1"},
        ExplanationRequest(graph["head_a"], [graph[key] for key in A_ALLOWED_KEYS], request_id="a2"),
        {"target": graph["head_b"], "allowed": [graph[key] for key in B_ALLOWED_KEYS], "request_id": "b2"},
    ]
    reports = AuditProgram().explain_many(requests)

    expected_a = {graph[key]: value for key, value in zip(A_ALLOWED_KEYS, (33.0, 22.0, 6.0))}
    expected_b = {graph[key]: value for key, value in zip(B_ALLOWED_KEYS, (48.0, 32.0, 6.0))}
    assert_projection(reports[0], expected_a)
    assert_projection(reports[2], expected_a)
    assert_projection(reports[1], expected_b)
    assert_projection(reports[3], expected_b)
    assert [report.request_id for report in reports] == ["a1", "b1", "a2", "b2"]

    direct_a = project_gradients(graph["head_a"], [graph[key] for key in A_ALLOWED_KEYS])
    direct_b = project_gradients(graph["head_b"], [graph[key] for key in B_ALLOWED_KEYS])
    assert reports[2].gradients == direct_a.gradients
    assert reports[3].gradients == direct_b.gradients


def test_unrelated_authorized_leaf_is_zero_or_omitted_by_policy():
    graph = build_multi_head_graph()
    unrelated = Value(9.0)

    with_zero = project_gradients(
        graph["head_a"], [graph["x"], unrelated], include_unreachable=True
    )
    assert close_enough(with_zero.gradients[graph["x"]], 33.0)
    assert with_zero.gradients[unrelated] == 0.0

    without_zero = project_gradients(
        graph["head_a"], [graph["x"], unrelated], include_unreachable=False
    )
    assert graph["x"] in without_zero.gradients
    assert unrelated not in without_zero.gradients


def test_repeated_fresh_requests_do_not_accumulate_unless_requested():
    parameter = Value(2.0)
    other = Value(3.0)
    target = parameter * other
    auditor = AuditProgram()

    first = auditor.explain(target, [parameter, other])
    second = auditor.explain(target, [parameter, other])
    assert first.mode == "fresh"
    assert second.mode == "fresh"
    assert second.request_count == 1
    assert second.cumulative_gradients is None
    assert second.gradients[parameter] == 3.0
    assert second.gradients[other] == 2.0

    cumulative_first = auditor.explain(target, [parameter, other], cumulative=True)
    cumulative_second = auditor.explain(target, [parameter, other], cumulative=True)
    assert cumulative_first.cumulative is True
    assert cumulative_first.request_count == 1
    assert cumulative_first.cumulative_gradients[parameter] == 3.0
    assert cumulative_second.request_count == 2
    assert cumulative_second.gradients[parameter] == 3.0
    assert cumulative_second.cumulative_gradients[parameter] == 6.0
    assert cumulative_second.cumulative_gradients[other] == 4.0

    fresh_after_ledger = auditor.explain(target, [parameter, other])
    assert fresh_after_ledger.mode == "fresh"
    assert fresh_after_ledger.cumulative_gradients is None
    assert fresh_after_ledger.gradients[parameter] == 3.0

    auditor.reset()
    reset_cumulative = auditor.explain(target, [parameter, other], cumulative=True)
    assert reset_cumulative.request_count == 1
    assert reset_cumulative.cumulative_gradients[parameter] == 3.0


def build_scale_graph(total_nodes=100_000):
    created = []

    def leaf(data):
        node = Value(data)
        created.append(node)
        return node

    def add(left, right):
        node = left + right
        created.append(node)
        return node

    def multiply(left, right):
        node = left * right
        created.append(node)
        return node

    seed = leaf(1.0)
    shared_bias = leaf(0.0)
    large_biases = [leaf(float(index + 1)) for index in range(7)]
    small_x = leaf(2.0)
    small_weight = leaf(3.0)

    trunk = seed
    for _ in range(20_000):
        trunk = add(trunk, shared_bias)

    head_lengths = [1000, 1000, 1000, 1000, 1000, 1000, 73_988]
    large_heads = []
    large_parameters = []
    for index, length in enumerate(head_lengths):
        head = add(trunk, large_biases[index])
        for _ in range(length - 1):
            head = add(head, shared_bias)
        large_heads.append(head)
        large_parameters.append([seed, shared_bias, large_biases[index]])

    small_head = multiply(small_x, small_weight)

    assert len(created) == total_nodes, len(created)
    return {
        "small_head": small_head,
        "small_parameters": [small_x, small_weight],
        "large_heads": large_heads,
        "large_parameters": large_parameters,
        "shared_bias": shared_bias,
        "large_biases": large_biases,
    }


def test_hundred_thousand_node_heads_are_selective_and_memory_bounded():
    graph = build_scale_graph()
    auditor = AuditProgram()
    already_tracing = tracemalloc.is_tracing()
    if not already_tracing:
        tracemalloc.start(25)
    try:
        small_report = auditor.explain(
            graph["small_head"], graph["small_parameters"]
        )
        assert small_report.reachable_nodes == 3
        assert_projection(small_report, {
            graph["small_parameters"][0]: 3.0,
            graph["small_parameters"][1]: 2.0,
        })
        _, small_peak = tracemalloc.get_traced_memory()
        assert small_peak < 12 * 1024 * 1024

        huge_index = 6
        huge_report = auditor.explain(
            graph["large_heads"][huge_index],
            graph["large_parameters"][huge_index],
        )
        assert huge_report.reachable_nodes == 93_991
        assert_projection(huge_report, {
            graph["large_parameters"][huge_index][0]: 1.0,
            graph["shared_bias"]: 93_987.0,
            graph["large_biases"][huge_index]: 1.0,
        })
        medium_index = 0
        medium_report = auditor.explain(
            graph["large_heads"][medium_index],
            graph["large_parameters"][medium_index],
        )
        assert medium_report.reachable_nodes == 21_003
        assert_projection(medium_report, {
            graph["large_parameters"][medium_index][0]: 1.0,
            graph["shared_bias"]: 20_999.0,
            graph["large_biases"][medium_index]: 1.0,
        })
        _, total_peak = tracemalloc.get_traced_memory()
        assert total_peak < 12 * 1024 * 1024
    finally:
        if not already_tracing:
            tracemalloc.stop()


def test_default_projection_returns_terminal_leaves_and_cleans_markers():
    graph = build_multi_head_graph()
    first = project_gradients(graph["head_a"])
    second = project_gradients(graph["head_a"])

    expected = {
        graph["x"]: 33.0,
        graph["h"]: 22.0,
        graph["weight_a"]: 6.0,
        graph["secret_a"]: 6.0,
    }
    assert_projection(first, expected)
    assert_projection(second, expected)

    seen = set()
    stack = [graph["head_a"]]
    while stack:
        node = stack.pop()
        if id(node) in seen:
            continue
        seen.add(id(node))
        assert all(isinstance(child, Value) for child in node._prev)
        assert node.grad == 0
        stack.extend(node._prev)

    assert len(seen) == first.reachable_nodes == second.reachable_nodes
