import json
import warnings
from types import SimpleNamespace

import numpy as np
import pandas as pd
import pytest

from patsy import dmatrices
from patsy.row_alignment import (
    RowAlignmentError,
    RowSource,
    align_training_data,
    iter_aligned_batches,
)

FORMULA = "y ~ x + C(group)"


def make_fixture(n=51):
    row_ids = np.arange(n, dtype=np.int64)
    business_ids = row_ids // 3
    x = np.arange(n, dtype=float)
    y = x + 0.1
    x[::13] = np.nan
    y[::17] = np.nan
    group = np.resize(np.array(["甲", "乙", "丙"], dtype=object), n)
    weights = ((row_ids % 97) + 1).astype(float) / 97.0
    x_valid = np.flatnonzero(np.isfinite(x))
    y_valid = np.flatnonzero(np.isfinite(y))
    joint = np.flatnonzero(np.isfinite(x) & np.isfinite(y))
    return SimpleNamespace(
        n=n,
        row_ids=row_ids,
        business_ids=business_ids,
        x=x,
        y=y,
        group=group,
        weights=weights,
        x_valid=x_valid,
        y_valid=y_valid,
        joint=joint,
        x_missing=np.flatnonzero(~np.isfinite(x)),
        y_missing=np.flatnonzero(~np.isfinite(y)),
    )


def raw_sources(fixture):
    return {
        "design": RowSource(
            pd.DataFrame({"x": fixture.x, "group": fixture.group}),
            fixture.row_ids,
            "design",
            fixture.business_ids,
        ),
        "response": RowSource(
            fixture.y,
            fixture.row_ids,
            "response",
            fixture.business_ids,
        ),
        "weights": RowSource(
            fixture.weights,
            fixture.row_ids,
            "weights",
            fixture.business_ids,
        ),
    }


def reference_matrices(fixture, formula=FORMULA):
    frame = pd.DataFrame({"y": fixture.y, "x": fixture.x, "group": fixture.group})
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", RuntimeWarning)
        return dmatrices(formula, frame)


def concatenate_batches(batches):
    nonempty = [batch for batch in batches if len(batch)]
    row_ids = np.concatenate([batch.row_ids for batch in nonempty])
    design = np.vstack([np.asarray(batch.design) for batch in nonempty])
    response = np.vstack([np.asarray(batch.response) for batch in nonempty])
    weights = np.concatenate([batch.weights for batch in nonempty])
    issues = [issue for batch in batches for issue in batch.issues]
    return row_ids, design, response, weights, issues


def test_51_row_alignment_matches_reference_and_reports_issues():
    fixture = make_fixture()
    audit = []
    batches = list(
        iter_aligned_batches(
            raw_sources(fixture),
            window_size=51,
            order="id",
            formula=FORMULA,
            issue_sink=audit.extend,
        )
    )

    assert len(batches) == 1
    batch = batches[0]
    assert batch.row_ids.tolist() == fixture.joint.tolist()
    assert batch.design.shape == (45, 4)
    assert batch.response.shape == (45, 1)
    assert batch.weights.shape == (45,)
    np.testing.assert_allclose(batch.weights, fixture.weights[fixture.joint])

    reference_y, reference_x = reference_matrices(fixture)
    np.testing.assert_array_equal(np.asarray(batch.response), np.asarray(reference_y))
    np.testing.assert_allclose(
        np.asarray(batch.design), np.asarray(reference_x), rtol=0.0, atol=0.0
    )

    issues = batch.issues
    assert len(issues) == 7
    assert {issue.row_id for issue in issues} == set(
        np.r_[fixture.x_missing, fixture.y_missing].tolist()
    )
    assert audit == list(issues)
    assert {issue.stage for issue in issues} == {"design", "response"}
    json.dumps([issue.to_dict() for issue in issues], ensure_ascii=False)


def test_separately_filtered_sources_join_by_true_ids():
    fixture = make_fixture()
    design_data = pd.DataFrame(
        {
            "x": fixture.x[fixture.x_valid],
            "group": fixture.group[fixture.x_valid],
        },
        index=fixture.business_ids[fixture.x_valid],
    )
    sources = {
        "design": RowSource(
            design_data,
            fixture.row_ids[fixture.x_valid],
            "design",
            fixture.business_ids[fixture.x_valid],
        ),
        "response": RowSource(
            fixture.y[fixture.y_valid],
            fixture.row_ids[fixture.y_valid],
            "response",
            fixture.business_ids[fixture.y_valid],
        ),
        "weights": RowSource(
            fixture.weights,
            fixture.row_ids,
            "weights",
            fixture.business_ids,
        ),
    }

    batches = list(
        iter_aligned_batches(
            sources,
            window_size=2000,
            order="source",
            formula=FORMULA,
        )
    )
    batch = batches[0]

    assert batch.row_ids.tolist() == fixture.joint.tolist()
    assert batch.design.shape == (45, 4)
    assert batch.response.shape == (45, 1)
    assert np.asarray(batch.design)[0, -1] == fixture.x[fixture.joint[0]]
    assert np.asarray(batch.response)[0, 0] == fixture.y[fixture.joint[0]]
    assert batch.weights[0] == fixture.weights[fixture.joint[0]]

    response_issues = [issue for issue in batch.issues if issue.stage == "response"]
    assert {(issue.reason, int(issue.row_id)) for issue in response_issues} == {
        ("row_id_not_in_source", 17),
        ("row_id_not_in_source", 34),
    }


@pytest.mark.parametrize("window_size", [1, 2, 7, 51])
def test_window_sizes_and_id_order_match_reference(window_size):
    fixture = make_fixture()
    reference_y, reference_x = reference_matrices(fixture)
    design_infos = [reference_y.design_info, reference_x.design_info]

    batches = list(
        iter_aligned_batches(
            raw_sources(fixture),
            window_size=window_size,
            order="id",
            formula=FORMULA,
            design_infos=design_infos,
        )
    )
    row_ids, design, response, weights, _ = concatenate_batches(batches)

    assert row_ids.tolist() == fixture.joint.tolist()
    assert design.shape == np.asarray(reference_x).shape
    assert response.shape == np.asarray(reference_y).shape
    np.testing.assert_array_equal(design, np.asarray(reference_x))
    np.testing.assert_array_equal(response, np.asarray(reference_y))
    np.testing.assert_allclose(weights, fixture.weights[fixture.joint])


def test_independent_source_reordering_preserves_each_row():
    fixture = make_fixture()
    rng = np.random.default_rng(20261210)
    design_order = rng.permutation(fixture.n)
    response_order = rng.permutation(fixture.n)
    weight_order = rng.permutation(fixture.n)

    reference_y, reference_x = reference_matrices(fixture)
    design_infos = [reference_y.design_info, reference_x.design_info]

    sources = {
        "design": RowSource(
            pd.DataFrame(
                {
                    "x": fixture.x[design_order],
                    "group": fixture.group[design_order],
                }
            ),
            fixture.row_ids[design_order],
            "design",
            fixture.business_ids[design_order],
        ),
        "response": RowSource(
            fixture.y[response_order],
            fixture.row_ids[response_order],
            "response",
            fixture.business_ids[response_order],
        ),
        "weights": RowSource(
            fixture.weights[weight_order],
            fixture.row_ids[weight_order],
            "weights",
            fixture.business_ids[weight_order],
        ),
    }

    batches = list(
        iter_aligned_batches(
            sources,
            window_size=8,
            order="source",
            formula=FORMULA,
            design_infos=design_infos,
        )
    )

    streamed = {}
    for batch in batches:
        for local_index, row_id in enumerate(batch.row_ids):
            streamed[int(row_id)] = (
                np.asarray(batch.design)[local_index],
                np.asarray(batch.response)[local_index, 0],
                float(batch.weights[local_index]),
            )

    assert set(streamed) == set(fixture.joint.tolist())
    for reference_index, row_id in enumerate(fixture.joint):
        design_row, response_value, weight_value = streamed[int(row_id)]
        np.testing.assert_array_equal(
            design_row, np.asarray(reference_x)[reference_index]
        )
        assert response_value == np.asarray(reference_y)[reference_index, 0]
        assert weight_value == fixture.weights[row_id]


def test_shuffled_batches_accumulate_reference_weighted_fit():
    fixture = make_fixture()
    reference_y, reference_x = reference_matrices(fixture)
    reference_y_array = np.asarray(reference_y)
    reference_x_array = np.asarray(reference_x)
    reference_weights = fixture.weights[fixture.joint]
    reference_coefficients = np.linalg.solve(
        reference_x_array.T @ (reference_weights[:, None] * reference_x_array),
        reference_x_array.T @ (reference_weights * reference_y_array.ravel()),
    )

    rng = np.random.default_rng(20261210)
    design_order = rng.permutation(fixture.n)
    response_order = rng.permutation(fixture.n)
    weight_order = rng.permutation(fixture.n)
    sources = {
        "design": RowSource(
            pd.DataFrame(
                {
                    "x": fixture.x[design_order],
                    "group": fixture.group[design_order],
                }
            ),
            fixture.row_ids[design_order],
            "design",
            fixture.business_ids[design_order],
        ),
        "response": RowSource(
            fixture.y[response_order],
            fixture.row_ids[response_order],
            "response",
            fixture.business_ids[response_order],
        ),
        "weights": RowSource(
            fixture.weights[weight_order],
            fixture.row_ids[weight_order],
            "weights",
            fixture.business_ids[weight_order],
        ),
    }

    cross_product = np.zeros((reference_x_array.shape[1],) * 2)
    cross_target = np.zeros(reference_x_array.shape[1])
    seen_rows = 0
    for batch in iter_aligned_batches(
        sources,
        window_size=7,
        order="source",
        formula=FORMULA,
        design_infos=[reference_y.design_info, reference_x.design_info],
    ):
        if not len(batch):
            continue
        design = np.asarray(batch.design)
        response = np.asarray(batch.response).ravel()
        cross_product += design.T @ (batch.weights[:, None] * design)
        cross_target += design.T @ (batch.weights * response)
        seen_rows += len(batch)

    streamed_coefficients = np.linalg.solve(cross_product, cross_target)
    assert seen_rows == len(fixture.joint)
    np.testing.assert_allclose(
        streamed_coefficients,
        reference_coefficients,
        rtol=1e-10,
        atol=1e-12,
    )


def test_formula_created_missing_removes_only_that_sample():
    n = 51
    row_ids = np.arange(n, dtype=np.int64)
    z = np.arange(n, dtype=float)
    response = 2.0 * z + 1.0
    group = np.resize(np.array(["甲", "乙", "丙"], dtype=object), n)
    formula = "y ~ np.sqrt(z - 25) + C(group)"
    frame = pd.DataFrame({"y": response, "z": z, "group": group})

    with warnings.catch_warnings():
        warnings.simplefilter("ignore", RuntimeWarning)
        reference_y, reference_x = dmatrices(formula, frame)

    sources = {
        "design": RowSource({"z": z, "group": group}, row_ids, "design"),
        "response": RowSource(response, row_ids, "response"),
    }
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", RuntimeWarning)
        batches = list(
            iter_aligned_batches(
                sources,
                window_size=10,
                order="id",
                formula=formula,
                design_infos=[reference_y.design_info, reference_x.design_info],
            )
        )
    row_ids_out, design, response_out, _, issues = concatenate_batches(batches)

    assert row_ids_out.tolist() == list(range(25, n))
    formula_issues = [issue for issue in issues if issue.stage == "formula"]
    assert {int(issue.row_id) for issue in formula_issues} == set(range(25))
    assert design.shape == np.asarray(reference_x).shape
    np.testing.assert_allclose(design, np.asarray(reference_x), rtol=1e-12, atol=1e-12)
    np.testing.assert_allclose(
        response_out, np.asarray(reference_y), rtol=1e-12, atol=1e-12
    )


def test_missing_weights_default_to_ones():
    fixture = make_fixture()
    sources = {
        "design": RowSource(
            pd.DataFrame({"x": fixture.x, "group": fixture.group}),
            fixture.row_ids,
        ),
        "response": RowSource(fixture.y, fixture.row_ids),
    }
    result = align_training_data(
        sources,
        window_size=51,
        order="id",
        formula=FORMULA,
    )
    assert result.weights.shape == (45,)
    np.testing.assert_array_equal(result.weights, np.ones(45))


def test_string_ids_and_missing_weight_are_traceable():
    fixture = make_fixture()
    string_ids = np.array(
        ["row-{index:03d}".format(index=index) for index in range(fixture.n)]
    )
    weights = fixture.weights.copy()
    weights[7] = np.nan

    sources = {
        "design": RowSource(
            pd.DataFrame({"x": fixture.x, "group": fixture.group}),
            string_ids,
            "design",
            fixture.business_ids,
        ),
        "response": RowSource(
            fixture.y,
            string_ids,
            "response",
            fixture.business_ids,
        ),
        "weights": RowSource(
            weights,
            string_ids,
            "weights",
            fixture.business_ids,
        ),
    }

    batches = list(
        iter_aligned_batches(
            sources,
            window_size=51,
            order="id",
            formula=FORMULA,
        )
    )
    batch = batches[0]
    expected_ids = fixture.joint[fixture.joint != 7]

    assert len(batch) == 44
    assert batch.row_ids.tolist() == [
        "row-{index:03d}".format(index=int(row_id)) for row_id in expected_ids
    ]
    assert np.all(np.isfinite(batch.weights))
    weight_issues = [issue for issue in batch.issues if issue.stage == "weights"]
    assert len(weight_issues) == 1
    assert weight_issues[0].row_id == "row-007"
    assert weight_issues[0].reason == "missing_value"
    assert weight_issues[0].business_id == fixture.business_ids[7]
    json.dumps([issue.to_dict() for issue in batch.issues], ensure_ascii=False)


def test_duplicate_true_ids_and_bad_window_are_rejected():
    with pytest.raises(RowAlignmentError):
        RowSource(np.ones(3), np.array([1, 1, 2]))

    source = RowSource(np.arange(3.0), np.arange(3))
    with pytest.raises(ValueError):
        list(
            iter_aligned_batches(
                {"design": source, "response": source},
                window_size=0,
            )
        )


def test_window_bounds_are_respected():
    n = 100
    ids = np.arange(n)
    source = RowSource(np.arange(n, dtype=float), ids)
    batches = list(
        iter_aligned_batches(
            {"design": source, "response": source},
            window_size=25,
            order="id",
            formula=None,
        )
    )
    assert [len(batch) for batch in batches] == [25, 25, 25, 25]
    assert np.concatenate([batch.row_ids for batch in batches]).tolist() == list(
        range(n)
    )
