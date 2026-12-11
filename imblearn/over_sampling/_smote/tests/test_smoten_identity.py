"""Regression tests for encoding-independent, identity-stable SMOTEN."""

import numpy as np
from sklearn.preprocessing import OrdinalEncoder

from imblearn.over_sampling import SMOTEN
from imblearn.over_sampling._smote.base import (
    _stable_modal_categories,
    _stable_neighbor_indices,
)


def _make_categorical_batch(seed=20261211, n_samples=600, n_features=64):
    rng = np.random.RandomState(seed)
    n_categories = np.array(
        [12 + (feature_idx * 41) % 55 for feature_idx in range(n_features)],
        dtype=np.int64,
    )
    codes = np.empty((n_samples, n_features), dtype=np.int64)
    for feature_idx in range(n_features):
        n_cat = int(n_categories[feature_idx])
        weights = np.power(np.arange(1, n_cat + 1, dtype=float), -1.15)
        weights /= weights.sum()
        codes[:, feature_idx] = rng.choice(n_cat, size=n_samples, p=weights)

    y = np.array([0] * 90 + [1] * (n_samples - 90), dtype=np.int64)
    rng.shuffle(y)

    X = np.empty((n_samples, n_features), dtype=object)
    for feature_idx in range(n_features):
        X[:, feature_idx] = [
            f"cat{feature_idx}_{code}" for code in codes[:, feature_idx]
        ]

    permutations = [rng.permutation(int(n_cat)) for n_cat in n_categories]
    X_permuted_codes = codes.copy()
    permuted_categories = []
    for feature_idx in range(n_features):
        permutation = permutations[feature_idx]
        X_permuted_codes[:, feature_idx] = permutation[codes[:, feature_idx]]
        permuted_categories.append(
            np.array(
                [f"cat{feature_idx}_{code}" for code in permutation],
                dtype=object,
            )
        )
    return X, codes, X_permuted_codes, permutations, permuted_categories, y


def test_smoten_invariant_to_category_encoding():
    (
        X,
        codes,
        X_permuted,
        permutations,
        permuted_categories,
        y,
    ) = _make_categorical_batch()
    n_samples, n_features = X.shape
    seed = 7

    X_reference, _ = SMOTEN(random_state=seed).fit_resample(X, y)
    generated_reference = X_reference[n_samples:]

    # Same original labels, only the encoder category ordering is permuted.
    X_reordered_encoder, _ = SMOTEN(
        random_state=seed,
        categorical_encoder=OrdinalEncoder(categories=permuted_categories),
    ).fit_resample(X, y)
    np.testing.assert_array_equal(X_reordered_encoder[n_samples:], generated_reference)

    # Canonical integer encoding decoded back to the original labels.
    X_canonical_codes, _ = SMOTEN(random_state=seed).fit_resample(codes, y)
    decoded_codes = np.empty(
        (X_canonical_codes.shape[0] - n_samples, n_features), dtype=object
    )
    for feature_idx in range(n_features):
        decoded_codes[:, feature_idx] = [
            f"cat{feature_idx}_{int(code)}"
            for code in X_canonical_codes[n_samples:, feature_idx]
        ]
    np.testing.assert_array_equal(decoded_codes, generated_reference)

    # A permuted integer encoding, decoded through its identity mapping.
    X_permuted_res, _ = SMOTEN(random_state=seed).fit_resample(X_permuted, y)
    decoded_permuted = np.empty(
        (X_permuted_res.shape[0] - n_samples, n_features), dtype=object
    )
    for feature_idx in range(n_features):
        inverse = np.argsort(permutations[feature_idx])
        decoded_permuted[:, feature_idx] = [
            f"cat{feature_idx}_{int(inverse[int(code)])}"
            for code in X_permuted_res[n_samples:, feature_idx]
        ]
    np.testing.assert_array_equal(decoded_permuted, generated_reference)


def test_smoten_fixed_seed_is_deterministic():
    X, _, _, _, _, y = _make_categorical_batch()
    first, _ = SMOTEN(random_state=11).fit_resample(X, y)
    second, _ = SMOTEN(random_state=11).fit_resample(X, y)
    np.testing.assert_array_equal(first, second)


def test_stable_neighbor_indices_resolve_distance_ties_by_index():
    distance = np.array(
        [
            [0.0, 1.0, 1.0, 2.0],
            [1.0, 0.0, 2.0, 1.0],
            [1.0, 2.0, 0.0, 1.0],
            [2.0, 1.0, 1.0, 0.0],
        ]
    )
    neighbors = _stable_neighbor_indices(distance, k_neighbors=1)
    assert neighbors[0].tolist() == [0, 1]
    assert neighbors[3].tolist() == [3, 1]


def test_stable_modal_categories_tie_uses_earliest_identity():
    encoded = np.zeros((6, 1), dtype=np.int32)
    encoded[2, 0] = 1
    encoded[5, 0] = 0

    # Identities 5 (code 0) and 2 (code 1) tie in frequency; the earliest
    # original sample identity is index 2, which carries code 1.
    neighborhood = np.array([[5, 2]], dtype=np.int64)
    assert _stable_modal_categories(encoded, neighborhood).tolist() == [[1]]

    # The order of the neighbourhood columns must not change the result.
    reversed_neighborhood = np.array([[2, 5]], dtype=np.int64)
    assert _stable_modal_categories(encoded, reversed_neighborhood).tolist() == [[1]]


def test_smoten_singleton_minority_has_neighbor_support():
    X = np.array([["a", "x"], ["b", "y"], ["c", "z"], ["a", "x"]], dtype=object)
    y = np.array([0, 1, 1, 1])

    sampler = SMOTEN(random_state=42, k_neighbors=5)
    X_resampled, y_resampled = sampler.fit_resample(X, y)

    assert X_resampled.shape == (6, 2)
    np.testing.assert_array_equal(np.bincount(y_resampled), [3, 3])
    # The only class-0 sample has no other support: every generated row
    # must reproduce its original identity.
    np.testing.assert_array_equal(
        X_resampled[X.shape[0] :],
        np.array([["a", "x"], ["a", "x"]], dtype=object),
    )

    X_again, _ = SMOTEN(random_state=42, k_neighbors=5).fit_resample(X, y)
    np.testing.assert_array_equal(X_resampled, X_again)


def test_smoten_class_grouped_input_matches_reference():
    X, _, _, _, _, y = _make_categorical_batch()
    reference, _ = SMOTEN(random_state=7).fit_resample(X, y)
    order = np.concatenate([np.flatnonzero(y == klass) for klass in np.unique(y)])
    grouped, _ = SMOTEN(random_state=7).fit_resample(X[order], y[order])
    np.testing.assert_array_equal(grouped[X.shape[0] :], reference[X.shape[0] :])
