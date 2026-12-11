# Support various prediction methods for predicting cluster membership
# of new or unseen points. There are several ways to interpret how
# to do this correctly, so we provide several methods for
# the different use cases that may arise.

from typing import NamedTuple

import numpy as np

from joblib import Parallel, delayed
from joblib.parallel import cpu_count
from sklearn.neighbors import KDTree, BallTree
from .dist_metrics import DistanceMetric
from ._hdbscan_tree import (recurse_leaf_dfs, _build_parent_to_children,
                            _bfs_from_dict, _get_leaves_from_dict)
from ._prediction_utils import (get_tree_row_with_child,
                                dist_membership_vector,
                                outlier_membership_vector,
                                prob_in_some_cluster,
                                all_points_dist_membership_vector,
                                all_points_outlier_membership_vector,
                                all_points_prob_in_some_cluster)
from warnings import warn


def _group_by_parent(tree):
    """Group a raw condensed tree by the ``parent`` field in a single pass.

    The condensed tree stores one row per (parent, child) edge. A lot of the
    prediction code needs, for a given ``parent`` cluster, the maximum
    ``lambda_val`` over its rows (and sometimes the rows themselves). The
    historical idiom did that with a fresh boolean-mask scan of the *whole*
    tree for every cluster::

        tree['lambda_val'][tree['parent'] == cluster].max()

    which is O(n) per cluster, i.e. O(n * num_clusters) overall (and a clean
    O(n^2) when looping over every distinct parent). This helper does the
    grouping once: O(n log n) to sort by parent, then a single grouped reduce.

    Parameters
    ----------
    tree : structured ndarray
        A raw condensed tree with at least ``parent`` and ``lambda_val`` fields.

    Returns
    -------
    max_lambda : dict {int parent -> float max lambda_val among its rows}

    row_indices : dict {int parent -> ndarray of row indices with that parent}
        Indices are in ascending (original-row) order, so downstream selection
        preserves the same ordering as the old boolean-mask approach.
    """
    parents = tree['parent']
    if len(parents) == 0:
        return {}, {}

    # Stable sort keeps original row order within each parent group, so the
    # row_indices arrays match the order a boolean mask would have produced.
    order = np.argsort(parents, kind='stable')
    sorted_parents = parents[order]
    # boundaries[k] = first row of the k-th distinct parent in sorted order.
    boundaries = np.concatenate((
        [0],
        np.flatnonzero(sorted_parents[1:] != sorted_parents[:-1]) + 1,
    ))
    keys = sorted_parents[boundaries]

    group_max = np.maximum.reduceat(tree['lambda_val'][order], boundaries)
    max_lambda = dict(zip(keys, group_max.tolist()))
    # np.split returns views into `order` (no copy) -> one index array per parent
    row_indices = dict(zip(keys, np.split(order, boundaries[1:])))
    return max_lambda, row_indices


def _cluster_tree_lookup(cluster_tree):
    """Map each cluster's ``child`` id to its ``(parent, lambda_val)``.

    Lets the per-point walk-up in ``_find_cluster_and_probability`` find a
    cluster's parent in O(1) instead of re-scanning ``cluster_tree['child'] ==
    potential_cluster`` (an O(C) boolean mask plus two indexed copies) on every
    step of every point. Built once per predict call; the dict holds C entries
    (only clusters, not points), replacing the transient per-step masks, so
    peak memory does not rise.
    """
    return {
        int(child): (int(parent), lambda_val)
        for child, parent, lambda_val in zip(
            cluster_tree["child"], cluster_tree["parent"], cluster_tree["lambda_val"]
        )
    }


class PredictionData(object):
    """
    Extra data that allows for faster prediction if cached.

    Parameters
    ----------

    data : array (n_samples, n_features)
        The original data set that was clustered

    condensed_tree : CondensedTree
        The condensed tree object created by a clustering

    min_samples : int
        The min_samples value used in clustering

    tree_type : string, optional
        Which type of space tree to use for core distance computation.
        One of:
            * ``kdtree``
            * ``balltree``

    metric : string, optional
        The metric used to determine distance for the clustering.
        This is the metric that will be used for the space tree to determine
        core distances etc.

    core_dist_n_jobs : int, optional (default=1)
        Number of threads used to compute the core distances. Only used with
        ``tree_type='kdtree'`` and more than 16384 rows; otherwise the query
        runs on one thread. For ``core_dist_n_jobs`` below -1, (n_cpus + 1 +
        core_dist_n_jobs) are used.

    **kwargs :
        Any further arguments to the metric.

    Attributes
    ----------

    raw_data : array (n_samples, n_features)
        The original data set that was clustered

    tree : KDTree or BallTree
        A space partitioning tree that can be queried for nearest neighbors.

    core_distances : array (n_samples,)
        The core distances for every point in the original data set.

    cluster_map : dict
        A dictionary mapping cluster numbers in the condensed tree to labels
        in the final selected clustering.

    cluster_tree : structured array
        A version of the condensed tree that only contains clusters, not
        individual points.

    max_lambdas : dict
        A dictionary mapping cluster numbers in the condensed tree to the
        maximum lambda value seen in that cluster.
    """
    _tree_type_map = {'kdtree': KDTree, 'balltree': BallTree}

    def _clusters_below(self, cluster):
        result = []
        to_process = [cluster]

        while to_process:
            result.extend(to_process)
            to_process = \
                self.cluster_tree['child'][np.isin(self.cluster_tree['parent'],
                                                   to_process)]
            to_process = to_process.tolist()

        return result

    def _recurse_leaf_dfs(self, current_node):
        children = self.cluster_tree[self.cluster_tree['parent'] == current_node]['child']
        if len(children) == 0:
            return [current_node, ]
        else:
            return sum(
                [recurse_leaf_dfs(self.cluster_tree, child) for child in children], [])

    def __init__(self, data, condensed_tree, min_samples,
                 tree_type='kdtree', metric='euclidean', core_dist_n_jobs=1,
                 **kwargs):
        self.raw_data = data.astype(np.float64)
        self.tree = self._tree_type_map[tree_type](self.raw_data,
                                                   metric=metric, **kwargs)
        self.core_distances = _query_core_distances(
            self.tree, data, min_samples, core_dist_n_jobs)
        self.dist_metric = DistanceMetric.get_metric(metric, **kwargs)

        selected_clusters = sorted(condensed_tree._select_clusters())
        # raw_condensed_tree = condensed_tree.to_numpy()
        raw_condensed_tree = condensed_tree._raw_tree

        self.cluster_map = {c: n for n, c in enumerate(sorted(list(selected_clusters)))}
        self.reverse_cluster_map = {n: c for c, n in self.cluster_map.items()}

        self.cluster_tree = raw_condensed_tree[raw_condensed_tree['child_size'] > 1]
        self.max_lambdas = {}
        self.leaf_max_lambdas = {}
        self.exemplars = []

        all_clusters = set(np.hstack([self.cluster_tree['parent'],
                                      self.cluster_tree['child']]))

        # Group the raw tree by parent once instead of re-scanning it per
        # cluster/leaf below (see _group_by_parent).
        group_max_lambda, group_rows = _group_by_parent(raw_condensed_tree)
        # Index the cluster tree once instead of scanning it at every node walked.
        parent_to_children = _build_parent_to_children(self.cluster_tree)

        for cluster in all_clusters:
            self.leaf_max_lambdas[cluster] = group_max_lambda[cluster]

        for cluster in selected_clusters:
            self.max_lambdas[cluster] = group_max_lambda[cluster]

            for sub_cluster in _bfs_from_dict(parent_to_children, cluster):
                self.cluster_map[sub_cluster] = self.cluster_map[cluster]
                self.max_lambdas[sub_cluster] = self.max_lambdas[cluster]

            # Collect each leaf's exemplar points and concatenate once. The old
            # code re-hstacked the growing array every iteration, copying all
            # accumulated points each time (O(k^2) in the exemplar count).
            exemplar_parts = []
            for leaf in _get_leaves_from_dict(parent_to_children, cluster):
                leaf_rows = group_rows[leaf]
                leaf_max_lambda = group_max_lambda[leaf]
                points = raw_condensed_tree['child'][
                    leaf_rows[raw_condensed_tree['lambda_val'][leaf_rows]
                              == leaf_max_lambda]
                ]
                exemplar_parts.append(points)

            cluster_exemplars = (np.hstack(exemplar_parts) if exemplar_parts
                                 else np.array([], dtype=np.int64))
            self.exemplars.append(self.raw_data[cluster_exemplars])


# Same cutoff as the Boruvka core distance split (_hdbscan_boruvka.pyx).
_MIN_ROWS_TO_SPLIT_QUERY = 16384
_MAX_ROWS_PER_QUERY_CHUNK = 4096


def _query_n_jobs(tree, n_rows, n_jobs):
    if n_jobs < 1:
        n_jobs = max(cpu_count() + 1 + n_jobs, 1)
    # Only KDTree is split: its metrics keep no scratch state, while some
    # BallTree metrics (e.g. mahalanobis) write a shared buffer per call.
    if not isinstance(tree, KDTree) or n_rows <= _MIN_ROWS_TO_SPLIT_QUERY:
        return 1
    return min(n_jobs, n_rows)


def _row_chunks(n_rows, n_jobs):
    n_chunks = -(-n_rows // _MAX_ROWS_PER_QUERY_CHUNK)
    n_chunks = n_jobs * -(-n_chunks // n_jobs)
    bounds = np.linspace(0, n_rows, n_chunks + 1).astype(np.intp)
    return [slice(start, stop) for start, stop in zip(bounds, bounds[1:])]


def _query_neighbors(tree, points, k, n_jobs):
    n_jobs = _query_n_jobs(tree, len(points), n_jobs)
    if n_jobs == 1:
        return tree.query(points, k=k)
    distances = np.empty((len(points), k), dtype=np.float64)
    indices = np.empty((len(points), k), dtype=np.intp)

    def query(rows):
        distances[rows], indices[rows] = tree.query(points[rows], k=k)

    # sklearn releases the GIL only on the default single-tree, depth-first
    # query path.
    Parallel(n_jobs=n_jobs, require="sharedmem")(
        delayed(query)(rows) for rows in _row_chunks(len(points), n_jobs))
    return distances, indices


def _query_core_distances(tree, data, min_samples, n_jobs):
    n_jobs = _query_n_jobs(tree, len(data), n_jobs)
    if n_jobs == 1:
        return tree.query(data, k=min_samples)[0][:, -1]
    core_distances = np.empty(len(data), dtype=np.float64)

    def query(rows):
        core_distances[rows] = tree.query(data[rows], k=min_samples)[0][:, -1]

    Parallel(n_jobs=n_jobs, require="sharedmem")(
        delayed(query)(rows) for rows in _row_chunks(len(data), n_jobs))
    return core_distances


def _find_neighbor_and_lambda(neighbor_indices, neighbor_distances,
                              core_distances, min_samples):
    """
    Find the nearest mutual reachability neighbor of a point, and  compute
    the associated lambda value for the point, given the mutual reachability
    distance to a nearest neighbor.

    Parameters
    ----------
    neighbor_indices : array (2 * min_samples, )
        An array of raw distance based nearest neighbor indices.

    neighbor_distances : array (2 * min_samples, )
        An array of raw distances to the nearest neighbors.

    core_distances : array (n_samples, )
        An array of core distances for all points

    min_samples : int
        The min_samples value used to generate core distances.

    Returns
    -------
    neighbor : int
        The index into the full raw data set of the nearest mutual reachability
        distance neighbor of the point.

    lambda_ : float
        The lambda value at which this point joins/merges with `neighbor`.
    """
    neighbor_core_distances = core_distances[neighbor_indices]
    point_core_distances = neighbor_distances[min_samples] * np.ones(
        neighbor_indices.shape[0])
    mr_distances = np.vstack((
        neighbor_core_distances,
        point_core_distances,
        neighbor_distances
    )).max(axis=0)

    nn_index = mr_distances.argmin()

    nearest_neighbor = neighbor_indices[nn_index]
    if mr_distances[nn_index] > 0.0:
        lambda_ = 1. / mr_distances[nn_index]
    else:
        lambda_ = np.finfo(np.double).max

    return nearest_neighbor, lambda_


def _extend_condensed_tree(tree, neighbor_indices, neighbor_distances,
                           core_distances, min_samples):
    """
    Create a new condensed tree with an additional point added, allowing for
    computations as if this point had been part of the original tree. Note
    that this makes as little change to the tree as possible, with no
    re-optimizing/re-condensing so that the selected clusters remain
    effectively unchanged.

    Parameters
    ----------
    tree : structured array
        The raw format condensed tree to update.

    neighbor_indices : array (2 * min_samples, )
        An array of raw distance based nearest neighbor indices.

    neighbor_distances : array (2 * min_samples, )
        An array of raw distances to the nearest neighbors.

    core_distances : array (n_samples, )
        An array of core distances for all points

    min_samples : int
        The min_samples value used to generate core distances.

    Returns
    -------
    new_tree : structured array
        The original tree with an extra row providing the parent cluster
        and lambda information for a new point given index -1.
    """
    tree_root = tree['parent'].min()

    nearest_neighbor, lambda_ = _find_neighbor_and_lambda(neighbor_indices,
                                                          neighbor_distances,
                                                          core_distances,
                                                          min_samples
                                                          )

    neighbor_tree_row = get_tree_row_with_child(tree, nearest_neighbor)
    potential_cluster = neighbor_tree_row['parent']

    if neighbor_tree_row['lambda_val'] <= lambda_:
        # New point departs with the old
        new_tree_row = (potential_cluster, -1, 1,
                        neighbor_tree_row['lambda_val'])
    else:
        # Find appropriate cluster based on lambda of new point
        while potential_cluster > tree_root and \
                tree[tree['child']
                     == potential_cluster]['lambda_val'] >= lambda_:
            potential_cluster = tree['parent'][tree['child'] == potential_cluster][0]

        new_tree_row = (potential_cluster, -1, 1, lambda_)

    return np.append(tree, new_tree_row)


def _find_cluster_and_probability(tree, cluster_tree, neighbor_indices,
                                  neighbor_distances, core_distances,
                                  cluster_map, max_lambdas,
                                  min_samples, cluster_tree_lookup=None,
                                  tree_root=None):
    """
    Return the cluster label (of the original clustering) and membership
    probability of a new data point.

    Parameters
    ----------
    tree : CondensedTree
        The condensed tree associated with the clustering.

    cluster_tree : structured_array
        The raw form of the condensed tree with only cluster information (no
        data on individual points). This is significantly more compact.

    neighbor_indices : array (2 * min_samples, )
        An array of raw distance based nearest neighbor indices.

    neighbor_distances : array (2 * min_samples, )
        An array of raw distances to the nearest neighbors.

    core_distances : array (n_samples, )
        An array of core distances for all points

    cluster_map : dict
        A dictionary mapping cluster numbers in the condensed tree to labels
        in the final selected clustering.

    max_lambdas : dict
        A dictionary mapping cluster numbers in the condensed tree to the
        maximum lambda value seen in that cluster.

    min_samples : int
        The min_samples value used to generate core distances.
    """
    raw_tree = tree._raw_tree
    # Callers predicting many points build the lookup/root once and pass them in
    # (see approximate_predict); otherwise build them here. Either way the
    # walk-up below has a single code path.
    if cluster_tree_lookup is None:
        cluster_tree_lookup = _cluster_tree_lookup(cluster_tree)
    if tree_root is None:
        tree_root = cluster_tree['parent'].min()

    nearest_neighbor, lambda_ = _find_neighbor_and_lambda(neighbor_indices,
                                                          neighbor_distances,
                                                          core_distances,
                                                          min_samples
                                                          )

    neighbor_tree_row = get_tree_row_with_child(raw_tree, nearest_neighbor)
    potential_cluster = neighbor_tree_row['parent']

    if neighbor_tree_row['lambda_val'] > lambda_:
        # Walk up to the appropriate cluster for the new point's lambda. Each
        # step is an O(1) dict lookup of (parent, lambda_val); the original
        # re-scanned ``cluster_tree['child'] == potential_cluster`` (an O(C)
        # mask plus indexed copies) on every step of every point.
        while potential_cluster > tree_root:
            entry = cluster_tree_lookup.get(int(potential_cluster))
            if entry is None or not (entry[1] >= lambda_):
                break
            potential_cluster = entry[0]

    if potential_cluster in cluster_map:
        cluster_label = cluster_map[potential_cluster]
    else:
        cluster_label = -1

    if cluster_label >= 0:
        max_lambda = max_lambdas[potential_cluster]

        if max_lambda > 0.0:
            lambda_ = min(max_lambda, lambda_)
            prob = (lambda_ / max_lambda)
        else:
            prob = 1.0
    else:
        prob = 0.0

    return cluster_label, prob, nearest_neighbor


def approximate_predict(clusterer, points_to_predict, return_connecting_points=False):
    """Predict the cluster label of new points. The returned labels
    will be those of the original clustering found by ``clusterer``,
    and therefore are not (necessarily) the cluster labels that would
    be found by clustering the original data combined with
    ``points_to_predict``, hence the 'approximate' label.

    If you simply wish to assign new points to an existing clustering
    in the 'best' way possible, this is the function to use. If you
    want to predict how ``points_to_predict`` would cluster with
    the original data under HDBSCAN the most efficient existing approach
    is to simply recluster with the new point(s) added to the original dataset.

    Parameters
    ----------
    clusterer : HDBSCAN
        A clustering object that has been fit to the data and
        either had ``prediction_data=True`` set, or called the
        ``generate_prediction_data`` method after the fact.

    points_to_predict : array, or array-like (n_samples, n_features)
        The new data points to predict cluster labels for. They should
        have the same dimensionality as the original dataset over which
        clusterer was fit.
    
    return_connecting_points : bool, optional
        Whether to return the index of the nearest neighbor in the original
        dataset for each of the ``points_to_predict``. Default is False

    Returns
    -------
    labels : array (n_samples,)
        The predicted labels of the ``points_to_predict``

    probabilities : array (n_samples,)
        The soft cluster scores for each of the ``points_to_predict``

    neighbors : array (n_samples,)
        The index of the nearest neighbor in the original dataset for each
        of the ``points_to_predict``. Only returned if 
        ``return_connecting_points=True``.

    See Also
    --------
    :py:func:`hdbscan.predict.membership_vector`
    :py:func:`hdbscan.predict.all_points_membership_vectors`

    """
    if clusterer.prediction_data_ is None:
        raise ValueError('Clusterer does not have prediction data!'
                         ' Try fitting with prediction_data=True set,'
                         ' or run generate_prediction_data on the clusterer')

    points_to_predict = np.asarray(points_to_predict)

    if points_to_predict.shape[1] != \
            clusterer.prediction_data_.raw_data.shape[1]:
        raise ValueError('New points dimension does not match fit data!')

    if clusterer.prediction_data_.cluster_tree.shape[0] == 0:
        warn('Clusterer does not have any defined clusters, new data'
             ' will be automatically predicted as noise.')
        labels = -1 * np.ones(points_to_predict.shape[0], dtype=np.int32)
        probabilities = np.zeros(points_to_predict.shape[0], dtype=np.float32)
        if return_connecting_points:
            neighbors = -1 * np.ones(points_to_predict.shape[0], dtype=np.int32)
            return labels, probabilities, neighbors
        return labels, probabilities

    labels = np.empty(points_to_predict.shape[0], dtype=np.int32)
    probabilities = np.empty(points_to_predict.shape[0], dtype=np.float64)
    if return_connecting_points:
        neighbors = np.empty(points_to_predict.shape[0], dtype=np.int32)

    min_samples = clusterer.min_samples or clusterer.min_cluster_size
    neighbor_distances, neighbor_indices = \
        _query_neighbors(
            clusterer.prediction_data_.tree, points_to_predict,
            2 * min_samples, clusterer.core_dist_n_jobs)

    cluster_tree = clusterer.prediction_data_.cluster_tree
    # Build the child -> (parent, lambda) lookup and root once, not per point.
    cluster_tree_lookup = _cluster_tree_lookup(cluster_tree)
    tree_root = cluster_tree['parent'].min()

    for i in range(points_to_predict.shape[0]):
        label, prob, neighbor = _find_cluster_and_probability(
            clusterer.condensed_tree_,
            cluster_tree,
            neighbor_indices[i],
            neighbor_distances[i],
            clusterer.prediction_data_.core_distances,
            clusterer.prediction_data_.cluster_map,
            clusterer.prediction_data_.max_lambdas,
            min_samples,
            cluster_tree_lookup,
            tree_root,
        )
        labels[i] = label
        probabilities[i] = prob
        if return_connecting_points:
            neighbors[i] = neighbor

    if return_connecting_points:
        return labels, probabilities, neighbors
    return labels, probabilities


def approximate_predict_scores(clusterer, points_to_predict):
    """Predict the outlier score of new points. The returned scores
    will be based on the original clustering found by ``clusterer``,
    and therefore are not (necessarily) the outlier scores that would
    be found by clustering the original data combined with
    ``points_to_predict``, hence the 'approximate' label.

    If you simply wish to calculate the outlier scores for new points
    in the 'best' way possible, this is the function to use. If you
    want to predict the outlier score of ``points_to_predict`` with
    the original data under HDBSCAN the most efficient existing approach
    is to simply recluster with the new point(s) added to the original dataset.

    Parameters
    ----------
    clusterer : HDBSCAN
        A clustering object that has been fit to the data and
        either had ``prediction_data=True`` set, or called the
        ``generate_prediction_data`` method after the fact.

    points_to_predict : array, or array-like (n_samples, n_features)
        The new data points to predict cluster labels for. They should
        have the same dimensionality as the original dataset over which
        clusterer was fit.

    Returns
    -------
    scores : array (n_samples,)
        The predicted scores of the ``points_to_predict``

    See Also
    --------
    :py:func:`hdbscan.predict.membership_vector`
    :py:func:`hdbscan.predict.all_points_membership_vectors`

    """
    try:
        clusterer.prediction_data_
    except AttributeError:
        raise ValueError('Clusterer does not have prediction data!'
                         ' Try fitting with prediction_data=True set,'
                         ' or run generate_prediction_data on the clusterer')

    points_to_predict = np.asarray(points_to_predict)

    if points_to_predict.shape[1] != \
            clusterer.prediction_data_.raw_data.shape[1]:
        raise ValueError('New points dimension does not match fit data!')

    if clusterer.prediction_data_.cluster_tree.shape[0] == 0:
        warn('Clusterer does not have any defined clusters, new data'
             ' will be automatically predicted as outliers.')
        scores = np.ones(points_to_predict.shape[0], dtype=np.int32)
        return scores

    scores = np.empty(points_to_predict.shape[0], dtype=np.float64)

    min_samples = clusterer.min_samples or clusterer.min_cluster_size
    neighbor_distances, neighbor_indices = \
        _query_neighbors(
            clusterer.prediction_data_.tree, points_to_predict,
            2 * min_samples, clusterer.core_dist_n_jobs)

    tree = clusterer.condensed_tree_._raw_tree

    parent_array = tree['parent']

    tree_root = parent_array.min()
    # Grouped max over parents in one pass (was an O(n^2) scan-per-parent loop).
    max_lambdas, _ = _group_by_parent(tree)

    for n in range(tree.shape[0] - 1, -1, -1):
        parent = parent_array[n]
        cluster = tree['child'][n]
        if cluster not in max_lambdas:
            continue
        if max_lambdas[cluster] > max_lambdas[parent]:
            max_lambdas[parent] = max_lambdas[cluster]

    for i in range(points_to_predict.shape[0]):
        neigh, lambda_ = _find_neighbor_and_lambda(
            neighbor_indices[i],
            neighbor_distances[i],
            clusterer.prediction_data_.core_distances,
            min_samples
        )

        neighbor_tree_row = get_tree_row_with_child(tree, neigh)
        potential_cluster = neighbor_tree_row['parent']

        if neighbor_distances[i].min() == 0:
            # the point is in the dataset, fix lambda for rounding errors
            lambda_ = neighbor_tree_row['lambda_val']

        max_lambda = max_lambdas[potential_cluster]

        if max_lambda > 0.0:
            scores[i] = (max_lambda - lambda_) / max_lambda
        else:
            scores[i] = 0.0

    return scores


def membership_vector(clusterer, points_to_predict):
    """Predict soft cluster membership. The result produces a vector
    for each point in ``points_to_predict`` that gives a probability that
    the given point is a member of a cluster for each of the selected clusters
    of the ``clusterer``.

    Parameters
    ----------
    clusterer : HDBSCAN
        A clustering object that has been fit to the data and
        either had ``prediction_data=True`` set, or called the
        ``generate_prediction_data`` method after the fact.

    points_to_predict : array, or array-like (n_samples, n_features)
        The new data points to predict cluster labels for. They should
        have the same dimensionality as the original dataset over which
        clusterer was fit.

    Returns
    -------
    membership_vectors : array (n_samples, n_clusters)
        The probability that point ``i`` is a member of cluster ``j`` is
        in ``membership_vectors[i, j]``.

    See Also
    --------
    :py:func:`hdbscan.predict.predict`
    :py:func:`hdbscan.predict.all_points_membership_vectors`
"""

    points_to_predict = points_to_predict.astype(np.float64)
    clusters = np.array(
        sorted(list(clusterer.condensed_tree_._select_clusters()))).astype(np.intp)

    result = np.empty((points_to_predict.shape[0], clusters.shape[0]),
                      dtype=np.float64)

    min_samples = clusterer.min_samples or clusterer.min_cluster_size
    neighbor_distances, neighbor_indices = \
        _query_neighbors(
            clusterer.prediction_data_.tree, points_to_predict,
            2 * min_samples, clusterer.core_dist_n_jobs)

    for i in range(points_to_predict.shape[0]):

        # We need to find where in the tree the new point would go
        # for the purposes of outlier membership approximation
        nearest_neighbor, lambda_ = \
            _find_neighbor_and_lambda(
                neighbor_indices[i],
                neighbor_distances[i],
                clusterer.prediction_data_.core_distances,
                min_samples)

        neighbor_tree_row = get_tree_row_with_child(
            clusterer.condensed_tree_._raw_tree, nearest_neighbor)

        if neighbor_tree_row['lambda_val'] <= lambda_:
            lambda_ = neighbor_tree_row['lambda_val']

        distance_vec = dist_membership_vector(
            points_to_predict[i],
            clusterer.prediction_data_.exemplars,
            clusterer.prediction_data_.dist_metric)
        outlier_vec = outlier_membership_vector(
            nearest_neighbor,
            lambda_,
            clusters,
            clusterer.condensed_tree_._raw_tree,
            clusterer.prediction_data_.leaf_max_lambdas,
            clusterer.prediction_data_.cluster_tree)

        result[i] = distance_vec ** 0.5 * outlier_vec ** 2.0
        result[i] /= result[i].sum()

        result[i] *= prob_in_some_cluster(
            nearest_neighbor,
            lambda_,
            clusters,
            clusterer.condensed_tree_._raw_tree,
            clusterer.prediction_data_.leaf_max_lambdas,
            clusterer.prediction_data_.cluster_tree)

    return result


def all_points_membership_vectors(clusterer):
    """Predict soft cluster membership vectors for all points in the
    original dataset the clusterer was trained on. This function is more
    efficient by making use of the fact that all points are already in the
    condensed tree, and processing in bulk.

    Parameters
    ----------
    clusterer : HDBSCAN
         A clustering object that has been fit to the data and
        either had ``prediction_data=True`` set, or called the
        ``generate_prediction_data`` method after the fact.
        This method does not work if the clusterer was trained
        with ``metric='precomputed'``.

    Returns
    -------
    membership_vectors : array (n_samples, n_clusters)
        The probability that point ``i`` of the original dataset is a member of
        cluster ``j`` is in ``membership_vectors[i, j]``.

    See Also
    --------
    :py:func:`hdbscan.predict.predict`
    :py:func:`hdbscan.predict.all_points_membership_vectors`
    """
    clusters = np.array(sorted(list(clusterer.condensed_tree_._select_clusters()))).astype(np.intp)
    all_points = clusterer.prediction_data_.raw_data

    # When no clusters found, return array of 0's
    if clusters.size == 0:
        return np.zeros(all_points.shape[0])

    distance_vecs = all_points_dist_membership_vector(
        all_points,
        clusterer.prediction_data_.exemplars,
        clusterer.prediction_data_.dist_metric)
    outlier_vecs = all_points_outlier_membership_vector(
        clusters,
        clusterer.condensed_tree_._raw_tree,
        clusterer.prediction_data_.leaf_max_lambdas,
        clusterer.prediction_data_.cluster_tree)
    in_cluster_probs = all_points_prob_in_some_cluster(
        clusters,
        clusterer.condensed_tree_._raw_tree,
        clusterer.prediction_data_.leaf_max_lambdas,
        clusterer.prediction_data_.cluster_tree)

    result = distance_vecs * outlier_vecs
    row_sums = result.sum(axis=1)
    result = result / row_sums[:, np.newaxis]
    result *= in_cluster_probs[:, np.newaxis]

    return result


# Soft-candidate chunks are sized so the dense per-chunk scratch space stays
# well under the streaming memory budget (2 MiB above caller-owned inputs and
# outputs); see ``_soft_candidate_chunk_size``.
_SOFT_CANDIDATE_MEMORY_BUDGET = 1 << 20


class SoftMembershipCandidates(NamedTuple):
    """Soft cluster evidence for one chunk of query points.

    Every array has one entry per query point in the chunk, in input order.

    Attributes
    ----------
    row_offsets : ndarray, shape (chunk_size + 1,), dtype intp
        CSR-style offsets into ``cluster_indices`` / ``probabilities``.
        Point ``i`` owns ``cluster_indices[row_offsets[i]:row_offsets[i + 1]]``.
    cluster_indices : ndarray, dtype intp
        Selected-cluster index for every retained candidate. Indices match the
        column order of :func:`membership_vector`.
    probabilities : ndarray, dtype float64
        Soft probability mass of every retained candidate.
    total_mass : ndarray, shape (chunk_size,), dtype float64
        Full-row probability mass (sum over *all* clusters), before the
        top-``k`` truncation. Equal to the point's probability of belonging to
        *some* cluster, so it is 0 for points with genuinely zero support.
    unassigned_mass : ndarray, shape (chunk_size,), dtype float64
        Probability mass not attributed to any cluster, i.e. ``1 - total_mass``.
        This is the noise/outlier share and is non-zero even for points whose
        hard label is ``-1``; the soft evidence itself is never discarded.
    n_candidates : ndarray, shape (chunk_size,), dtype intp
        Number of retained candidates for the point (nonzero entries only).
        A value of 0 distinguishes genuinely zero support from mere truncation.
    truncated : ndarray, shape (chunk_size,), dtype bool
        True when the point has mass in more clusters than ``top_k`` could
        retain, so some mass lives only in ``total_mass``/``unassigned_mass``.
    """

    row_offsets: np.ndarray
    cluster_indices: np.ndarray
    probabilities: np.ndarray
    total_mass: np.ndarray
    unassigned_mass: np.ndarray
    n_candidates: np.ndarray
    truncated: np.ndarray


def _soft_candidate_chunk_size(n_clusters, min_samples, top_k, chunk_size):
    """Bound the dense scratch space of a chunk by the memory budget.

    The dominant per-chunk allocations are the neighbor query outputs
    (``2 * min_samples`` doubles + intps per row) and the dense membership
    rows (several ``n_clusters`` doubles per row) and the yielded sparse/dense
    output arrays. The model deliberately over-counts the temporaries created
    by the distance/outlier membership routines, so the true extra peak stays
    below the budget even when Cython/NumPy keep an intermediate alive.
    Shrinking the chunk never changes any per-point result.
    """
    n_clusters = max(int(n_clusters), 1)
    # Neighbor query outputs: 2 * min_samples (float64 + intp) entries/row.
    neighbor_bytes = 2 * int(min_samples) * 16
    # Dense membership row plus distance/outlier/power temporaries (6 rows),
    # each n_clusters float64 entries/row.
    dense_bytes = 6 * 8 * n_clusters
    # Per-row bookkeeping outputs plus retained sparse candidates.
    output_bytes = 4 * 8 + 8 + 1 + int(min(int(top_k), n_clusters)) * 16
    bytes_per_row = neighbor_bytes + dense_bytes + output_bytes
    budget_rows = max(1, _SOFT_CANDIDATE_MEMORY_BUDGET // bytes_per_row)
    return max(1, min(chunk_size, budget_rows))


def _soft_membership_row(prediction_data, raw_tree, clusters, point,
                         neighbor_indices, neighbor_distances, min_samples):
    """Dense soft membership row for one point.

    Mirrors :func:`membership_vector` exactly, including the lambda clipping
    against the nearest neighbor's tree row, so a dense materialization and
    the streamed candidates always agree point-for-point.
    """
    nearest_neighbor, lambda_ = _find_neighbor_and_lambda(
        neighbor_indices, neighbor_distances,
        prediction_data.core_distances, min_samples)

    neighbor_tree_row = get_tree_row_with_child(raw_tree, nearest_neighbor)
    if neighbor_tree_row['lambda_val'] <= lambda_:
        lambda_ = neighbor_tree_row['lambda_val']

    distance_vec = dist_membership_vector(
        point, prediction_data.exemplars, prediction_data.dist_metric)
    outlier_vec = outlier_membership_vector(
        nearest_neighbor, lambda_, clusters, raw_tree,
        prediction_data.leaf_max_lambdas, prediction_data.cluster_tree)

    row = distance_vec ** 0.5 * outlier_vec ** 2.0
    row /= row.sum()
    row *= prob_in_some_cluster(
        nearest_neighbor, lambda_, clusters, raw_tree,
        prediction_data.leaf_max_lambdas, prediction_data.cluster_tree)
    return row


def soft_membership_candidates(clusterer, points_to_predict, top_k=10,
                               chunk_size=128):
    """Yield sparse soft cluster candidates for query points, chunk by chunk.

    Unlike :func:`approximate_predict`, which returns a single hard label and
    drops the evidence for low-support/noise points, this streams the full
    soft evidence: the top-``top_k`` nonzero cluster candidates per point,
    the point's total in-cluster probability mass, and the mass left
    unassigned to any cluster. Hard labels are unaffected (their semantics
    still come from :func:`approximate_predict`); this is an additional view.

    Chunks are processed and yielded as soon as they are computed, so a
    caller can consume results incrementally without ever holding the full
    ``(n_queries, n_clusters)`` soft matrix. The extra peak working set,
    excluding the caller's own input and consumed outputs, is bounded by a
    small fixed budget (under 2 MiB), regardless of query count.

    Parameters
    ----------
    clusterer : HDBSCAN
        A fitted clusterer with prediction data (fit with
        ``prediction_data=True`` or via ``generate_prediction_data``).

    points_to_predict : array-like, shape (n_samples, n_features)
        New points to score, in the same feature space as the fit data.

    top_k : int, optional (default=10)
        Maximum number of nonzero cluster candidates retained per point.
        Ties at the cutoff are broken by ascending cluster index, so results
        are identical for any sharding of the points or query ordering.
        Retaining only the top ``k`` entries is reported via ``truncated``;
        it is never confused with a point that has genuinely zero support.

    chunk_size : int, optional (default=128)
        Maximum number of points processed per chunk. Chunks may be made
        smaller internally to respect the streaming memory budget; this does
        not change any per-point evidence or candidate ordering.

    Yields
    ------
    candidates : :class:`SoftMembershipCandidates`
        One chunk's worth of candidates. Concatenating the chunks (using
        ``row_offsets`` as CSR offsets) reconstructs the sparse result for all
        points, while ``total_mass`` / ``unassigned_mass`` preserve the mass
        that truncation or a hard noise label would otherwise hide.

    See Also
    --------
    :py:func:`hdbscan.prediction.membership_vector`
    :py:func:`hdbscan.prediction.approximate_predict`
    """
    try:
        clusterer.prediction_data_
    except AttributeError:
        raise ValueError('Clusterer does not have prediction data!'
                         ' Try fitting with prediction_data=True set,'
                         ' or run generate_prediction_data on the clusterer')
    if not isinstance(top_k, (int, np.integer)) or top_k < 1:
        raise ValueError('top_k must be a positive integer, got %r' % (top_k,))
    if not isinstance(chunk_size, (int, np.integer)) or chunk_size < 1:
        raise ValueError('chunk_size must be a positive integer, got %r'
                         % (chunk_size,))

    points_to_predict = np.asarray(points_to_predict, dtype=np.float64)
    if points_to_predict.ndim != 2:
        raise ValueError('points_to_predict must be 2-dimensional, got shape %r'
                         % (points_to_predict.shape,))
    if points_to_predict.shape[1] != \
            clusterer.prediction_data_.raw_data.shape[1]:
        raise ValueError('New points dimension does not match fit data!')

    clusters = np.array(sorted(
        list(clusterer.condensed_tree_._select_clusters()))).astype(np.intp)
    n_clusters = clusters.shape[0]
    n_queries = points_to_predict.shape[0]

    if n_clusters == 0:
        warn('Clusterer does not have any defined clusters, new data'
             ' has zero soft support and is fully unassigned.')
        for start in range(0, n_queries, chunk_size):
            stop = min(start + chunk_size, n_queries)
            size = stop - start
            yield SoftMembershipCandidates(
                row_offsets=np.zeros(size + 1, dtype=np.intp),
                cluster_indices=np.empty(0, dtype=np.intp),
                probabilities=np.empty(0, dtype=np.float64),
                total_mass=np.zeros(size, dtype=np.float64),
                unassigned_mass=np.ones(size, dtype=np.float64),
                n_candidates=np.zeros(size, dtype=np.intp),
                truncated=np.zeros(size, dtype=bool),
            )
        return

    top_k = int(min(top_k, n_clusters))
    min_samples = clusterer.min_samples or clusterer.min_cluster_size
    prediction_data = clusterer.prediction_data_
    raw_tree = clusterer.condensed_tree_._raw_tree
    effective_chunk_size = _soft_candidate_chunk_size(
        n_clusters, min_samples, top_k, int(chunk_size))

    for start in range(0, n_queries, effective_chunk_size):
        stop = min(start + effective_chunk_size, n_queries)
        size = stop - start
        chunk_points = points_to_predict[start:stop]

        neighbor_distances, neighbor_indices = _query_neighbors(
            prediction_data.tree, chunk_points,
            2 * min_samples, clusterer.core_dist_n_jobs)

        row_offsets = np.zeros(size + 1, dtype=np.intp)
        index_parts = []
        probability_parts = []
        total_mass = np.empty(size, dtype=np.float64)
        unassigned_mass = np.empty(size, dtype=np.float64)
        n_candidates = np.empty(size, dtype=np.intp)
        truncated = np.empty(size, dtype=bool)

        for local_i in range(size):
            row = _soft_membership_row(
                prediction_data, raw_tree, clusters, chunk_points[local_i],
                neighbor_indices[local_i], neighbor_distances[local_i],
                min_samples)

            mass = float(row.sum())
            total_mass[local_i] = mass
            unassigned_mass[local_i] = np.clip(1.0 - mass, 0.0, 1.0)

            nonzero, = np.nonzero(row)
            if nonzero.size == 0:
                n_candidates[local_i] = 0
                truncated[local_i] = False
            else:
                # Stable sort on descending mass; equal masses keep ascending
                # cluster-index order, which is invariant under sharding.
                order = nonzero[np.argsort(-row[nonzero], kind='stable')]
                kept = order[:top_k]
                n_candidates[local_i] = kept.size
                truncated[local_i] = nonzero.size > top_k
                index_parts.append(kept)
                probability_parts.append(row[kept])

            row_offsets[local_i + 1] = (
                row_offsets[local_i] + n_candidates[local_i])

        if index_parts:
            cluster_indices = np.concatenate(index_parts)
            probabilities = np.concatenate(probability_parts)
        else:
            cluster_indices = np.empty(0, dtype=np.intp)
            probabilities = np.empty(0, dtype=np.float64)

        yield SoftMembershipCandidates(
            row_offsets=row_offsets,
            cluster_indices=cluster_indices,
            probabilities=probabilities,
            total_mass=total_mass,
            unassigned_mass=unassigned_mass,
            n_candidates=n_candidates,
            truncated=truncated,
        )
