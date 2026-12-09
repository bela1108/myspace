"""
Spectral bipartivity measure.
"""

import networkx as nx
from networkx.utils.decorators import not_implemented_for

__all__ = ["spectral_bipartivity"]


@not_implemented_for("directed")
@nx._dispatchable(edge_attrs="weight")
def spectral_bipartivity(G, nodes=None, weight="weight"):
    """Returns the spectral bipartivity.

    Parameters
    ----------
    G : NetworkX graph

    nodes : iterable, optional (default is all nodes)
      Nodes to return value of spectral bipartivity contribution.

    weight : string or None  optional (default = 'weight')
      Edge data key to use for edge weights. If None, weights set to 1.

    Returns
    -------
    sb : float or dict
       A single number if the keyword nodes is not specified, or
       a dictionary keyed by node with the spectral bipartivity contribution
       of that node as the value.

    Examples
    --------
    >>> from networkx.algorithms import bipartite
    >>> G = nx.path_graph(4)
    >>> bipartite.spectral_bipartivity(G)
    1.0

    Notes
    -----
    This implementation uses sparse matrix exponentiation, which avoids
    materializing a dense adjacency matrix for large sparse graphs.

    See Also
    --------
    color

    References
    ----------
    .. [1] E. Estrada and J. A. Rodríguez-Velázquez, "Spectral measures of
       bipartivity in complex networks", PhysRev E 72, 046105 (2005)
    """
    nodelist = list(G)  # ordering of nodes in matrix
    global_value, node_values = _spectral_bipartivity(
        G, nodelist=nodelist, weight=weight
    )
    if nodes is None:
        return global_value

    index = dict(zip(nodelist, range(len(nodelist))))
    return {node: node_values[index[node]] for node in nodes}


def _spectral_bipartivity(G, *, nodelist, weight):
    import numpy as np
    from scipy.sparse import eye
    from scipy.sparse.linalg import eigsh, expm_multiply

    node_count = len(nodelist)
    if node_count == 0:
        return 1.0, {}

    A = nx.to_scipy_sparse_array(
        G, nodelist=nodelist, weight=weight, format="csr", dtype=float
    )
    index = dict(zip(nodelist, range(node_count)))
    node_ratios = np.empty(node_count)
    plus_log_terms = []
    minus_log_terms = []
    tiny = np.finfo(float).tiny
    batch_size = 64

    for component in nx.connected_components(G):
        component_indices = np.fromiter(
            (index[node] for node in component), dtype=int, count=len(component)
        )
        component_indices.sort()
        component_size = component_indices.size

        if component_size == 1:
            node_ratios[component_indices[0]] = 1.0
            plus_log_terms.append(0.0)
            minus_log_terms.append(0.0)
            continue

        component_A = A[component_indices, :][:, component_indices]
        if component_size == 2:
            edge_weight = float(component_A[0, 1])
            eigenvalue_min = -edge_weight
            eigenvalue_max = edge_weight
        else:
            eigenvalues = eigsh(
                component_A, k=2, which="BE", return_eigenvectors=False
            )
            eigenvalue_min = float(eigenvalues.min())
            eigenvalue_max = float(eigenvalues.max())
        component_eye = eye(component_size, format="csr", dtype=float)
        shifted_plus = component_A - eigenvalue_max * component_eye
        shifted_minus = -component_A + eigenvalue_min * component_eye
        plus_diagonal = np.empty(component_size)
        minus_diagonal = np.empty(component_size)

        for start in range(0, component_size, batch_size):
            stop = min(start + batch_size, component_size)
            width = stop - start
            basis = np.zeros((component_size, width))
            basis[start:stop, :] = np.eye(width)
            plus = expm_multiply(shifted_plus, basis)
            minus = expm_multiply(shifted_minus, basis)
            for offset in range(width):
                plus_diagonal[start + offset] = plus[start + offset, offset]
                minus_diagonal[start + offset] = minus[start + offset, offset]

        plus_diagonal = np.maximum(plus_diagonal, tiny)
        minus_diagonal = np.maximum(minus_diagonal, tiny)
        log_ratio = (
            -eigenvalue_max
            - eigenvalue_min
            + np.log(minus_diagonal)
            - np.log(plus_diagonal)
        )
        ratio = np.exp(np.minimum(log_ratio, 0.0))
        node_ratios[component_indices] = 0.5 * (1.0 + ratio)
        plus_log_terms.append(eigenvalue_max + np.log(plus_diagonal.sum()))
        minus_log_terms.append(-eigenvalue_min + np.log(minus_diagonal.sum()))

    global_log_ratio = _logsumexp(minus_log_terms) - _logsumexp(plus_log_terms)
    global_ratio = np.exp(np.minimum(global_log_ratio, 0.0))
    global_value = float(0.5 * (1.0 + global_ratio))
    node_values = {
        node: float(value)
        for node, value in zip(nodelist, node_ratios, strict=True)
    }
    return global_value, node_values


def _logsumexp(values):
    import numpy as np

    values = np.asarray(values, dtype=float)
    maximum = values.max()
    return maximum + np.log(np.exp(values - maximum).sum())
