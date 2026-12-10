"""PageRank analysis of graph structure."""

import networkx as nx

__all__ = ["pagerank", "google_matrix", "PersonalizedPageRank"]


@nx._dispatchable(edge_attrs="weight")
def pagerank(
    G,
    alpha=0.85,
    personalization=None,
    max_iter=100,
    tol=1.0e-6,
    nstart=None,
    weight="weight",
    dangling=None,
):
    """Returns the PageRank of the nodes in the graph.

    PageRank computes a ranking of the nodes in the graph G based on
    the structure of the incoming links. It was originally designed as
    an algorithm to rank web pages.

    Parameters
    ----------
    G : graph
      A NetworkX graph.  Undirected graphs will be converted to a directed
      graph with two directed edges for each undirected edge.

    alpha : float, optional
      Damping parameter for PageRank, default=0.85.

    personalization : dict, optional
      The "personalization vector" consisting of a dictionary with a
      key some subset of graph nodes and personalization value each of those.
      At least one personalization value must be non-zero.
      If not specified, a nodes personalization value will be zero.
      By default, a uniform distribution is used.

    max_iter : integer, optional
      Maximum number of iterations in power method eigenvalue solver.

    tol : float, optional
      Error tolerance used to check convergence in power method solver.
      The iteration will stop after a tolerance of ``len(G) * tol`` is reached.

      .. note::

         For large graphs, choose the tolerance carefully. If ``len(G) * tol >= 2``,
         the power iteration may appear to converge after a single step regardless
         of the actual accuracy.

    nstart : dictionary, optional
      Starting value of PageRank iteration for each node.

    weight : key, optional
      Edge data key to use as weight.  If None weights are set to 1.

    dangling : dict, optional
      The outedges to be assigned to any "dangling" nodes, i.e., nodes without
      any outedges. The dict key is the node the outedge points to and the dict
      value is the weight of that outedge. By default, dangling nodes are given
      outedges according to the personalization vector (uniform if not
      specified). This must be selected to result in an irreducible transition
      matrix (see notes under google_matrix). It may be common to have the
      dangling dict to be the same as the personalization dict.


    Returns
    -------
    pagerank : dictionary
       Dictionary of nodes with PageRank as value

    Examples
    --------
    >>> G = nx.DiGraph(nx.path_graph(4))
    >>> pr = nx.pagerank(G, alpha=0.9)

    Notes
    -----
    The eigenvector calculation is done by the power iteration method
    and has no guarantee of convergence.  The iteration will stop after
    an error tolerance of ``len(G) * tol`` has been reached. If the
    number of iterations exceed `max_iter`, a
    :exc:`~networkx.exception.PowerIterationFailedConvergence` exception
    is raised.

    The PageRank algorithm was designed for directed graphs but this
    algorithm does not check if the input graph is directed and will
    execute on undirected graphs by converting each edge in the
    directed graph to two edges.

    See Also
    --------
    google_matrix
    :func:`~networkx.algorithms.bipartite.link_analysis.birank`

    Raises
    ------
    PowerIterationFailedConvergence
        If the algorithm fails to converge to the specified tolerance
        within the specified number of iterations of the power iteration
        method.

    References
    ----------
    .. [1] A. Langville and C. Meyer,
       "A survey of eigenvector methods of web information retrieval."
       http://citeseer.ist.psu.edu/713792.html
    .. [2] Page, Lawrence; Brin, Sergey; Motwani, Rajeev and Winograd, Terry,
       The PageRank citation ranking: Bringing order to the Web. 1999
       http://dbpubs.stanford.edu:8090/pub/showDoc.Fulltext?lang=en&doc=1999-66&format=pdf

    """
    return _pagerank_scipy(
        G, alpha, personalization, max_iter, tol, nstart, weight, dangling
    )


class PersonalizedPageRank:
    """Reusable solver for personalized PageRank on a fixed graph.

    PageRank is computed by solving the linear system of the Google
    matrix directly instead of by power iteration. The graph structure
    is factorized once at construction, so querying many personalization
    vectors (``priors``) against the same graph only pays for one
    factorization plus one cheap solve per query. This also removes the
    convergence failure mode of :func:`pagerank` for damping factors
    close to 1 (e.g. ``alpha=0.9997``), where power iteration may need
    tens of thousands of iterations.

    Parameters
    ----------
    G : graph
      A NetworkX graph. Undirected graphs are treated as directed graphs
      with two directed edges for each undirected edge. The graph must
      not be modified after construction; the solver holds a snapshot of
      its structure.

    alpha : float, optional
      Damping parameter for PageRank, default=0.85. Must be strictly
      less than 1.

    weight : key, optional
      Edge data key to use as weight. If None weights are set to 1.

    dangling : dict, optional
      The outedges to be assigned to any ``dangling`` nodes, i.e., nodes
      without any outedges. The dict key is the node the outedge points
      to and the dict value is the weight of that outedge. By default,
      dangling nodes are given outedges according to the personalization
      vector of each query (uniform if not specified), matching
      :func:`pagerank`. A fixed ``dangling`` dict is shared by all
      queries.

    tol : float, optional
      Tolerance on the L1 norm of the fixed-point residual
      ``x - alpha * M.T @ x - (1 - alpha) * v`` of the returned vector
      ``x``, where ``M`` is the transition matrix (including dangling
      corrections) and ``v`` the normalized personalization vector.
      Default=1e-10.

    fill_factor : float, optional
      Fill factor of the incomplete LU preconditioner
      (:func:`scipy.sparse.linalg.spilu`). Larger values give a more
      accurate preconditioner at the cost of memory. Default=10.

    drop_tol : float, optional
      Drop tolerance of the incomplete LU preconditioner.
      Default=1e-4.

    Examples
    --------
    >>> G = nx.DiGraph(nx.path_graph(4))
    >>> solver = nx.PersonalizedPageRank(G, alpha=0.9)
    >>> pr = solver.solve(personalization={0: 1})
    >>> pr[0]  # doctest: +ELLIPSIS
    0.25903316284441...

    Querying another personalization vector reuses the factorization:

    >>> pr2 = solver.solve(personalization={3: 1})
    >>> pr2[3]  # doctest: +ELLIPSIS
    0.25903316284441...

    Notes
    -----
    The personalization vector ``v`` of each query only changes the
    right-hand side of the linear system ``(I - alpha * M.T) x =
    (1 - alpha) v``. The system matrix is shared by all queries, so an
    incomplete LU factorization is computed once and reused. Dangling
    nodes are folded in with a Sherman--Morrison rank-one correction,
    which keeps the factorized matrix independent of the query even
    when dangling nodes follow the personalization vector.

    Each query is solved with a preconditioned GMRES iteration and then
    polished with residual refinement until the L1 fixed-point residual
    meets `tol`, so the result satisfies the fixed-point equation to
    `tol` regardless of `alpha`. Returned values are non-negative and
    sum to 1 up to round-off.

    A personalization dict with no positive weight on any node of the
    graph (``empty support``) is allowed and falls back to the uniform
    distribution.

    This implementation works with Multi(Di)Graphs. For multigraphs the
    weight between two nodes is set to be the sum of all edge weights
    between those nodes.

    See Also
    --------
    pagerank, google_matrix

    References
    ----------
    .. [1] A. Langville and C. Meyer,
       ``A survey of eigenvector methods of web information retrieval.``
       http://citeseer.ist.psu.edu/713792.html
    """

    def __init__(
        self,
        G,
        alpha=0.85,
        weight="weight",
        dangling=None,
        tol=1e-10,
        fill_factor=10.0,
        drop_tol=1e-4,
    ):
        import numpy as np
        import scipy as sp

        if not 0 < alpha < 1:
            raise ValueError(f"alpha must be in (0, 1), got {alpha}")
        self.alpha = alpha
        self.tol = tol
        self.nodelist = list(G)
        n = len(self.nodelist)
        self._n = n
        if n == 0:
            self._B = None
            return

        # Row-normalized adjacency with dangling rows left as zero rows.
        index = {u: i for i, u in enumerate(self.nodelist)}
        indptr = np.zeros(n + 1, dtype=np.int64)
        indices = []
        data = []
        multigraph = G.is_multigraph()
        for i, u in enumerate(self.nodelist):
            for v, edgedata in G[u].items():
                if weight is None:
                    wt = 1.0
                elif multigraph:
                    wt = sum(d.get(weight, 1.0) for d in edgedata.values())
                else:
                    wt = edgedata.get(weight, 1.0)
                indices.append(index[v])
                data.append(wt)
            indptr[i + 1] = len(indices)
        P = sp.sparse.csr_array(
            (
                np.asarray(data, dtype=float),
                np.asarray(indices, dtype=np.int64),
                indptr,
            ),
            shape=(n, n),
        )
        rowsum = np.asarray(P.sum(axis=1)).ravel()
        self._dangling_idx = np.flatnonzero(rowsum == 0)
        inv = np.zeros(n)
        inv[rowsum != 0] = 1.0 / rowsum[rowsum != 0]
        P = sp.sparse.dia_array((inv, 0), shape=(n, n)) @ P

        # Factorize B = I - alpha * P^T once; every query only changes
        # the right-hand side (plus a rank-one dangling correction).
        self._B = (sp.sparse.eye_array(n, format="csc") - alpha * P.T).tocsc()
        ilu = sp.sparse.linalg.spilu(
            self._B, fill_factor=fill_factor, drop_tol=drop_tol
        )
        self._preconditioner = sp.sparse.linalg.LinearOperator(self._B.shape, ilu.solve)
        self._gmres_rtol = min(1e-12, 0.01 * tol)

        if dangling is None:
            # Dangling nodes follow each query's personalization vector.
            self._dangling_weights = None
        elif self._dangling_idx.size == 0:
            self._dangling_weights = None
        else:
            w = np.array([dangling.get(u, 0.0) for u in self.nodelist], dtype=float)
            if w.sum() == 0:
                raise ZeroDivisionError
            self._dangling_weights = w / w.sum()
            # Precompute the Sherman--Morrison terms for the fixed
            # dangling distribution: (B + u d^T) with u = -alpha * w.
            self._sm_uhat = self._bsolve(-alpha * self._dangling_weights)
            self._sm_denom = 1.0 + self._sm_uhat[self._dangling_idx].sum()

    def _bsolve(self, rhs):
        """One preconditioned GMRES solve against the factored matrix B."""
        import scipy as sp

        x, _ = sp.sparse.linalg.gmres(
            self._B, rhs, M=self._preconditioner, rtol=self._gmres_rtol, atol=0.0
        )
        return x

    def _apply_inverse(self, b, uhat, denom):
        """Apply (B + u d^T)^-1 to b via the Sherman--Morrison formula."""
        t = self._bsolve(b)
        if self._dangling_idx.size == 0:
            return t
        return t - uhat * (t[self._dangling_idx].sum() / denom)

    def _residual(self, x, v, w):
        """Fixed-point residual of x for personalization vector v."""
        r = self._B @ x
        if self._dangling_idx.size == 0:
            return r - (1 - self.alpha) * v
        return r - self.alpha * w * x[self._dangling_idx].sum() - (1 - self.alpha) * v

    def _personalization_vector(self, personalization):
        import numpy as np

        n = self._n
        if personalization is not None:
            v = np.fromiter(
                (personalization.get(u, 0.0) for u in self.nodelist),
                dtype=float,
                count=n,
            )
            s = v.sum()
            if s != 0:
                return v / s
            # Empty support: fall back to the uniform distribution.
        return np.full(n, 1.0 / n)

    def solve(self, personalization=None):
        """Returns the PageRank of the nodes for one personalization vector.

        Parameters
        ----------
        personalization : dict, optional
          The ``personalization vector`` consisting of a dictionary with a
          key some subset of graph nodes and personalization value each
          of those. If not specified (or if no key carries positive
          weight on a graph node), a uniform distribution is used.

        Returns
        -------
        pagerank : dictionary
          Dictionary of nodes with PageRank as value.
        """
        import numpy as np

        if self._n == 0:
            return {}
        v = self._personalization_vector(personalization)
        w = v if self._dangling_weights is None else self._dangling_weights

        if self._dangling_idx.size == 0:
            uhat = denom = None
            x = self._bsolve((1 - self.alpha) * v)
        elif self._dangling_weights is None:
            # u = -alpha * v and b = (1 - alpha) * v share the same solve.
            y = self._bsolve(v)
            uhat = -self.alpha * y
            denom = 1.0 + uhat[self._dangling_idx].sum()
            x = (1 - self.alpha) / denom * y
        else:
            uhat, denom = self._sm_uhat, self._sm_denom
            x = self._apply_inverse((1 - self.alpha) * v, uhat, denom)

        # Residual refinement until the fixed-point residual meets tol.
        for _ in range(5):
            r = self._residual(x, v, w)
            if np.abs(r).sum() <= self.tol:
                break
            if self._dangling_idx.size == 0:
                x = x - self._bsolve(r)
            else:
                x = x - self._apply_inverse(r, uhat, denom)
        else:
            raise nx.ExceededMaxIterations(
                f"PersonalizedPageRank failed to reach residual {self.tol}"
            )
        # The exact solution is non-negative; negatives are round-off.
        np.maximum(x, 0.0, out=x)
        return dict(zip(self.nodelist, map(float, x)))

    def solve_many(self, personalizations):
        """Returns the PageRank for each of several personalization vectors.

        All queries share the factorization built at construction, so a
        batch of priors on the same graph is much cheaper than repeated
        calls to :func:`pagerank`.

        Parameters
        ----------
        personalizations : iterable of dict or None
          Personalization vectors as accepted by :meth:`solve`.

        Returns
        -------
        list of dictionaries
          One PageRank dictionary (keyed by the original node IDs) per
          personalization vector, in the same order.
        """
        return [self.solve(p) for p in personalizations]


def _pagerank_python(
    G,
    alpha=0.85,
    personalization=None,
    max_iter=100,
    tol=1.0e-6,
    nstart=None,
    weight="weight",
    dangling=None,
):
    if len(G) == 0:
        return {}

    D = G.to_directed()

    # Create a copy in (right) stochastic form
    W = nx.stochastic_graph(D, weight=weight)
    N = W.number_of_nodes()

    # Choose fixed starting vector if not given
    if nstart is None:
        x = dict.fromkeys(W, 1.0 / N)
    else:
        # Normalized nstart vector
        s = sum(nstart.values())
        x = {k: v / s for k, v in nstart.items()}

    if personalization is None:
        # Assign uniform personalization vector if not given
        p = dict.fromkeys(W, 1.0 / N)
    else:
        s = sum(personalization.values())
        p = {k: v / s for k, v in personalization.items()}

    if dangling is None:
        # Use personalization vector if dangling vector not specified
        dangling_weights = p
    else:
        s = sum(dangling.values())
        dangling_weights = {k: v / s for k, v in dangling.items()}
    dangling_nodes = [n for n in W if W.out_degree(n, weight=weight) == 0.0]

    # power iteration: make up to max_iter iterations
    for _ in range(max_iter):
        xlast = x
        x = dict.fromkeys(xlast.keys(), 0)
        danglesum = alpha * sum(xlast[n] for n in dangling_nodes)
        for n in x:
            # this matrix multiply looks odd because it is
            # doing a left multiply x^T=xlast^T*W
            for _, nbr, wt in W.edges(n, data=weight):
                x[nbr] += alpha * xlast[n] * wt
            x[n] += danglesum * dangling_weights.get(n, 0) + (1.0 - alpha) * p.get(n, 0)
        # check convergence, l1 norm
        err = sum(abs(x[n] - xlast[n]) for n in x)
        if err < N * tol:
            return x
    raise nx.PowerIterationFailedConvergence(max_iter)


@nx._dispatchable(edge_attrs="weight")
def google_matrix(
    G, alpha=0.85, personalization=None, nodelist=None, weight="weight", dangling=None
):
    """Returns the Google matrix of the graph.

    Parameters
    ----------
    G : graph
      A NetworkX graph.  Undirected graphs will be converted to a directed
      graph with two directed edges for each undirected edge.

    alpha : float
      The damping factor.

    personalization : dict, optional
      The "personalization vector" consisting of a dictionary with a
      key some subset of graph nodes and personalization value each of those.
      At least one personalization value must be non-zero.
      If not specified, a nodes personalization value will be zero.
      By default, a uniform distribution is used.

    nodelist : list, optional
      The rows and columns are ordered according to the nodes in nodelist.
      If nodelist is None, then the ordering is produced by G.nodes().

    weight : key, optional
      Edge data key to use as weight.  If None weights are set to 1.

    dangling : dict, optional
      The outedges to be assigned to any "dangling" nodes, i.e., nodes without
      any outedges. The dict key is the node the outedge points to and the dict
      value is the weight of that outedge. By default, dangling nodes are given
      outedges according to the personalization vector (uniform if not
      specified) This must be selected to result in an irreducible transition
      matrix (see notes below). It may be common to have the dangling dict to
      be the same as the personalization dict.

    Returns
    -------
    A : 2D NumPy ndarray
       Google matrix of the graph

    Notes
    -----
    The array returned represents the transition matrix that describes the
    Markov chain used in PageRank. For PageRank to converge to a unique
    solution (i.e., a unique stationary distribution in a Markov chain), the
    transition matrix must be irreducible. In other words, it must be that
    there exists a path between every pair of nodes in the graph, or else there
    is the potential of "rank sinks."

    This implementation works with Multi(Di)Graphs. For multigraphs the
    weight between two nodes is set to be the sum of all edge weights
    between those nodes.

    See Also
    --------
    pagerank
    """
    import numpy as np

    if nodelist is None:
        nodelist = list(G)

    A = nx.to_numpy_array(G, nodelist=nodelist, weight=weight)
    N = len(G)
    if N == 0:
        return A

    # Personalization vector
    if personalization is None:
        p = np.repeat(1.0 / N, N)
    else:
        p = np.array([personalization.get(n, 0) for n in nodelist], dtype=float)
        if p.sum() == 0:
            raise ZeroDivisionError
        p /= p.sum()

    # Dangling nodes
    if dangling is None:
        dangling_weights = p
    else:
        # Convert the dangling dictionary into an array in nodelist order
        dangling_weights = np.array([dangling.get(n, 0) for n in nodelist], dtype=float)
        dangling_weights /= dangling_weights.sum()
    dangling_nodes = np.where(A.sum(axis=1) == 0)[0]

    # Assign dangling_weights to any dangling nodes (nodes with no out links)
    A[dangling_nodes] = dangling_weights

    A /= A.sum(axis=1)[:, np.newaxis]  # Normalize rows to sum to 1

    return alpha * A + (1 - alpha) * p


def _pagerank_numpy(
    G, alpha=0.85, personalization=None, weight="weight", dangling=None
):
    """Returns the PageRank of the nodes in the graph.

    PageRank computes a ranking of the nodes in the graph G based on
    the structure of the incoming links. It was originally designed as
    an algorithm to rank web pages.

    Parameters
    ----------
    G : graph
      A NetworkX graph.  Undirected graphs will be converted to a directed
      graph with two directed edges for each undirected edge.

    alpha : float, optional
      Damping parameter for PageRank, default=0.85.

    personalization : dict, optional
      The "personalization vector" consisting of a dictionary with a
      key some subset of graph nodes and personalization value each of those.
      At least one personalization value must be non-zero.
      If not specified, a nodes personalization value will be zero.
      By default, a uniform distribution is used.

    weight : key, optional
      Edge data key to use as weight.  If None weights are set to 1.

    dangling : dict, optional
      The outedges to be assigned to any "dangling" nodes, i.e., nodes without
      any outedges. The dict key is the node the outedge points to and the dict
      value is the weight of that outedge. By default, dangling nodes are given
      outedges according to the personalization vector (uniform if not
      specified) This must be selected to result in an irreducible transition
      matrix (see notes under google_matrix). It may be common to have the
      dangling dict to be the same as the personalization dict.

    Returns
    -------
    pagerank : dictionary
       Dictionary of nodes with PageRank as value.

    Examples
    --------
    >>> from networkx.algorithms.link_analysis.pagerank_alg import _pagerank_numpy
    >>> G = nx.DiGraph(nx.path_graph(4))
    >>> pr = _pagerank_numpy(G, alpha=0.9)

    Notes
    -----
    The eigenvector calculation uses NumPy's interface to the LAPACK
    eigenvalue solvers.  This will be the fastest and most accurate
    for small graphs.

    This implementation works with Multi(Di)Graphs. For multigraphs the
    weight between two nodes is set to be the sum of all edge weights
    between those nodes.

    See Also
    --------
    pagerank, google_matrix

    References
    ----------
    .. [1] A. Langville and C. Meyer,
       "A survey of eigenvector methods of web information retrieval."
       http://citeseer.ist.psu.edu/713792.html
    .. [2] Page, Lawrence; Brin, Sergey; Motwani, Rajeev and Winograd, Terry,
       The PageRank citation ranking: Bringing order to the Web. 1999
       http://dbpubs.stanford.edu:8090/pub/showDoc.Fulltext?lang=en&doc=1999-66&format=pdf
    """
    import numpy as np

    if len(G) == 0:
        return {}
    M = google_matrix(
        G, alpha, personalization=personalization, weight=weight, dangling=dangling
    )
    # use numpy LAPACK solver
    eigenvalues, eigenvectors = np.linalg.eig(M.T)
    ind = np.argmax(eigenvalues)
    # eigenvector of largest eigenvalue is at ind, normalized
    largest = np.array(eigenvectors[:, ind]).flatten().real
    norm = largest.sum()
    return dict(zip(G, map(float, largest / norm)))


def _pagerank_scipy(
    G,
    alpha=0.85,
    personalization=None,
    max_iter=100,
    tol=1.0e-6,
    nstart=None,
    weight="weight",
    dangling=None,
):
    """Returns the PageRank of the nodes in the graph.

    PageRank computes a ranking of the nodes in the graph G based on
    the structure of the incoming links. It was originally designed as
    an algorithm to rank web pages.

    Parameters
    ----------
    G : graph
      A NetworkX graph.  Undirected graphs will be converted to a directed
      graph with two directed edges for each undirected edge.

    alpha : float, optional
      Damping parameter for PageRank, default=0.85.

    personalization : dict, optional
      The "personalization vector" consisting of a dictionary with a
      key some subset of graph nodes and personalization value each of those.
      At least one personalization value must be non-zero.
      If not specified, a nodes personalization value will be zero.
      By default, a uniform distribution is used.

    max_iter : integer, optional
      Maximum number of iterations in power method eigenvalue solver.

    tol : float, optional
      Error tolerance used to check convergence in power method solver.
      The iteration will stop after a tolerance of ``len(G) * tol`` is reached.

    nstart : dictionary, optional
      Starting value of PageRank iteration for each node.

    weight : key, optional
      Edge data key to use as weight.  If None weights are set to 1.

    dangling : dict, optional
      The outedges to be assigned to any "dangling" nodes, i.e., nodes without
      any outedges. The dict key is the node the outedge points to and the dict
      value is the weight of that outedge. By default, dangling nodes are given
      outedges according to the personalization vector (uniform if not
      specified) This must be selected to result in an irreducible transition
      matrix (see notes under google_matrix). It may be common to have the
      dangling dict to be the same as the personalization dict.

    Returns
    -------
    pagerank : dictionary
       Dictionary of nodes with PageRank as value

    Examples
    --------
    >>> from networkx.algorithms.link_analysis.pagerank_alg import _pagerank_scipy
    >>> G = nx.DiGraph(nx.path_graph(4))
    >>> pr = _pagerank_scipy(G, alpha=0.9)

    Notes
    -----
    The eigenvector calculation uses power iteration with a SciPy
    sparse matrix representation.

    This implementation works with Multi(Di)Graphs. For multigraphs the
    weight between two nodes is set to be the sum of all edge weights
    between those nodes.

    See Also
    --------
    pagerank

    Raises
    ------
    PowerIterationFailedConvergence
        If the algorithm fails to converge to the specified tolerance
        within the specified number of iterations of the power iteration
        method.

    References
    ----------
    .. [1] A. Langville and C. Meyer,
       "A survey of eigenvector methods of web information retrieval."
       http://citeseer.ist.psu.edu/713792.html
    .. [2] Page, Lawrence; Brin, Sergey; Motwani, Rajeev and Winograd, Terry,
       The PageRank citation ranking: Bringing order to the Web. 1999
       http://dbpubs.stanford.edu:8090/pub/showDoc.Fulltext?lang=en&doc=1999-66&format=pdf
    """
    import numpy as np
    import scipy as sp

    N = len(G)
    if N == 0:
        return {}

    nodelist = list(G)
    A = nx.to_scipy_sparse_array(G, nodelist=nodelist, weight=weight, dtype=float)
    S = A.sum(axis=1)
    dangling_nodes = S == 0
    S[~dangling_nodes] = 1.0 / S[~dangling_nodes]
    Q = sp.sparse.dia_array((S, 0), shape=A.shape).tocsr()
    A = Q @ A

    # initial vector
    if nstart is None:
        x = np.repeat(1.0 / N, N)
    else:
        x = np.array([nstart.get(n, 0) for n in nodelist], dtype=float)
        x /= x.sum()

    # Personalization vector
    if personalization is None:
        p = np.repeat(1.0 / N, N)
    else:
        p = np.array([personalization.get(n, 0) for n in nodelist], dtype=float)
        if p.sum() == 0:
            raise ZeroDivisionError
        p /= p.sum()
    # Dangling nodes
    if dangling is None:
        dangling_weights = p
    else:
        # Convert the dangling dictionary into an array in nodelist order
        dangling_weights = np.array([dangling.get(n, 0) for n in nodelist], dtype=float)
        dangling_weights /= dangling_weights.sum()

    # power iteration: make up to max_iter iterations
    for _ in range(max_iter):
        xlast = x
        x = (
            alpha * (x @ A + np.sum(x[dangling_nodes]) * dangling_weights)
            + (1 - alpha) * p
        )
        # check convergence, l1 norm
        err = np.absolute(x - xlast).sum()
        if err < N * tol:
            return dict(zip(nodelist, map(float, x)))
    raise nx.PowerIterationFailedConvergence(max_iter)
