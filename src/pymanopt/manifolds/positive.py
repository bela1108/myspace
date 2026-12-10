from typing import Union

from pymanopt.backends import Backend
from pymanopt.manifolds.manifold import Manifold


class Positive(Manifold):
    r"""The (product) manifold of positive matrices.

    Args:
        m: The number of rows.
        n: The number of columns.
        k: The number of matrices in the product.
        use_parallel_transport: Flag whether to use a parallel transport for
            :meth:`transport` or a transporter (the default).

    Note:
        Points on the manifold are represented as arrays of size ``m x n``
        (when ``k`` is 1), and ``k x m x n`` otherwise.

        The tangent spaces of the manifold correspond to copies of :math:`\R^{m
        \times n}`.
        As such, tangent vectors are represented as arrays of the same shape as
        points on the manifold without any positivity constraints on the
        individual elements.

        The Riemannian metric is the bi-invariant metric for positive definite
        matrices from chapter 6 of [Bha2007]_ on individual scalar coordinates
        of matrices.
        See also section 11.4 of [Bou2020]_ for further details.

        The second-order retraction is taken from [JVV2012]_.

        The parallel transport that is used when ``use_parallel_transport`` is
        ``True`` is taken from [SH2015]_.
    """

    def __init__(
        self,
        m: int,
        n: int,
        *,
        k: int = 1,
        use_parallel_transport: bool = False,
        backend: Union[Backend, None] = None,
    ):
        self.m = m
        self.n = n
        self.k = k

        if use_parallel_transport:
            self._transport = self._parallel_transport
        else:
            self._transport = self._transporter

        if k == 1:
            name = f"Manifold of positive {m}x{n} matrices"
        elif k >= 2:
            name = f"Product manifold of {k} positive {m}x{n} matrices"
        else:
            raise ValueError(f"Invalid value for k: {k} (should be >= 1)")

        dimension = int(k * m * n)
        super().__init__(name, dimension, backend=backend)

    @property
    def typical_dist(self):
        return self.backend.sqrt(self.dim)

    def inner_product(self, point, tangent_vector_a, tangent_vector_b):
        return self.backend.tensordot(
            tangent_vector_a / point,
            tangent_vector_b / point,
            axes=tangent_vector_a.ndim,
        )

    def projection(self, point, vector):
        return vector

    to_tangent_space = projection

    def norm(self, point, tangent_vector):
        bk = self.backend
        ratio = tangent_vector / point
        scale = bk.max(bk.abs(ratio))
        safe_scale = bk.where(scale > 0.0, scale, 1.0)
        scaled = ratio / safe_scale
        norm = scale * bk.sqrt(bk.tensordot(scaled, scaled, axes=scaled.ndim))
        return bk.where(bk.isfinite(scale), norm, scale)

    def random_point(self):
        point = self.backend.exp(
            self.backend.random_normal(size=(self.k, self.m, self.n))
        )
        if self.k == 1:
            return point[0]
        return point

    def random_tangent_vector(self, point):
        vector = self.backend.random_normal(size=point.shape) * point
        return vector / self.norm(point, vector)

    def zero_vector(self, point):
        return self.backend.zeros(point.shape)

    def dist(self, point_a, point_b):
        log_ratio = self._log_ratio(point_a, point_b)
        return self.backend.sqrt(
            self.backend.tensordot(log_ratio, log_ratio, axes=point_a.ndim)
        )

    def euclidean_to_riemannian_gradient(self, point, euclidean_gradient):
        return euclidean_gradient * point**2

    def euclidean_to_riemannian_hessian(
        self, point, euclidean_gradient, euclidean_hessian, tangent_vector
    ):
        return (
            euclidean_hessian * point**2
            + tangent_vector * euclidean_gradient * point
        )

    def exp(self, point, tangent_vector):
        bk = self.backend
        return bk.exp(bk.log(point) + tangent_vector / point)

    def log(self, point_a, point_b):
        return point_a * self._log_ratio(point_a, point_b)

    def retraction(self, point, tangent_vector):
        ratio = tangent_vector / point
        return point * (1.0 + ratio + ratio**2 / 2.0)

    def _log_ratio(self, point_a, point_b):
        bk = self.backend
        difference = point_b - point_a
        near_identity = bk.abs(difference) <= 0.5 * point_a
        safe_point_a = bk.where(near_identity, point_a, 1.0)
        delta = bk.where(near_identity, difference / safe_point_a, 0.0)
        return bk.where(
            near_identity,
            bk.log1p(delta),
            bk.log(point_b) - bk.log(point_a),
        )

    def _transporter(self, point_a, point_b, tangent_vector_a):
        return tangent_vector_a

    def _parallel_transport(self, point_a, point_b, tangent_vector_a):
        return tangent_vector_a * point_b / point_a

    def transport(self, point_a, point_b, tangent_vector_a):
        return self._transport(point_a, point_b, tangent_vector_a)
