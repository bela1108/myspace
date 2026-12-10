from typing import Literal, Union

import numpy as np
import scipy.special

from pymanopt.backends import Backend
from pymanopt.manifolds.manifold import RiemannianSubmanifold
from pymanopt.tools import extend_docstring


def _so3_log(relative, backend):
    """Vectorized real principal logarithm on ``SO(3)``.

    ``relative`` may have shape ``(3, 3)`` or ``(..., 3, 3)``.  The return
    values are the skew-symmetric matrix logarithm with the same shape, the
    corresponding rotation angles, and a boolean array of leading shape
    indicating rotations by exactly ``pi``.  At such points the axis is only
    defined up to sign; a deterministic sign is returned in the logarithm,
    while the mask records that the choice is not unique.

    Away from ``pi`` the axis is obtained from the skew-symmetric part of the
    matrix, whose norm is ``sin(theta)`` and therefore remains well defined
    even for very small angles.  Near ``pi`` the skew-symmetric part vanishes;
    there the axis is recovered from the diagonal entries using the quaternion
    relation ``q_i**2 = (R_ii - cos(theta)) / 2`` and the signs are recovered
    from the symmetric off-diagonal entries.  This avoids both the complex
    logarithm branch and the cancellation in ``trace(R) + 1``.
    """
    bk = backend
    r00 = relative[..., 0, 0]
    r01 = relative[..., 0, 1]
    r02 = relative[..., 0, 2]
    r10 = relative[..., 1, 0]
    r11 = relative[..., 1, 1]
    r12 = relative[..., 1, 2]
    r20 = relative[..., 2, 0]
    r21 = relative[..., 2, 1]
    r22 = relative[..., 2, 2]

    # cos(theta) from the trace, and sin(theta) * axis from the skew part.
    cos_theta = 0.5 * (r00 + r11 + r22 - 1.0)
    cos_theta = bk.where(cos_theta > 1.0, 1.0, cos_theta)
    cos_theta = bk.where(cos_theta < -1.0, -1.0, cos_theta)
    vx = 0.5 * (r21 - r12)
    vy = 0.5 * (r02 - r20)
    vz = 0.5 * (r10 - r01)
    sin_theta = bk.sqrt(vx * vx + vy * vy + vz * vz)

    # atan2(sin(theta), cos(theta)) written with arctan so that it is stable
    # at both ends.  In particular it retains the tiny angular offset
    # pi - theta from the skew part even when trace(R) has already rounded to
    # -1 in floating point.
    one = cos_theta * 0.0 + 1.0
    pos_denominator = bk.where(cos_theta > 0.0, cos_theta, one)
    neg_denominator = bk.where(cos_theta < 0.0, -cos_theta, one)
    theta = bk.where(
        cos_theta >= 0.0,
        bk.arctan(sin_theta / pos_denominator),
        bk.pi - bk.arctan(sin_theta / neg_denominator),
    )

    # Generic branch: theta / sin(theta) * [skew(R)]_x.  The ratio tends to
    # one as theta -> 0, so the small-angle limit is exact and the axis
    # direction is retained without normalizing a vanishing vector.
    safe_sin = bk.where(sin_theta > 0.0, sin_theta, one)
    scale = bk.where(sin_theta > 0.0, theta / safe_sin, 0.0)
    generic_x, generic_y, generic_z = scale * vx, scale * vy, scale * vz

    # Near-pi branch.  The squared quaternion vector components are
    # q_i**2 = (R_ii - cos(theta)) / 2.  Their relative signs follow from
    # q_i q_j = (R_ij + R_ji) / 4.  Anchor the largest component to +1 to
    # obtain a deterministic representative of the two equivalent axes.
    qx2 = bk.where(r00 - cos_theta > 0.0, 0.5 * (r00 - cos_theta), 0.0)
    qy2 = bk.where(r11 - cos_theta > 0.0, 0.5 * (r11 - cos_theta), 0.0)
    qz2 = bk.where(r22 - cos_theta > 0.0, 0.5 * (r22 - cos_theta), 0.0)
    qx, qy, qz = bk.sqrt(qx2), bk.sqrt(qy2), bk.sqrt(qz2)
    pxy = 0.25 * (r01 + r10)
    pxz = 0.25 * (r02 + r20)
    pyz = 0.25 * (r12 + r21)
    sxy = bk.where(pxy < 0.0, -1.0, 1.0)
    sxz = bk.where(pxz < 0.0, -1.0, 1.0)
    syz = bk.where(pyz < 0.0, -1.0, 1.0)
    use_x = (qx >= qy) & (qx >= qz)
    use_y = bk.logical_not(use_x) & (qy >= qz)
    use_z = bk.logical_not(use_x | use_y)
    axis_x = bk.where(use_x, qx, bk.where(use_y, sxy * qx, sxz * qx))
    axis_y = bk.where(use_x, sxy * qy, bk.where(use_y, qy, syz * qy))
    axis_z = bk.where(use_x, sxz * qz, bk.where(use_y, syz * qz, qz))
    axis_norm = bk.sqrt(axis_x * axis_x + axis_y * axis_y + axis_z * axis_z)
    safe_axis_norm = bk.where(axis_norm > 0.0, axis_norm, one)
    axis_x = axis_x / safe_axis_norm
    axis_y = axis_y / safe_axis_norm
    axis_z = axis_z / safe_axis_norm

    # The anchored axis may be the negative of the axis encoded by the skew
    # part.  Align it with the skew part whenever that direction is still
    # meaningful, which makes the generic and near-pi branches agree on the
    # same side of the branch cut.
    alignment = axis_x * vx + axis_y * vy + axis_z * vz
    flip = bk.where((sin_theta > 0.0) & (alignment < 0.0), -1.0, 1.0)
    axis_x, axis_y, axis_z = flip * axis_x, flip * axis_y, flip * axis_z
    near_pi_x, near_pi_y, near_pi_z = (
        theta * axis_x,
        theta * axis_y,
        theta * axis_z,
    )

    near_pi = cos_theta < 0.0
    tx = bk.where(near_pi, near_pi_x, generic_x)
    ty = bk.where(near_pi, near_pi_y, generic_y)
    tz = bk.where(near_pi, near_pi_z, generic_z)
    zero = bk.zeros_like(tx)
    row0 = bk.stack([zero, -tz, ty], axis=-1)
    row1 = bk.stack([tz, zero, -tx], axis=-1)
    row2 = bk.stack([-ty, tx, zero], axis=-1)
    tangent = bk.stack([row0, row1, row2], axis=-2)

    # A rotation by exactly pi has two equally valid logarithms, differing by
    # the sign of the axis.  Use a tolerance scaled to the backend precision
    # so that only genuinely unresolved directions are flagged.
    tolerance = max(1e-14, 64.0 * bk.eps())
    ambiguous = (sin_theta <= tolerance) & (
        cos_theta <= -1.0 + tolerance
    )
    return tangent, theta, ambiguous


def _continue_so3_log_sequence(tangent, backend):
    """Choose log branches along a batch so neighbouring samples agree.

    Every logarithm of a rotation is ``theta * axis`` for some integer winding
    of ``theta``.  The principal representative has ``theta`` in ``[0, pi]``.
    After crossing ``pi`` its axis flips relative to the preceding sample.  For
    an ordered batch we therefore replace the current representative by the
    equally valid ``(theta - 2 * pi) * axis`` whenever its direction disagrees
    with the previous sample.  The reconstructed rotations are unchanged,
    while direction, angle and sample order remain continuous across the
    branch cut.
    """
    bk = backend
    shape = tangent.shape
    flat = bk.reshape(tangent, (int(np.prod(shape[:-2])), 3, 3))
    samples = [flat[0]]
    for index in range(1, flat.shape[0]):
        current = flat[index]
        previous = samples[-1]
        theta = bk.sqrt(0.5 * bk.sum(current * current))
        one = theta * 0.0 + 1.0
        safe_theta = bk.where(theta > 0.0, theta, one)
        winding = bk.where(
            theta > 0.0, 1.0 - 2.0 * bk.pi / safe_theta, 1.0
        )
        keep_principal = (bk.sum(current * previous) >= 0.0) | (
            theta <= 0.5 * bk.pi
        )
        samples.append(
            bk.where(keep_principal, current, winding * current)
        )
    continued = bk.stack(samples, axis=0)
    return bk.reshape(continued, shape)


class _UnitaryBase(RiemannianSubmanifold):
    def __init__(
        self,
        name: str,
        n: int,
        k: int,
        dimension: int,
        retraction: Literal["qr", "polar"],
        backend: Union[Backend, None] = None,
    ):
        self.n = n
        self.k = k
        super().__init__(name, dimension, backend=backend)

        try:
            self._retraction = getattr(self, f"_retraction_{retraction}")
        except AttributeError as exc:
            raise ValueError(
                f"Invalid retraction type '{retraction}'"
            ) from exc

    def inner_product(self, point, tangent_vector_a, tangent_vector_b):
        return self.backend.tensordot(
            self.backend.conjugate(tangent_vector_a),
            tangent_vector_b,
            self.backend.ndim(tangent_vector_a),
        )

    def norm(self, point, tangent_vector):
        return self.backend.linalg_norm(tangent_vector)

    @property
    def typical_dist(self):
        return self.backend.pi * (self.n * self.k) ** 0.5

    def dist(self, point_a, point_b):
        return self.norm(point_a, self.log(point_a, point_b))

    def projection(self, point, vector):
        return self.backend.skewh(
            self.backend.conjugate_transpose(point) @ vector
        )

    def to_tangent_space(self, point, vector):
        return self.backend.skewh(vector)

    def embedding(self, point, tangent_vector):
        return point @ tangent_vector

    def euclidean_to_riemannian_hessian(
        self, point, euclidean_gradient, euclidean_hessian, tangent_vector
    ):
        Xt = self.backend.conjugate(point)
        Xtegrad = Xt @ euclidean_gradient
        symXtegrad = self.backend.herm(Xtegrad)
        Xtehess = Xt @ euclidean_hessian
        return self.backend.skewh(Xtehess - tangent_vector @ symXtegrad)

    def retraction(self, point, tangent_vector):
        return self._retraction(point, tangent_vector)

    def _retraction_qr(self, point, tangent_vector):
        return self.backend.linalg_qr(point + point @ tangent_vector)[0]

    def _retraction_polar(self, point, tangent_vector):
        u, _, vt = self.backend.linalg_svd(point + point @ tangent_vector)
        return u @ vt

    def exp(self, point, tangent_vector):
        return point @ self.backend.linalg_expm(tangent_vector)

    def log(self, point_a, point_b):
        return self.backend.skewh(
            self.backend.linalg_logm(
                self.backend.conjugate_transpose(point_a) @ point_b
            )
        )

    def zero_vector(self, point):
        bk = self.backend
        return (
            bk.zeros((self.n, self.n))
            if self.k == 1
            else bk.zeros((self.k, self.n, self.n))
        )

    def transport(self, point_a, point_b, tangent_vector_a):
        return tangent_vector_a

    def pair_mean(self, point_a, point_b):
        return self.exp(point_a, self.log(point_a, point_b) / 2.0)


DOCSTRING_NOTE = """
    Args:
        n: The dimension of the space that elements of the group act on.
        k: The number of elements in the product of groups.
        retraction: The type of retraction to use.
            Possible choices are ``qr`` and ``polar``.

    Note:
        The default QR-based retraction is only a first-order approximation of
        the exponential map.
        Use of an SVD-based second-order retraction can be enabled by setting
        the ``retraction`` argument to "polar".

        The procedure to generate random points on the manifold sampled
        uniformly from the Haar measure is detailed in [Mez2006]_.
"""


@extend_docstring(DOCSTRING_NOTE)
class SpecialOrthogonalGroup(_UnitaryBase):
    r"""The (product) manifold of rotation matrices.

    The special orthgonal group :math:`\SO(n)`.
    Points on the manifold are matrices :math:`\vmQ \in \R^{n
    \times n}` such that each matrix is orthogonal with determinant 1, i.e.,
    :math:`\transp{\vmQ}\vmQ = \vmQ\transp{\vmQ} = \Id_n` and :math:`\det(\vmQ)
    = 1`.
    For ``k > 1``, the class can be used to optimize over the product manifold
    of rotation matrices :math:`\SO(n)^k`.
    In that case points on the manifold are represented as arrays of shape
    ``(k, n, n)``.

    The metric is the usual Euclidean one inherited from the embedding space
    :math:`(\R^{n \times n})^k`.
    As such :math:`\SO(n)^k` forms a Riemannian submanifold.

    The tangent space :math:`\tangent{\vmQ}\SO(n)` at a point :math:`\vmQ` is
    given by :math:`\tangent{\vmQ}\SO(n) = \set{\vmQ \vmOmega \in \R^{n \times
    n} \mid \vmOmega = -\transp{\vmOmega}} = \vmQ \Skew(n)`, where
    :math:`\Skew(n)` denotes the set of skew-symmetric matrices.
    This corresponds to the Lie algebra of :math:`\SO(n)`, a fact which is used
    here to conveniently represent tangent vectors numerically by their
    skew-symmetric factor.
    The method :meth:`embedding` can be used to transform a tangent vector from
    its Lie algebra representation to the embedding space representation.

    The methods :meth:`log`, :meth:`dist` and :meth:`pair_mean` take the
    matrix logarithm of :math:`\transp{\vmQ_a}\vmQ_b`.  For three-dimensional
    rotations this is computed with a dedicated, vectorized real logarithm
    that remains real and differentiable in the neighbourhood of rotations by
    :math:`\pi`, where the generic matrix logarithm has no real principal
    value.  At exactly :math:`\pi` the axis is only defined up to sign; the
    logarithm returns one deterministic representative, and
    :meth:`log` can additionally report which entries are ambiguous via its
    ``return_ambiguity`` argument.
    """

    def log(
        self,
        point_a,
        point_b,
        *,
        return_ambiguity: bool = False,
        continuous: Union[bool, None] = None,
    ):
        """Principal logarithm, with a real vectorized branch for ``SO(3)``.

        Args:
            point_a: Base point(s) on the manifold.
            point_b: Target point(s), with the same leading dimensions as
                ``point_a``.
            return_ambiguity: If true, also return a boolean array of leading
                shape that is true where ``point_b`` is a rotation by exactly
                ``pi`` relative to ``point_a``.  At those entries the axis is
                only defined up to sign, so the tangent vector is a
                deterministic representative rather than a unique answer.
                This option is only supported for ``n == 3``.
            continuous: Whether to choose branch signs along the leading batch
                axis so that an ordered trajectory stays continuous across a
                half-turn.  The default detects a trajectory from the spacing
                of consecutive target points; pass false to force the
                independent principal representative for every entry.

        Returns:
            The tangent vector, or the pair ``(tangent_vector, ambiguous)``
            when ``return_ambiguity`` is true.
        """
        if self.n != 3:
            if return_ambiguity:
                raise ValueError(
                    "Ambiguity reporting is only supported for n == 3"
                )
            return super().log(point_a, point_b)

        bk = self.backend
        relative = bk.conjugate_transpose(point_a) @ point_b
        tangent, theta, ambiguous = _so3_log(relative, bk)
        if (
            continuous is None
            and tangent.ndim >= 3
            and bk.ndim(point_b) >= 3
        ):
            steps = bk.conjugate_transpose(point_b[..., :-1, :, :]) @ (
                point_b[..., 1:, :, :]
            )
            step_cosines = 0.5 * (bk.trace(steps) - 1.0)
            try:
                continuous = bool(bk.all(step_cosines >= np.cos(1.0)))
            except Exception:
                # Data-dependent branch selection is not available under a
                # traced or compiled backend; retain the principal value.
                continuous = False
        elif continuous is None:
            continuous = False
        if continuous and bool(bk.any(theta > 0.5 * bk.pi)):
            tangent = _continue_so3_log_sequence(tangent, bk)
        if return_ambiguity:
            return tangent, ambiguous
        return tangent

    def __init__(
        self,
        n: int,
        *,
        k: int = 1,
        retraction: Literal["qr", "polar"] = "qr",
        backend: Union[Backend, None] = None,
    ):
        if k == 1:
            name = f"Special orthogonal group SO({n})"
        elif k > 1:
            name = f"Sphecial orthogonal group SO({n})^{k}"
        else:
            raise ValueError("k must be an integer no less than 1.")
        dimension = int(k * scipy.special.comb(n, 2))
        super().__init__(name, n, k, dimension, retraction, backend=backend)

    def random_point(self):
        bk = self.backend
        n, k = self.n, self.k
        if n == 1:
            point = bk.ones((k, 1, 1))
        else:
            point, _ = bk.linalg_qr(bk.random_normal(size=(k, n, n)))
            dets = bk.linalg_det(point)
            if bk.any(dets < 0.0):
                # Swap the first two columns of matrices where det(point) < 0 to
                # flip the sign of their determinants.
                point = bk.where(
                    bk.reshape(dets, (-1, 1, 1)) < 0.0,
                    bk.concatenate((point[:, :, [1, 0]], point[:, :, 2:]), 2),
                    point,
                )
        return point[0] if k == 1 else point

    def random_tangent_vector(self, point):
        vector = self.backend.skew(
            self.backend.random_normal(
                size=(
                    (self.n, self.n)
                    if self.k == 1
                    else (self.k, self.n, self.n)
                )
            )
        )
        return vector / self.norm(point, vector)


@extend_docstring(DOCSTRING_NOTE)
class UnitaryGroup(_UnitaryBase):
    r"""The (product) manifold of unitary matrices (i.e., the unitary group).

    The unitary group :math:`\U(n)`.
    Points on the manifold are matrices :math:`\vmX \in \C^{n
    \times n}` such that each matrix is unitary, i.e.,
    :math:`\transp{\conj{\vmX}}\vmX = \adj{\vmX}\vmX = \Id_n`.
    For ``k > 1``, the class represents the product manifold
    of unitary matrices :math:`\U(n)^k`.
    In that case points on the manifold are represented as arrays of shape
    ``(k, n, n)``.

    The metric is the usual Euclidean one inherited from the embedding space
    :math:`(\C^{n \times n})^k`, i.e., :math:`\inner{\vmA}{\vmB} =
    \Re\tr(\adj{\vmA}\vmB)`.
    As such :math:`\U(n)^k` forms a Riemannian submanifold.

    The tangent space :math:`\tangent{\vmX}\U(n)` at a point :math:`\vmX` is
    given by :math:`\tangent{\vmX}\U(n) = \set{\vmX \vmOmega \in \C^{n \times
    n} \mid \vmOmega = -\adj{\vmOmega}} = \vmX \adj{\Skew}(n)`, where
    :math:`\adj{\Skew}(n)` denotes the set of skew-Hermitian matrices.
    This corresponds to the Lie algebra of :math:`\U(n)`, a fact which is used
    here to conveniently represent tangent vectors numerically by their
    skew-Hermitian factor.
    The method :meth:`embedding` can be used to convert a tangent vector from
    its Lie algebra representation to the embedding space representation.
    """

    IS_COMPLEX = True

    def __init__(
        self,
        n: int,
        *,
        k: int = 1,
        retraction: Literal["qr", "polar"] = "qr",
        backend: Union[Backend, None] = None,
    ):
        if k == 1:
            name = f"Unitary group U({n})"
        elif k > 1:
            name = f"Unitary group U({n})^{k}"
        else:
            raise ValueError("k must be an integer no less than 1.")
        dimension = int(k * n**2)
        super().__init__(name, n, k, dimension, retraction, backend=backend)

    def random_point(self):
        bk = self.backend
        n, k = self.n, self.k
        if n == 1:
            point = bk.ones((k, 1, 1))
        else:
            point, _ = bk.linalg_qr(bk.random_normal(size=(k, n, n)))
        return point[0] if k == 1 else point

    def random_tangent_vector(self, point):
        bk = self.backend
        n, k = self.n, self.k
        vector = bk.skewh(
            bk.random_normal(size=(n, n) if k == 1 else (k, n, n))
        )
        return vector / self.norm(point, vector)
