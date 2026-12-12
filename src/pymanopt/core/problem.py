"""The Pymanopt problem class."""

import functools
from typing import Callable, Optional

from pymanopt.function import Function
from pymanopt.manifolds.manifold import (
    Manifold,
    count_point_values,
    validate_point_layout,
)


class Problem:
    """Problem class to define a Riemannian optimization problem.

    Args:
        manifold: Manifold to optimize over.
        cost: A callable decorated with a decorator from
            :mod:`pymanopt.function` which takes a point on a manifold and
            returns a real scalar.
            The decorator may be omitted if ``manifold`` already has a backend.
            If any decorator other than :func:`pymanopt.function.numpy` is
            used, the gradient and Hessian functions are generated
            automatically if needed and no ``{euclidean,riemannian}_gradient``
            or ``{euclidean,riemannian}_hessian`` arguments are provided.
        euclidean_gradient: The Euclidean gradient, i.e., the gradient of the
            cost function in the typical sense in the ambient space.
            The returned value need not belong to the tangent space of
            ``manifold``.
        riemannian_gradient: The Riemannian gradient.
            For embedded submanifolds this is simply the projection of
            ``euclidean_gradient`` on the tangent space of ``manifold``.
            In most cases this need not be provided and the Riemannian gradient
            is instead computed internally.
            If provided, the function needs to return a vector in the tangent
            space of ``manifold``.
        euclidean_hessian: The Euclidean Hessian, i.e., the directional
            derivative of ``euclidean_gradient`` in the direction of a tangent
            vector.
        riemannian_hessian: The Riemannian Hessian, i.e., the directional
            derivative of ``riemannian_gradient`` in the direction of a tangent
            vector.
            As with ``riemannian_gradient`` this usually need not be provided
            explicitly.
    """

    def __init__(
        self,
        manifold: Manifold,
        cost: Callable,
        *,
        euclidean_gradient: Optional[Callable] = None,
        riemannian_gradient: Optional[Callable] = None,
        euclidean_hessian: Optional[Callable] = None,
        riemannian_hessian: Optional[Callable] = None,
        preconditioner: Optional[Callable] = None,
    ):
        self.manifold = manifold
        # Validate the parameter tree before any point is sampled so that
        # malformed layouts fail at problem construction time.
        validate_point_layout(manifold.point_layout)

        for function, name in (
            (cost, "cost"),
            (euclidean_gradient, "euclidean_gradient"),
            (euclidean_hessian, "euclidean_hessian"),
            (riemannian_gradient, "riemannian_gradient"),
            (riemannian_hessian, "riemannian_hessian"),
        ):
            if function is not None and not isinstance(function, Callable):
                raise TypeError(f"Function {name} must be callable")

        if manifold.has_dummy_backend():
            if isinstance(cost, Function):
                manifold.set_compatible_backend(cost.backend)
            else:
                raise ValueError(
                    "Neither cost nor manifold have a specified backend."
                )
        else:
            cost = self._validate_function_backend(cost, "cost", manifold)

        self._original_cost = cost
        self._cost = self._wrap_function(cost)

        if euclidean_gradient is not None and riemannian_gradient is not None:
            raise ValueError(
                "Only 'euclidean_gradient' or 'riemannian_gradient' should be "
                "provided, not both"
            )
        if euclidean_hessian is not None and riemannian_hessian is not None:
            raise ValueError(
                "Only 'euclidean_hessian' or 'riemannian_hessian' should be "
                "provided, not both"
            )

        if euclidean_gradient is not None:
            euclidean_gradient = self._validate_function_backend(
                euclidean_gradient, "euclidean_gradient", manifold
            )
            euclidean_gradient = self._wrap_gradient_operator(
                euclidean_gradient
            )
        self._euclidean_gradient = euclidean_gradient
        if euclidean_hessian is not None:
            euclidean_hessian = self._validate_function_backend(
                euclidean_hessian, "euclidean_hessian", manifold
            )
            euclidean_hessian = self._wrap_hessian_operator(
                euclidean_hessian, embed_tangent_vectors=True
            )
        self._euclidean_hessian = euclidean_hessian

        if riemannian_gradient is not None:
            riemannian_gradient = self._validate_function_backend(
                riemannian_gradient, "riemannian_gradient", manifold
            )
            riemannian_gradient = self._wrap_gradient_operator(
                riemannian_gradient
            )
        self._riemannian_gradient = riemannian_gradient
        if riemannian_hessian is not None:
            riemannian_hessian = self._validate_function_backend(
                riemannian_hessian, "riemannian_hessian", manifold
            )
            riemannian_hessian = self._wrap_hessian_operator(
                riemannian_hessian
            )
        self._riemannian_hessian = riemannian_hessian

        if preconditioner is not None:
            self.preconditioner = preconditioner
        else:

            def default_preconditioner(point, tangent_vector):
                return tangent_vector

            self.preconditioner = default_preconditioner

    def __setattr__(self, key, value):
        if hasattr(self, key) and key in ("manifold", "preconditioner"):
            raise AttributeError(f"Cannot override '{key}' attribute")
        super().__setattr__(key, value)

    @staticmethod
    def _validate_function(function, name):
        if not isinstance(function, Function):
            raise TypeError(
                f"Function '{name}' must be decorated with a backend decorator."
            )

    @staticmethod
    def _validate_function_backend(
        function: Callable, name: str, manifold: Manifold
    ):
        if isinstance(function, Function):
            if not manifold.is_backend_compatible(function.backend):
                raise ValueError(
                    f"Function '{name}' has a backend {function.backend} "
                    "which is not compatible with the manifold's backend"
                    f" {manifold.backend}."
                )
            return function
        return Function(
            function=function, manifold=manifold, backend=manifold.backend
        )

    def _flatten_arguments(self, arguments, signature, *, path=()):
        """Flatten a point or tangent vector according to a layout tree."""
        if isinstance(signature, int):
            if signature == 1:
                if isinstance(arguments, (list, tuple)):
                    raise TypeError(
                        f"Expected a single leaf value at parameter path "
                        f"{path}, but got {type(arguments).__name__}. Check "
                        "that the point matches the manifold's point_layout."
                    )
                return [arguments]
            if not isinstance(arguments, (list, tuple)):
                raise TypeError(
                    f"Expected a sequence of {signature} leaf values at "
                    f"parameter path {path}, but got "
                    f"{type(arguments).__name__}."
                )
            if len(arguments) != signature:
                raise ValueError(
                    f"Expected {signature} leaf values at parameter path "
                    f"{path}, but got {len(arguments)}"
                )
            return list(arguments)

        if not isinstance(signature, (tuple, list)):
            raise TypeError(
                f"Invalid point layout at parameter path {path}: expected an "
                f"integer or sequence, got {type(signature).__name__}"
            )
        if not isinstance(arguments, (list, tuple)):
            raise TypeError(
                f"Expected a parameter group with {len(signature)} children "
                f"at path {path}, but got {type(arguments).__name__}."
            )
        if len(arguments) != len(signature):
            raise ValueError(
                f"Expected {len(signature)} parameter groups at path {path}, "
                f"but got {len(arguments)}"
            )

        flattened_arguments = []
        for index, (child, child_signature) in enumerate(
            zip(arguments, signature)
        ):
            flattened_arguments.extend(
                self._flatten_arguments(
                    child, child_signature, path=(*path, index)
                )
            )
        return flattened_arguments

    def _group_return_values(self, function, signature):
        """Decorator to group return values according to a layout tree.

        Wraps a function inside another function which groups the return
        values of ``function`` according to the parameter tree described by
        ``signature``.
        """
        num_return_values = count_point_values(signature)

        @functools.wraps(function)
        def wrapper(*args, **kwargs):
            return_values = function(*args, **kwargs)
            if num_return_values == 1:
                values = [return_values]
            else:
                if not isinstance(return_values, (list, tuple)):
                    raise ValueError(
                        "Function returned an unexpected value; expected a "
                        f"sequence of {num_return_values} leaf results"
                    )
                if len(return_values) != num_return_values:
                    raise ValueError(
                        "Function returned an unexpected number of arguments: "
                        f"expected {num_return_values}, got "
                        f"{len(return_values)}"
                    )
                values = list(return_values)
            groups, index = self._group_values(values, signature, 0, ())
            if index != num_return_values:
                raise ValueError(
                    "Function returned an unexpected number of arguments"
                )
            return groups

        return wrapper

    @staticmethod
    def _group_values(values, signature, index, path):
        """Recursively regroup flat leaf results according to a layout tree."""
        if isinstance(signature, int):
            if signature == 1:
                if index >= len(values):
                    raise ValueError(
                        f"Missing leaf result at parameter path {path}"
                    )
                return values[index], index + 1
            group = values[index : index + signature]
            if len(group) != signature:
                raise ValueError(
                    f"Expected {signature} leaf results at parameter path "
                    f"{path}, but got {len(group)}"
                )
            return group, index + signature

        groups = []
        for child_index, child_signature in enumerate(signature):
            group, index = Problem._group_values(
                values, child_signature, index, (*path, child_index)
            )
            groups.append(group)
        return groups, index

    def _wrap_function(self, function):
        point_layout = self.manifold.point_layout
        if isinstance(point_layout, (tuple, list)):

            @functools.wraps(function)
            def wrapper(point):
                return function(*self._flatten_arguments(point, point_layout))

            return wrapper

        if not isinstance(point_layout, int):
            raise TypeError("Point layout must be an integer")

        if point_layout == 1:

            @functools.wraps(function)
            def single_argument_wrapper(point):
                return function(point)

            return single_argument_wrapper

        @functools.wraps(function)
        def multiple_arguments_wrapper(point):
            return function(*self._flatten_arguments(point, point_layout))

        return multiple_arguments_wrapper

    def _wrap_gradient_operator(self, gradient):
        wrapped_gradient = self._wrap_function(gradient)
        point_layout = self.manifold.point_layout
        if isinstance(point_layout, (list, tuple)):
            return self._group_return_values(wrapped_gradient, point_layout)
        return wrapped_gradient

    def _wrap_hessian_operator(
        self, hessian_operator, *, embed_tangent_vectors=False
    ):
        point_layout = self.manifold.point_layout
        if isinstance(point_layout, (list, tuple)):

            @functools.wraps(hessian_operator)
            def wrapper(point, vector):
                return hessian_operator(
                    *self._flatten_arguments(point, point_layout),
                    *self._flatten_arguments(vector, point_layout),
                )

            wrapper = self._group_return_values(wrapper, point_layout)

        elif point_layout == 1:

            @functools.wraps(hessian_operator)
            def single_argument_wrapper(point, vector):
                return hessian_operator(point, vector)

            wrapper = single_argument_wrapper

        else:

            @functools.wraps(hessian_operator)
            def multiple_arguments_wrapper(point, vector):
                return hessian_operator(
                    *self._flatten_arguments(point, point_layout),
                    *self._flatten_arguments(vector, point_layout),
                )

            wrapper = multiple_arguments_wrapper

        if embed_tangent_vectors:

            @functools.wraps(wrapper)
            def hvp(point, vector):
                return wrapper(point, self.manifold.embedding(point, vector))

        else:
            hvp = wrapper
        return hvp

    @property
    def cost(self):
        return self._cost

    @property
    def euclidean_gradient(self):
        if self._euclidean_gradient is None:
            self._euclidean_gradient = self._wrap_gradient_operator(
                self._original_cost.get_gradient_operator()
            )
        return self._euclidean_gradient

    @property
    def riemannian_gradient(self):
        if self._riemannian_gradient is None:

            def riemannian_gradient(point):
                return self.manifold.euclidean_to_riemannian_gradient(
                    point, self.euclidean_gradient(point)
                )

            self._riemannian_gradient = riemannian_gradient
        return self._riemannian_gradient

    @property
    def euclidean_hessian(self):
        if self._euclidean_hessian is None:
            self._euclidean_hessian = self._wrap_hessian_operator(
                self._original_cost.get_hessian_operator(),
                embed_tangent_vectors=True,
            )
        return self._euclidean_hessian

    @property
    def riemannian_hessian(self):
        if self._riemannian_hessian is None:

            def riemannian_hessian(point, tangent_vector):
                return self.manifold.euclidean_to_riemannian_hessian(
                    point,
                    self.euclidean_gradient(point),
                    self.euclidean_hessian(point, tangent_vector),
                    tangent_vector,
                )

            self._riemannian_hessian = riemannian_hessian
        return self._riemannian_hessian
