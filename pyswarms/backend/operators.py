# -*- coding: utf-8 -*-

"""
Swarm Operation Backend

This module abstracts various operations in the swarm such as updating
the personal best, finding neighbors, etc. You can use these methods
to specify how the swarm will behave.
"""

# Import standard library
import logging

# Import modules
import numpy as np

from ..utils.reporter import Reporter
from .handlers import BoundaryHandler, VelocityHandler
from .pbest import (
    PBestTracker,
    apply_evaluation_results,
    async_update_pbest,
    merge_pbest_records,
    update_pbest_from_results,
    update_pbest_records,
)
from functools import partial


rep = Reporter(logger=logging.getLogger(__name__))


def _first_attribute(obj, names, default=None):
    """Return the first available attribute in ``names``."""
    for name in names:
        if hasattr(obj, name):
            value = getattr(obj, name)
            if value is not None:
                return value
    return default


def _finite_min_index(costs):
    """Return the index of the smallest finite value, or ``None``."""
    costs = np.asarray(costs)
    finite = np.isfinite(costs)
    if not finite.any():
        return None
    if finite.all():
        return int(np.argmin(costs))
    safe_costs = np.where(finite, costs, np.inf)
    return int(np.argmin(safe_costs))


def _best_valid_pair(costs, positions, current_cost, current_pos):
    """Choose a finite best pair, keeping the confirmed fallback if needed."""
    index = _finite_min_index(costs)
    if index is None:
        return current_pos, current_cost
    cost = float(np.asarray(costs)[index])
    if not np.isfinite(current_cost) or cost < current_cost:
        return np.asarray(positions)[index], cost
    return current_pos, current_cost


def _compute_pbest_simple(swarm):
    """Robust pbest update for the synchronous (non-record) API."""
    current_cost = np.asarray(swarm.current_cost)
    pbest_cost = np.asarray(swarm.pbest_cost)

    current_valid = np.isfinite(current_cost)
    pbest_valid = np.isfinite(pbest_cost)
    # Failed evaluations (NaN, -inf, +inf) are never improvements.  A
    # finite result may replace a legacy invalid pbest even though NaN
    # comparisons are always False.
    mask_cost = current_valid & (~pbest_valid | (current_cost < pbest_cost))
    new_pbest_pos = np.where(
        mask_cost[:, np.newaxis], swarm.position, swarm.pbest_pos
    )
    new_pbest_cost = np.where(mask_cost, current_cost, pbest_cost)
    return (new_pbest_pos, new_pbest_cost)


def _result_metadata(swarm):
    """Extract optional asynchronous result metadata from a Swarm."""
    records = _first_attribute(swarm, ("results", "evaluation_results"))
    if records is not None:
        return records
    ids = _first_attribute(
        swarm,
        (
            "result_candidate_ids",
            "evaluation_candidate_ids",
            "candidate_ids",
            "candidate_id",
            "ids",
        ),
    )
    generations = _first_attribute(
        swarm,
        (
            "evaluation_generations",
            "result_generations",
            "current_generations",
            "evaluation_generation",
            "generation",
            "generations",
            "candidate_generations",
            "current_generation",
        ),
    )
    if ids is None or generations is None:
        return None
    return (ids, generations, swarm.current_cost, swarm.position)


def _apply_swarm_results(swarm, records, **kwargs):
    """Apply record results to a Swarm and update its attributes."""
    kwargs = dict(kwargs)
    candidate_ids = _first_attribute(swarm, ("candidate_ids", "candidate_id"))
    candidate_ids = kwargs.pop("candidate_ids", candidate_ids)
    kwargs.pop("candidate_id", None)
    kwargs.pop("ids", None)
    proposed_generations = kwargs.pop("generations", None)
    last_generation = kwargs.pop("last_generation", None)
    if last_generation is None:
        last_generation = proposed_generations
    if last_generation is None:
        last_generation = _first_attribute(
            swarm,
            ("pbest_generation", "pbest_generations", "last_generation"),
        )
    confirmed = kwargs.pop(
        "confirmed",
        _first_attribute(swarm, ("pbest_confirmed", "confirmed")),
    )
    update_count = kwargs.pop(
        "update_count",
        _first_attribute(swarm, ("pbest_update_count",), 0),
    )
    best_pos = kwargs.pop("best_pos", swarm.best_pos)
    best_cost = kwargs.pop("best_cost", swarm.best_cost)

    tracker = PBestTracker(
        swarm.pbest_pos,
        swarm.pbest_cost,
        candidate_ids=candidate_ids,
        generations=last_generation,
        confirmed=confirmed,
        best_pos=best_pos,
        best_cost=best_cost,
        update_count=update_count,
        **kwargs
    )
    tracker.apply(records)

    swarm.pbest_pos = tracker.pbest_pos
    swarm.pbest_cost = tracker.pbest_cost
    swarm.best_pos = tracker.best_pos
    swarm.best_cost = tracker.best_cost
    try:
        swarm.pbest_generation = tracker.last_generation
        swarm.pbest_confirmed = tracker.confirmed
        swarm.pbest_update_count = tracker.update_count
    except AttributeError:
        # Some custom swarm implementations use slots.
        pass
    return tracker


def compute_pbest(swarm, results=None, **kwargs):
    """Update the personal best score of a swarm instance

    You can use this method to update your personal best positions.

    .. code-block:: python

        import pyswarms.backend as P
        from pyswarms.backend.swarms import Swarm

        my_swarm = P.create_swarm(n_particles, dimensions)

        # Inside the for-loop...
        for i in range(iters):
            # It updates the swarm internally
            my_swarm.pbest_pos, my_swarm.pbest_cost = P.update_pbest(my_swarm)

    It updates your :code:`current_pbest` with the personal bests acquired by
    comparing the (1) cost of the current positions and the (2) personal
    bests your swarm has attained.

    If the cost of the current position is less than the cost of the personal
    best, then the current position replaces the previous personal best
    position.

    Parameters
    ----------
    swarm : pyswarms.backend.swarm.Swarm
        a Swarm instance

    Returns
    -------
    numpy.ndarray
        New personal best positions of shape :code:`(n_particles, n_dimensions)`
    numpy.ndarray
        New personal best costs of shape :code:`(n_particles,)`
    """
    try:
        # Infer dimensions from positions
        dimensions = swarm.dimensions
        positions = swarm.pbest_pos.shape[1]
        if dimensions != positions:
            raise ValueError("swarm dimensions do not match pbest_pos")

        records = results if results is not None else _result_metadata(swarm)
        if records is not None:
            return _apply_swarm_results(swarm, records, **kwargs)

        new_pbest_pos, new_pbest_cost = _compute_pbest_simple(swarm)
    except AttributeError:
        rep.logger.exception(
            "Please pass a Swarm class. You passed {}".format(type(swarm))
        )
        raise
    else:
        return (new_pbest_pos, new_pbest_cost)


def update_pbest(*args, **kwargs):
    """Update personal bests from a swarm or from asynchronous results.

    Called with a single :class:`~pyswarms.backend.swarms.Swarm` (or with a
    record container as its second argument), this function follows the
    usual personal-best semantics.  It can also be called directly with the
    record arrays accepted by
    :func:`pyswarms.backend.pbest.update_pbest_records`.
    """
    if (
        args
        and hasattr(args[0], "pbest_pos")
        and hasattr(args[0], "pbest_cost")
    ):
        swarm = args[0]
        results = args[1] if len(args) > 1 else kwargs.pop("results", None)
        records = results if results is not None else _result_metadata(swarm)
        if records is None:
            return _compute_pbest_simple(swarm)
        return _apply_swarm_results(swarm, records, **kwargs)

    swarm = kwargs.pop("swarm", None)
    if swarm is not None:
        results = kwargs.pop("results", None)
        records = results if results is not None else _result_metadata(swarm)
        if records is None:
            return _compute_pbest_simple(swarm)
        return _apply_swarm_results(swarm, records, **kwargs)

    return update_pbest_records(*args, **kwargs)


def compute_velocity(swarm, clamp, vh, bounds=None):
    """Update the velocity matrix

    This method updates the velocity matrix using the best and current
    positions of the swarm. The velocity matrix is computed using the
    cognitive and social terms of the swarm. The velocity is handled
    by a :code:`VelocityHandler`.

    A sample usage can be seen with the following:

    .. code-block :: python

        import pyswarms.backend as P
        from pyswarms.swarms.backend import Swarm, VelocityHandler

        my_swarm = P.create_swarm(n_particles, dimensions)
        my_vh = VelocityHandler(strategy="invert")

        for i in range(iters):
            # Inside the for-loop
            my_swarm.velocity = compute_velocity(my_swarm, clamp, my_vh, bounds)

    Parameters
    ----------
    swarm : pyswarms.backend.swarms.Swarm
        a Swarm instance
    clamp : tuple of floats, optional
        a tuple of size 2 where the first entry is the minimum velocity
        and the second entry is the maximum velocity. It
        sets the limits for velocity clamping.
    vh : pyswarms.backend.handlers.VelocityHandler
        a VelocityHandler object with a specified handling strategy.
        For further information see :mod:`pyswarms.backend.handlers`.
    bounds : tuple of numpy.ndarray or list, optional
        a tuple of size 2 where the first entry is the minimum bound while
        the second entry is the maximum bound. Each array must be of shape
        :code:`(dimensions,)`.

    Returns
    -------
    numpy.ndarray
        Updated velocity matrix
    """
    try:
        # Prepare parameters
        swarm_size = swarm.position.shape
        c1 = swarm.options["c1"]
        c2 = swarm.options["c2"]
        w = swarm.options["w"]
        # Compute for cognitive and social terms
        cognitive = (
            c1
            * np.random.uniform(0, 1, swarm_size)
            * (swarm.pbest_pos - swarm.position)
        )
        social = (
            c2
            * np.random.uniform(0, 1, swarm_size)
            * (swarm.best_pos - swarm.position)
        )
        # Compute temp velocity (subject to clamping if possible)
        temp_velocity = (w * swarm.velocity) + cognitive + social
        updated_velocity = vh(
            temp_velocity, clamp, position=swarm.position, bounds=bounds
        )

    except AttributeError:
        rep.logger.exception(
            "Please pass a Swarm class. You passed {}".format(type(swarm))
        )
        raise
    except KeyError:
        rep.logger.exception("Missing keyword in swarm.options")
        raise
    else:
        return updated_velocity


def compute_position(swarm, bounds, bh):
    """Update the position matrix

    This method updates the position matrix given the current position and the
    velocity. If bounded, the positions are handled by a
    :code:`BoundaryHandler` instance

    .. code-block :: python

        import pyswarms.backend as P
        from pyswarms.swarms.backend import Swarm, VelocityHandler

        my_swarm = P.create_swarm(n_particles, dimensions)
        my_bh = BoundaryHandler(strategy="intermediate")

        for i in range(iters):
            # Inside the for-loop
            my_swarm.position = compute_position(my_swarm, bounds, my_bh)

    Parameters
    ----------
    swarm : pyswarms.backend.swarms.Swarm
        a Swarm instance
    bounds : tuple of numpy.ndarray or list, optional
        a tuple of size 2 where the first entry is the minimum bound while
        the second entry is the maximum bound. Each array must be of shape
        :code:`(dimensions,)`.
    bh : pyswarms.backend.handlers.BoundaryHandler
        a BoundaryHandler object with a specified handling strategy
        For further information see :mod:`pyswarms.backend.handlers`.

    Returns
    -------
    numpy.ndarray
        New position-matrix
    """
    try:
        temp_position = swarm.position.copy()
        temp_position += swarm.velocity

        if bounds is not None:
            temp_position = bh(temp_position, bounds)

        position = temp_position
    except AttributeError:
        rep.logger.exception(
            "Please pass a Swarm class. You passed {}".format(type(swarm))
        )
        raise
    else:
        return position


def compute_objective_function(swarm, objective_func, pool=None, **kwargs):
    """Evaluate particles using the objective function

    This method evaluates each particle in the swarm according to the objective
    function passed.

    If a pool is passed, then the evaluation of the particles is done in
    parallel using multiple processes.

    Parameters
    ----------
    swarm : pyswarms.backend.swarms.Swarm
        a Swarm instance
    objective_func : function
        objective function to be evaluated
    pool: multiprocessing.Pool
        multiprocessing.Pool to be used for parallel particle evaluation
    kwargs : dict
        arguments for the objective function

    Returns
    -------
    numpy.ndarray
        Cost-matrix for the given swarm
    """
    if pool is None:
        return objective_func(swarm.position, **kwargs)
    else:
        results = pool.map(
            partial(objective_func, **kwargs),
            np.array_split(swarm.position, pool._processes),
        )
        return np.concatenate(results)
