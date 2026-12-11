# -*- coding: utf-8 -*-

"""
A Ring Network Topology

This class implements a ring topology. In this topology,
the particles are connected with their k nearest neighbors.
This social behavior is often found in LocalBest PSO
optimizers.
"""

# Import standard library
import logging

# Import modules
import numpy as np
from scipy.spatial import cKDTree

from .. import operators as ops
from ..handlers import BoundaryHandler, VelocityHandler
from ...utils.reporter import Reporter
from .base import Topology
from .neighbor_cache import NeighborCache, NeighborSnapshot


class Ring(Topology):
    def __init__(self, static=False, deterministic=True):
        """Initializes the class

        Parameters
        ----------
        static : bool (Default is :code:`False`)
            a boolean that decides whether the topology
            is static or dynamic
        """
        super(Ring, self).__init__(static)
        self.rep = Reporter(logger=logging.getLogger(__name__))
        self.deterministic = deterministic
        self.neighbor_cache = None
        self.neighbor_ids = None
        self.neighbor_distances = None
        self._last_neighbor_key = None

    def compute_gbest(self, swarm, p, k, **kwargs):
        """Update the global best using a ring-like neighborhood approach

        This uses the cKDTree method from :code:`scipy` to obtain the nearest
        neighbors.

        Parameters
        ----------
        swarm : pyswarms.backend.swarms.Swarm
            a Swarm instance
        p: int {1,2}
            the Minkowski p-norm to use. 1 is the
            sum-of-absolute values (or L1 distance) while 2 is
            the Euclidean (or L2) distance.
        k : int
            number of neighbors to be considered. Must be a
            positive integer less than :code:`n_particles`

        Returns
        -------
        numpy.ndarray
            Best position of shape :code:`(n_dimensions, )`
        float
            Best cost
        """
        try:
            particle_ids = kwargs.get(
                "ids", getattr(swarm, "ids", None)
            )
            neighbor_key = (
                int(k),
                float(p),
                swarm.n_particles,
                None
                if particle_ids is None
                else np.asarray(particle_ids).tobytes(),
            )
            should_build = (
                (not self.static)
                or self.neighbor_idx is None
                or self._last_neighbor_key != neighbor_key
            )

            if should_build:
                if self.deterministic:
                    if (
                        self.neighbor_cache is None
                        or self.neighbor_cache.n_particles
                        != swarm.n_particles
                        or self.neighbor_cache.k != int(k)
                        or self.neighbor_cache.p != float(p)
                    ):
                        self.neighbor_cache = NeighborCache(
                            swarm.position,
                            ids=particle_ids,
                            k=k,
                            p=p,
                        )
                    else:
                        self.neighbor_cache.sync(
                            swarm.position, ids=particle_ids
                        )
                    self._sync_neighbor_attributes()
                else:
                    tree = cKDTree(swarm.position)
                    _, self.neighbor_idx = tree.query(
                        swarm.position, p=p, k=k
                    )
                    if k == 1:
                        self.neighbor_idx = self.neighbor_idx[:, np.newaxis]
                    self.neighbor_ids = None
                    self.neighbor_distances = None
                self._last_neighbor_key = neighbor_key
            elif self.deterministic and self.neighbor_cache is not None:
                self._sync_neighbor_attributes()

            if k == 1:
                best_neighbor = np.arange(swarm.n_particles)
            elif self.deterministic and self.neighbor_cache is not None:
                best_neighbor, _, _ = self.neighbor_cache.best_neighbors(
                    swarm.pbest_cost
                )
            else:
                idx_min = swarm.pbest_cost[self.neighbor_idx].argmin(axis=1)
                best_neighbor = self.neighbor_idx[
                    np.arange(len(self.neighbor_idx)), idx_min
                ]
            best_cost = np.min(swarm.pbest_cost[best_neighbor])
            best_pos = swarm.pbest_pos[best_neighbor]
        except AttributeError:
            self.rep.logger.exception(
                "Please pass a Swarm class. You passed {}".format(type(swarm))
            )
            raise
        else:
            return (best_pos, best_cost)

    def _sync_neighbor_attributes(self):
        """Copy identity-cache arrays onto the topology's legacy attribute."""
        self.neighbor_idx = self.neighbor_cache.neighbor_idx
        self.neighbor_ids = self.neighbor_cache.neighbor_ids
        self.neighbor_distances = self.neighbor_cache.neighbor_distances

    def snapshot_neighbors(self):
        """Return an independent snapshot of the current neighbor cache."""
        if self.neighbor_cache is None:
            raise RuntimeError(
                "Build Ring neighbors before taking a snapshot"
            )
        return self.neighbor_cache.snapshot()

    def restore_neighbors(self, snapshot):
        """Restore a previously captured neighbor-cache snapshot."""
        if isinstance(snapshot, dict):
            snapshot = NeighborSnapshot.from_dict(snapshot)
        if self.neighbor_cache is None:
            self.neighbor_cache = NeighborCache(
                snapshot.positions,
                ids=snapshot.ids,
                k=snapshot.k,
                p=snapshot.p,
            )
        self.neighbor_cache.restore(snapshot)
        self._sync_neighbor_attributes()
        self._last_neighbor_key = (
            self.neighbor_cache.k,
            self.neighbor_cache.p,
            self.neighbor_cache.n_particles,
            np.asarray(self.neighbor_cache.ids).tobytes(),
        )
        return self

    def reorder_neighbors(self, order):
        """Reorder the underlying cache layout while preserving identities."""
        if self.neighbor_cache is None:
            raise RuntimeError("Build Ring neighbors before reordering")
        self.neighbor_cache.reorder(order)
        self._sync_neighbor_attributes()
        return self

    def update_neighbor_positions(
        self, positions, ids=None, rows=None
    ):
        """Batch-update positions and refresh only affected neighborhoods."""
        if self.neighbor_cache is None:
            raise RuntimeError(
                "Build Ring neighbors before updating positions"
            )
        self.neighbor_cache.batch_update(
            positions, ids=ids, rows=rows
        )
        self._sync_neighbor_attributes()
        return self

    def compute_velocity(
        self,
        swarm,
        clamp=None,
        vh=VelocityHandler(strategy="unmodified"),
        bounds=None,
    ):
        """Compute the velocity matrix

        This method updates the velocity matrix using the best and current
        positions of the swarm. The velocity matrix is computed using the
        cognitive and social terms of the swarm.

        A sample usage can be seen with the following:

        .. code-block :: python

            import pyswarms.backend as P
            from pyswarms.backend.swarm import Swarm
            from pyswarms.backend.handlers import VelocityHandler
            from pyswarms.backend.topology import Ring

            my_swarm = P.create_swarm(n_particles, dimensions)
            my_topology = Ring(static=False)
            my_vh = VelocityHandler(strategy="invert")

            for i in range(iters):
                # Inside the for-loop
                my_swarm.velocity = my_topology.update_velocity(my_swarm, clamp, my_vh,
                bounds)

        Parameters
        ----------
        swarm : pyswarms.backend.swarms.Swarm
            a Swarm instance
        clamp : tuple of floats (default is :code:`None`)
            a tuple of size 2 where the first entry is the minimum velocity
            and the second entry is the maximum velocity. It
            sets the limits for velocity clamping.
        vh : pyswarms.backend.handlers.VelocityHandler
            a VelocityHandler instance
        bounds : tuple of :code:`np.ndarray` or list (default is :code:`None`)
            a tuple of size 2 where the first entry is the minimum bound while
            the second entry is the maximum bound. Each array must be of shape
            :code:`(dimensions,)`.

        Returns
        -------
        numpy.ndarray
            Updated velocity matrix
        """
        return ops.compute_velocity(swarm, clamp, vh, bounds)

    def compute_position(
        self, swarm, bounds=None, bh=BoundaryHandler(strategy="periodic")
    ):
        """Update the position matrix

        This method updates the position matrix given the current position and
        the velocity. If bounded, it waives updating the position.

        Parameters
        ----------
        swarm : pyswarms.backend.swarms.Swarm
            a Swarm instance
        bounds : tuple of :code:`np.ndarray` or list (default is :code:`None`)
            a tuple of size 2 where the first entry is the minimum bound while
            the second entry is the maximum bound. Each array must be of shape
            :code:`(dimensions,)`.
        bh : pyswarms.backend.handlers.BoundaryHandler
            a BoundaryHandler instance

        Returns
        -------
        numpy.ndarray
            New position-matrix
        """
        return ops.compute_position(swarm, bounds, bh)
