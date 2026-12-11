"""
The :code:`pyswarms.backend.topology` contains various topologies. They dictate
the behavior of the particles and implement three methods:
    - compute_best_particle(): gets the position and cost of the best particle   in the swarm
    - update_velocity(): updates the velocity-matrix depending on the topology.
    - update_position(): updates the position-matrix depending on the topology.
"""

import importlib

from .base import Topology
from .star import Star
from .ring import Ring
from .pyramid import Pyramid
from .random import Random
from .von_neumann import VonNeumann


__all__ = [
    "Topology",
    "Star",
    "Ring",
    "Pyramid",
    "Random",
    "VonNeumann",
    "NeighborCache",
    "DeterministicNeighborCache",
    "NeighborhoodCache",
    "NeighborSnapshot",
    "NeighborCacheError",
]

_LAZY_CACHE_EXPORTS = {
    "NeighborCache",
    "DeterministicNeighborCache",
    "NeighborhoodCache",
    "NeighborSnapshot",
    "NeighborCacheError",
}


def __getattr__(name):
    if name in _LAZY_CACHE_EXPORTS:
        cache_module = importlib.import_module(".neighbor_cache", __name__)
        return getattr(cache_module, name)
    raise AttributeError(
        "module {!r} has no attribute {!r}".format(__name__, name)
    )
