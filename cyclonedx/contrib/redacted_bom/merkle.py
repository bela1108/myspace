# This file is part of CycloneDX Python Library
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) OWASP Foundation. All Rights Reserved.

"""Small deterministic Merkle helpers used to bind subjects to groups."""

from collections.abc import Sequence
from dataclasses import dataclass
from hashlib import sha256
from typing import Any

__all__ = [
    'MerkleProof',
    'build_merkle_root',
    'build_merkle_proof',
    'verify_merkle_proof',
]

_LEAF_DOMAIN = b'cdx-redacted-leaf\x00'
_NODE_DOMAIN = b'cdx-redacted-node\x00'


@dataclass(frozen=True)
class MerkleProof:
    """An inclusion proof for one leaf in a deterministic Merkle tree."""

    index: int
    siblings: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {'index': self.index, 'siblings': list(self.siblings)}

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> 'MerkleProof':
        return cls(index=int(data['index']), siblings=tuple(str(s) for s in data['siblings']))


def _leaf_hash(value: str) -> str:
    return sha256(_LEAF_DOMAIN + value.encode('utf-8')).hexdigest()


def _node_hash(left: str, right: str) -> str:
    return sha256(_NODE_DOMAIN + left.encode('ascii') + right.encode('ascii')).hexdigest()


def _next_layer(layer: list[str]) -> list[str]:
    if len(layer) % 2:
        layer.append(layer[-1])
    return [_node_hash(layer[i], layer[i + 1]) for i in range(0, len(layer), 2)]


def build_merkle_root(values: Sequence[str]) -> str:
    """Build a root over ``values``. Order is significant; callers sort inputs."""
    if not values:
        raise ValueError('cannot build a Merkle root over an empty sequence')
    layer = [_leaf_hash(v) for v in values]
    while len(layer) > 1:
        layer = _next_layer(layer)
    return layer[0]


def build_merkle_proof(values: Sequence[str], index: int) -> MerkleProof:
    """Build an inclusion proof for ``values[index]``."""
    if not 0 <= index < len(values):
        raise IndexError('leaf index out of range')
    layer = [_leaf_hash(v) for v in values]
    siblings: list[str] = []
    cursor = index
    while len(layer) > 1:
        if len(layer) % 2:
            layer.append(layer[-1])
        sibling = cursor ^ 1
        siblings.append(layer[sibling])
        layer = [_node_hash(layer[i], layer[i + 1]) for i in range(0, len(layer), 2)]
        cursor //= 2
    return MerkleProof(index=index, siblings=tuple(siblings))


def verify_merkle_proof(value: str, proof: MerkleProof, root: str) -> bool:
    """Verify that ``value`` is the leaf at ``proof.index`` below ``root``."""
    current = _leaf_hash(value)
    cursor = proof.index
    if cursor < 0:
        return False
    for sibling in proof.siblings:
        current = _node_hash(current, sibling) if cursor % 2 == 0 else _node_hash(sibling, current)
        cursor //= 2
    return current == root
