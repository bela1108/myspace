"""Helpers for declaring and enforcing block capabilities."""

import typing as t

Capability = str
CapabilitySet = frozenset[Capability]
BlockCapabilityMap = dict[str, CapabilitySet]
BlockCapabilityInput = t.Mapping[str, Capability | t.Iterable[Capability]]


def normalize_capabilities(
    capabilities: Capability | t.Iterable[Capability] | None,
) -> CapabilitySet:
    """Return capabilities as an immutable set of strings."""
    if capabilities is None:
        return frozenset()
    if isinstance(capabilities, str):
        return frozenset((capabilities,))
    return frozenset(str(capability) for capability in capabilities)


def normalize_block_capabilities(
    capabilities: BlockCapabilityInput | None,
) -> BlockCapabilityMap:
    """Normalize a mapping of block names to required capabilities.

    Block names without a requirement are omitted from the result so that
    callers can use a stable, compact representation for cache keys.
    """
    if capabilities is None:
        return {}

    result: BlockCapabilityMap = {}

    for block_name, required in capabilities.items():
        normalized = normalize_capabilities(required)

        if normalized:
            result[str(block_name)] = normalized

    return result


def block_capability_fingerprint(capabilities: BlockCapabilityInput | None) -> str:
    """Return a deterministic representation suitable for cache keys."""
    normalized = normalize_block_capabilities(capabilities)
    ordered = sorted(
        (name, tuple(sorted(required))) for name, required in normalized.items()
    )
    return repr(ordered)
