"""Plural-named alias module for :mod:`bleach.source`.

The canonical implementation lives in :mod:`bleach.source`; this module
re-exports the same public API for callers that prefer the plural name.
"""

from bleach.source import (
    DEFAULT_SOURCE_LABEL,
    NAMESPACE_MARKER,
    NAMESPACE_SEPARATOR,
    AnchorRecord,
    AnchorRegistry,
    ReferenceRecord,
    SourceAnchorFilter,
    SourceBundle,
    SourceBundleResult,
    SourceFragment,
    SourceReport,
    clean_fragments,
    clean_sources,
    coerce_fragment,
    decode_managed_anchor,
    fragment_target,
    is_managed_anchor,
    linkify_fragments,
    linkify_sources,
    mint_anchor_id,
    process_sources,
    slugify_source,
    source_anchor_filter_factory,
)

__all__ = [
    "NAMESPACE_MARKER",
    "NAMESPACE_SEPARATOR",
    "DEFAULT_SOURCE_LABEL",
    "AnchorRecord",
    "ReferenceRecord",
    "SourceFragment",
    "SourceBundle",
    "SourceBundleResult",
    "SourceReport",
    "AnchorRegistry",
    "SourceAnchorFilter",
    "source_anchor_filter_factory",
    "clean_sources",
    "linkify_sources",
    "process_sources",
    "clean_fragments",
    "linkify_fragments",
    "slugify_source",
    "mint_anchor_id",
    "is_managed_anchor",
    "decode_managed_anchor",
    "fragment_target",
    "coerce_fragment",
]
