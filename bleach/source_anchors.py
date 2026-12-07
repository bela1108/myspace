"""Source-aware anchor namespacing (alias module for bleach.source).

The canonical implementation and full documentation live in bleach.source;
this module re-exports the public API under a feature-specific name.
"""

from bleach.source import (
    AnchorRecord as AnchorRecord,
    AnchorRegistry as AnchorRegistry,
    AnchorNamespaceFilter as AnchorNamespaceFilter,
    SourceAnchorFilter as SourceAnchorFilter,
    SourceBundle as SourceBundle,
    SourceBundleResult as SourceBundleResult,
    SourceFragment as SourceFragment,
    SourceReport as SourceReport,
    clean_sources as clean_sources,
    linkify_sources as linkify_sources,
    process_sources as process_sources,
    source_anchor_filter_factory as source_anchor_filter_factory,
)
