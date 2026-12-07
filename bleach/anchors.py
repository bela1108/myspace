"""Anchor namespace helpers.

This is a thin alias module for bleach.source, provided for callers that
prefer the "anchors" module name. The canonical implementation and
documentation live in bleach.source.
"""

from bleach.source import (
    AnchorRecord as AnchorRecord,
    AnchorRegistry as AnchorRegistry,
    AnchorManager as AnchorManager,
    AnchorNamespaceFilter as AnchorNamespaceFilter,
    AnchorNamespaceManager as AnchorNamespaceManager,
    AnchorRewriteFilter as AnchorRewriteFilter,
    Comment as Comment,
    CommentSegment as CommentSegment,
    Fragment as Fragment,
    LabeledFragment as LabeledFragment,
    NamespaceFilter as NamespaceFilter,
    NamespaceManager as NamespaceManager,
    ReferenceRecord as ReferenceRecord,
    SourceAnchorFilter as SourceAnchorFilter,
    SourceAnchorManager as SourceAnchorManager,
    SourceBundle as SourceBundle,
    SourceBundleResult as SourceBundleResult,
    SourceCleaner as SourceCleaner,
    SourceDocument as SourceDocument,
    SourceFragment as SourceFragment,
    SourceLinker as SourceLinker,
    SourceNamespaceFilter as SourceNamespaceFilter,
    SourceReport as SourceReport,
    build_source_anchor_filter as build_source_anchor_filter,
    clean_comments as clean_comments,
    clean_fragments as clean_fragments,
    clean_labeled_fragments as clean_labeled_fragments,
    clean_sources as clean_sources,
    linkify_fragments as linkify_fragments,
    linkify_sources as linkify_sources,
    make_source_anchor_filter as make_source_anchor_filter,
    namespaced_anchor_id as namespaced_anchor_id,
    process_comments as process_comments,
    process_sources as process_sources,
    sanitize_sources as sanitize_sources,
    source_anchor_filter_factory as source_anchor_filter_factory,
)
