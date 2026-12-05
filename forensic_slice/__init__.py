"""Offline forensic slice queries built on top of ``pypcapfile``.

The package answers slice queries over offline pcap recordings from isolated
collection points.  Every emitted slice carries an identity made of:

* the collection point (``collection_point``) -- never inferred from payload
  similarity or file names;
* the applied time/record boundaries (``boundary``);
* the original record locations (source file, 1-based record index and byte
  offset, plus stitched-container coordinates when applicable).

Hard rules implemented by :class:`~forensic_slice.query.ForensicQueryEngine`:

* session identity is scoped by ``(collection_point, session_id)``; identical
  payloads from two isolated segments are never merged into one session;
* a query that omits the collection point keeps every attested point as a
  separate slice and reports ambiguity instead of choosing a unique source;
* mirror copies are associated only when a reliable collection manifest
  declares the relationship and offline hashes verify the copy.

Everything runs from local offline samples; no network access is performed.
"""

from __future__ import annotations

from forensic_slice.model import (
    PIPELINE_VERSION,
    QuerySpec,
    SampleSpec,
    SliceReport,
)
from forensic_slice.manifest import CollectionManifest, SourceDecl
from forensic_slice.corpus import Corpus, RuntimeSource, build_corpus
from forensic_slice.pcap_source import split_pcap_segments
from forensic_slice.query import ForensicQueryEngine
from forensic_slice.scenario import build_scenario

__version__ = "1.0.0"
__all__ = [
    "PIPELINE_VERSION",
    "QuerySpec",
    "SampleSpec",
    "SliceReport",
    "CollectionManifest",
    "SourceDecl",
    "Corpus",
    "RuntimeSource",
    "build_corpus",
    "ForensicQueryEngine",
    "build_scenario",
    "split_pcap_segments",
    "__version__",
]
