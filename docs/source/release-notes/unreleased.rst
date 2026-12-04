2.x.y - 202z-aa-bb
------------------

- Added :mod:`rfc3986.annotations`, an optional component-level annotation
  layer for archive-approval workflows. ``AnnotatedURIReference`` is a
  drop-in ``URIReference`` subclass that propagates still-applicable
  annotations through ``copy_with`` and ``resolve_with`` and records
  explicit revocations for replaced or removed targets.
  ``AnnotationLedger`` and ``RemovalPolicy`` enforce removal authority,
  ``AnnotationSource`` carries reviewable provenance, and
  ``ReviewReport`` preserves the two converging chain decisions. The stock
  ``URIReference`` behaviour is unchanged.

  A runnable two-chain demo lives at ``demo/archive_annotation_review.py``
  and writes ``review_report.md``, ``review_report.json`` and
  ``复核报告.md`` at the repository root.

.. links below here
