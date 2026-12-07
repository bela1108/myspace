.. _source-chapter:
.. highlight:: python

=====================================================
Source-labeled fragments and anchor namespaces
=====================================================

When a ticket combines several independently authored fragments -- customer
replies, staff replies and a system footer -- anchors from one source can
collide with the jump targets of another. For example, a customer anchor
named "footer" would otherwise be the first element matching "#footer" in
the concatenated document and steal the system footer's navigation jump.

The bleach.source module provides an opt-in layer on top of the normal
Bleach pipelines that:

* labels each fragment with its source (for example "customer", "employee"
  or "system");
* gives every source-private anchor a self-identifying namespace id such as
  "bleach-ns-customer--faq" and rewrites same-source "#faq" references to
  match it, so customer links stay in the customer area;
* preserves explicitly public system targets (for example the system
  footer's "footer" and "top" anchors) so employee links can reference them
  by their canonical name;
* keeps a provenance ledger mapping every output anchor back to its source,
  including anchors removed by the sanitizer or dropped or merged by
  filters;
* is idempotent: re-processing its own output recognizes the encoded ids and
  never adds a second prefix layer.

Basic usage
-----------

.. code-block:: python

    from bleach import clean_sources, SourceFragment

    customer = SourceFragment(
        "customer",
        '<a id="faq" href="#faq">FAQ</a> '
        '<a id="footer" href="#footer">my footer</a>',
    )
    employee = SourceFragment(
        "employee",
        '<a href="#footer">ticket footer</a>',
    )
    system = SourceFragment(
        "system",
        '<footer><a id="footer" href="#top">Footer</a> '
        '<a id="top" href="#top">Top</a></footer>',
        public_anchors={"footer", "top"},
    )

    result = clean_sources(
        [customer, employee, system],
        tags={"a", "footer"},
    )
    print(result.html)
    # Customer anchors become "bleach-ns-customer--faq" and
    # "bleach-ns-customer--footer"; the employee "#footer" link stays
    # "#footer" and resolves to the public system footer anchor.
    print(result.provenance["footer"])  # "system"

The same labeled-combination pipeline is available for linkification through
bleach.linkify_sources. The bleach.source.SourceAnchorFilter can also be
composed directly with bleach.sanitizer.Cleaner or bleach.linkifier.Linker
through bleach.source.source_anchor_filter_factory; Linker accepts a
filters list just like Cleaner.

Provenance and stability
------------------------

Each bleach.source.SourceBundleResult exposes the shared
bleach.source.AnchorRegistry and one bleach.source.SourceReport per
fragment. The registry records every declared anchor and every local
reference found in the raw fragments before sanitization, together with the
resolved canonical target and whether the identity survives in the final
HTML. This is what makes source tracing possible after nodes are deleted or
filters merge tokens.

The namespace encoding is self-identifying (minted ids start with
"bleach-ns-"), so a second pass over the output leaves already-minted ids
and references unchanged; running the same bundle twice on the same
fragments produces byte-identical HTML.

API
---

.. autoclass:: bleach.source.SourceFragment
   :members:

.. autoclass:: bleach.source.SourceBundle
   :members:

.. autoclass:: bleach.source.SourceBundleResult
   :members:

.. autoclass:: bleach.source.SourceReport
   :members:

.. autoclass:: bleach.source.AnchorRegistry
   :members:

.. autoclass:: bleach.source.SourceAnchorFilter
   :members:

.. autofunction:: bleach.source.clean_sources

.. autofunction:: bleach.source.linkify_sources

.. autofunction:: bleach.source.source_anchor_filter_factory
