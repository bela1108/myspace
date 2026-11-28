``macholib.acceptance`` --- Static acceptance of Mach-O binaries
==============================================================

.. module:: macholib.acceptance
   :synopsis: Static acceptance of multi-architecture Mach-O binaries

This module verifies the dylib references of every architecture slice
of a (possibly fat) Mach-O binary against an approved linkage matrix
and checks that the features expected to be available on each
architecture are backed by references in that slice.

Sign-off records are keyed independently per matrix entry, hence
modifying a single (weak) dependency only invalidates the approval of
that entry and leaves unrelated approvals intact.

.. data:: LINKAGE_CATEGORIES

   Mapping of dylib load commands to linkage category names:
   ``strong``, ``weak``, ``reexport``, ``upward`` and ``prebound``.

.. class:: Reference(arch, category, name)

   A single dylib reference found in one architecture slice.  The
   ``key`` property is the independent approval key of the reference.

.. class:: LinkageRule(arch, category, name)

   One approved entry of the linkage matrix.  ``arch`` may be ``"*"``
   to approve every architecture and ``name`` is a glob pattern.

.. class:: FeatureRule(name, arch, requires, allow_weak=False)

   Expected availability of a feature on an architecture.  The feature
   is available when every pattern in ``requires`` matches a reference
   of the slice; when ``allow_weak`` is false the backing references
   must not be weak.

.. class:: Policy(linkage=(), features=())

   The approved linkage matrix and expected feature availability.
   Use ``Policy.load(filename)`` to read a JSON policy.

.. class:: ApprovalStore(approved=())

   Independently keyed sign-off records, loadable from and savable to
   a JSON file.

.. class:: AcceptanceReport

   Outcome of statically accepting one binary: the references and
   feature findings, and the list of violations.  The ``ok`` property
   is true when there are no violations.

.. function:: iter_references(filename)

   Yield every dylib :class:`Reference` of every architecture slice
   of the Mach-O binary at ``filename``.

.. function:: accept(filename, policy, approvals=None)

   Statically accept the Mach-O binary at ``filename`` against
   ``policy`` and, when given, the independently keyed ``approvals``.
   Returns an :class:`AcceptanceReport`.
