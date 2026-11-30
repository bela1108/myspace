:mod:`macholib.slice_compliance` --- Slice-level read-only compliance reports
=============================================================================

.. module:: macholib.slice_compliance
   :synopsis: Slice-level read-only dependency compliance reports

A universal (fat) binary carries one Mach-O header per architecture slice,
and each slice may declare a different set of dylib dependencies and build
metadata.  This module inspects every slice independently -- the audited
file is only ever opened for reading -- and verifies a *regulatory scope*
(required dependency install names and, optionally, the architectures the
release is expected to ship) against the collected evidence.

Every slice is classified as exactly one of:

* ``declared`` -- evidence collected, at least one dependency declared.
* ``empty`` -- evidence collected, the slice genuinely declares no
  dependencies.
* ``evidence_not_collected`` -- the slice is present but its evidence page
  could not be collected (for example a corrupt or truncated header).
* ``arch_missing`` -- an architecture required by the scope has no slice
  in the binary at all.

.. function:: inspect_binary(filename)

   Read-only inspection of every architecture slice in *filename*.
   Returns a list of :class:`SliceReport`, one per slice found in the
   file.  Slices that cannot be parsed are reported with status
   ``evidence_not_collected`` instead of raising.

.. function:: verify_scope(filename, required_dependencies=(), expected_arches=())

   Inspect *filename* and verify the regulatory scope.  Returns a
   :class:`ComplianceReport`.

.. class:: ComplianceReport

   .. method:: certified_by(name)

      Return the list of architecture names whose collected evidence
      declares the dependency *name*.

   .. method:: gaps()

      Human-readable list of every gap in the report: architectures
      missing from the binary, slices whose evidence page could not be
      collected, and required dependencies no collected slice certifies.

   .. attribute:: is_complete

      True when the report has no gaps.

The module can also be used as a command-line tool::

    $ python -m macholib.slice_compliance app --require /usr/lib/libSystem.B.dylib --expect-arch arm64

The command exits with status 0 when the report is complete and 1 when it
contains gaps; ``--json`` emits the report as JSON.

