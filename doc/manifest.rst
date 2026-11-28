:mod:`macholib.manifest` --- Static dependency manifest verification
=====================================================================

.. module:: macholib.manifest
   :synopsis: Static dependency manifest verification

This module verifies the dynamic library references in a release bundle
before the bundle is signed.  It performs a static, offline lookup per
Mach-O architecture and records the declared references, the candidate
landing points, and the audit decision for every reference.

.. function:: verify_package(root, approved_locations=(), absolute_allowlist=(), executable=None)

   Verify the bundle at *root* and return a manifest dictionary.  The
   result has separate ``declared_references``, ``candidate_landings``,
   and ``audit_decisions`` lists, plus an ``ok`` flag that is true only
   when every decision is allowed.

   *approved_locations* lists the package-relative directories that may
   contain shipped dylibs (for example ``Contents/Frameworks``).

   *absolute_allowlist* lists absolute paths (or lookup directories
   ending in ``/``) that absolute references may resolve to.  An
   absolute reference is never accepted merely because the path exists
   or because it is inside the bundle.

   *executable* names the main executable, either package-relative or
   absolute.  When omitted the first Mach-O file in ``Contents/MacOS``
   is used.  The executable's ``LC_RPATH`` entries are included as
   fallbacks for ``@rpath`` lookups from other images, after that image's
   own rpaths.

.. function:: format_manifest(report)

   Serialize a manifest report as stable, indented JSON.

The same verification is available from the command line::

        python -mmacholib verify BUNDLE \
              --approved-location Contents/Frameworks \
              --allow-absolute /path/to/library.dylib
