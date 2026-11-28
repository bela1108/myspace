:mod:`macholib.bundlediff` --- Compare dependency graphs across package roots
=============================================================================

.. module:: macholib.bundlediff
   :synopsis: Package-relative forensic comparison of Mach-O dependency graphs

An application bundle moves when it is packaged, copied to another host, or
installed in a different location.  A plain comparison of absolute paths then
reports the complete graph as removed and re-added even when the application
did not change.  :mod:`macholib.bundlediff` avoids that false positive by
giving every node an identity relative to its package root.

For example, both of these paths have the identity
``Contents/Frameworks/libA.dylib``::

    /build/one/App.app/Contents/Frameworks/libA.dylib
    /build/two/App.app/Contents/Frameworks/libA.dylib

Paths outside the package keep an absolute identity.  Symlinks are
canonicalised before comparison, so a framework loaded through
``Foo.framework/Versions/Current/Foo`` and through its concrete
``Foo.framework/Versions/A/Foo`` directory has one identity.

Evidence classes
----------------

The comparison report separates three classes of observations:

retained
    Nodes and edges present on both sides.  A retained node whose absolute
    path changed is listed under ``root_change.relocated_nodes`` instead of
    being reported as an addition and a removal.

truly added
    Nodes and edges present only on the target side after identity
    normalisation.  A target edge is not called an addition when the same
    load command exists on the base side but could not be resolved there:
    that edge is evidence insufficient, not proof of a new dependency.

unresolved edges
    Load commands for which no stable target identity can be proven.  Typical
    reasons are ``no-rpath``, ``ambiguous-rpath``, ``empty-reference`` and
    ``relative-without-loader``.  These edges are reported separately and are
    never counted as additions or removals.

Capture also records non-edge evidence gaps such as a missing target or an
unreadable Mach-O file.  A report with unresolved edges or evidence gaps has
``summary.inconclusive`` set.

Python API
----------

.. function:: capture_bundle(root, executable=None, extra_rpaths=(), follow_external=False)

   Traverse the main executable of the package at *root* and return a
   :class:`DependencySnapshot`.  Dependencies outside *root* are recorded but
   not traversed unless *follow_external* is true.  ``@loader_path``,
   ``@executable_path`` and ``@rpath`` references are resolved from the load
   commands; unresolved references are retained as evidence gaps.

.. function:: compare_snapshots(base, target)

   Return a :class:`BundleDiff` for two snapshots.

.. function:: compare_bundles(base_root, target_root, ...)

   Convenience wrapper that captures both roots and compares them.

.. function:: package_identity(path, package_root)

   Return the stable identity for *path* relative to *package_root*.  The
   alias :func:`bundle_identity` is also available.

.. class:: DependencySnapshot(root, executable=None)

   The captured graph.  ``nodes`` maps identities to
   :class:`DependencyNode` objects, ``edges`` maps
   ``(source, target, command)`` to :class:`DependencyEdge` objects, and
   ``unresolved_edges`` and ``gaps`` hold evidence that could not be resolved.
   The ``add_node``, ``add_edge`` and ``add_unresolved_edge`` methods allow a
   caller to feed in evidence obtained by another parser.

.. class:: BundleDiff(base, target)

   The comparison result.  Important attributes are ``retained_nodes``,
   ``retained_edges``, ``added_nodes``, ``added_edges``, ``removed_nodes``,
   ``removed_edges``, ``relocated_nodes``, ``changed_references``,
   ``unresolved_edges``, ``uncertain_nodes``, ``gaps`` and ``verdict``.
   ``to_dict()`` returns a JSON-serialisable report.

Command line
------------

The console script ``macho_bundlediff`` compares two installed bundles::

    macho_bundlediff --format json /build/one/App.app /build/two/App.app

It exits with status 0 when the graphs are identical or only the package root
moved, 1 when graph content changed, and 2 when no content change is proven
but evidence is incomplete.

Three-library fixture
---------------------

``examples/three_library_diff.py`` creates an app with three direct
dependencies, copies it to a new package root, and then rebuilds it at that
root with one library reference changed.  The first report is
``root-relocated`` with no additions or removals; the second reports the one
new library and the one changed reference.

.. note::

   The tool compares load-command evidence and package inventory.  It does
   not prove that two retained binaries have identical code, nor does it
   inspect dependencies inside the dyld shared cache unless the caller asks
   for external traversal.
