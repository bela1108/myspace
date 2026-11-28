:mod:`macholib.release` --- Audit approved Mach-O section ranges
================================================================

The :mod:`macholib.release` module reads Mach-O load commands and section
contents without executing the binary.  It is intended for pre-signing review
of universal binaries: the release note records where approved read-only
sections lived, and the audit reports what changed since that note was made.

The audit keeps three kinds of evidence apart:

* **layout** -- a section moved, changed size, changed order, or its containing
  segment moved;
* **content** -- the bytes read back at the section reference have a different
  SHA-256 digest;
* **container / zero-fill** -- a slice was repacked or padding moved, or a
  section only occupies VM space and has no file-backed bytes.

A report never includes the section payload.  Each :class:`SectionCheck` has a
:class:`SectionRef` with the file, slice, segment, section, slice-relative
offset and size, plus a SHA-256 digest.  ``check.read()`` reads those exact
bytes back from disk so a reviewer can verify the result independently.

Creating a release note
-----------------------

.. code-block:: python

   from macholib.release import ReleaseNote

   note = ReleaseNote.from_macho("MyApp")
   note.dump("MyApp.release.json")

Only read-only file-backed sections and zero-fill sections are recorded by
default.  Pass ``include_writable=True`` to record every section.

Auditing one binary
-------------------

.. code-block:: python

   from macholib.release import audit_release

   report = audit_release("MyApp", "MyApp.release.json")
   print(report.summary())

   for area in report.reopened_layout:
       print("layout needs review:", area)
   for area in report.reopened_content:
       print("content needs review:", area)

When only one section is moved and its bytes are unchanged, only the layout
check for that section is reopened; content checks and other slices stay
passed.  A changed digest becomes an :class:`Approval` only when the note
contains that digest or an approval for the matching architecture and
section.

Comparing two binaries
----------------------

.. code-block:: python

   from macholib.release import Approval, compare_releases

   approvals = [
       Approval(
           "repack-2026-11",
           arch="x86_64",
           segment="__TEXT",
           section="__const",
           kinds=["layout"],
       )
   ]
   report = compare_releases("before.bin", "after.bin", approvals)
   print(report.summary())

The comparison also reports ``container_alignment`` changes when a fat slice
moves as a whole.  Those are not mistaken for section content changes and can
be covered by an approval whose ``kinds`` include ``"container"``.

Command line
------------

.. code-block:: console

   $ python -m macholib.release snapshot MyApp -o MyApp.release.json
   $ python -m macholib.release audit MyApp MyApp.release.json
   $ python -m macholib.release audit MyApp MyApp.release.json --json
   $ python -m macholib.release compare before.bin after.bin --json

``audit`` and ``compare`` exit with status ``0`` when every check is passed
and with status ``1`` when a layout, content, range, or container check is
still open.

Release-note format
-------------------

A note is JSON with a ``sections`` list and an optional ``approvals`` list.
Each section entry records the slice, CPU fields, segment/section names,
offset, size, zero-fill flag and approved digests.  An approval entry has an
``id`` and may narrow coverage with ``arch``, ``slice``, ``segment``,
``section`` and ``kinds``.  ``kinds`` may contain ``"layout"``, ``"content"``,
``"container"`` or ``"zero_fill"``.

The format is deliberately data-only.  The audit does not execute the input
and does not need the system linker, ``lipo``, or ``otool``.
