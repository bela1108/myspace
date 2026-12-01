Command-line tools
==================

python -m macholib find
-----------------------

Usage::

        $ python -mmacholib find dir...

Print the paths of all MachO binaries
in the specified directories.

python -m macholib standalone
-----------------------------

Usage::

        $ python -m macholib standalone appbundle...

Convert one or more application bundles into
standalone bundles. That is, copy all non-system
shared libraries and frameworks used by the bundle
into the bundle and rewrite load commands.

python -mmacholib dump
----------------------

Usage::

        $ python -mmacholib dump dir...

Prints information about all architectures in a
Mach-O file as well as all libraries it links
to.

python -mmacholib symbols
-------------------------

Usage::

        $ python -mmacholib symbols FILE
        $ python -mmacholib symbols OLD NEW
        $ python -mmacholib symbols OLD NEW --json

With one file this prints read-only symbol observations, including the
offset of each ``nlist`` record.  With two files it compares symbols from
the two artifacts, distinguishing changed symbols from records that are
unobservable because a release slice was stripped or because a slice is
missing.  ``--json`` emits the same information as JSON.
