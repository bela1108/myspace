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

python -m macholib verify
-------------------------

Usage::

        $ python -mmacholib verify BUNDLE \
              --approved-location Contents/Frameworks \
              --allow-absolute /path/to/allowed/library.dylib

Build a static manifest of every dynamic library reference in the
bundle before signing it.  References are resolved per architecture
using ``@executable_path``, ``@loader_path`` and the rpaths recorded in
each Mach-O slice.  The JSON manifest reports the declared references,
the candidate landing points that were examined, and the audit decision
for each reference.

Only paths below an ``--approved-location`` are accepted for ordinary
package-relative lookups.  Absolute references are rejected unless the
concrete path is listed with ``--allow-absolute`` (the same option can be
used for absolute lookup directories ending in ``/``).  The command exits
with a non-zero status when any reference is rejected or unresolved.
