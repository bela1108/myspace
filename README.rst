CVSS
====

This Python package contains CVSS v2, v3 and v4 computation utilities and
interactive calculator (for v2 and v3 only) compatible with Python 3. CVSS
(Common Vulnerability Scoring System) is an standardized method for rating
the severity of security issues on a scale from 0 (no impact) to 10 (critical).

The library is tested on all currently-supported Python versions available
via GitHub Actions but it is simple enough to run on even older versions.

Installation
------------

::

    # pip install cvss

Usage
-----

Library
~~~~~~~

.. code-block:: python

    from cvss import CVSS2, CVSS3, CVSS4


    vector = 'AV:L/AC:L/Au:M/C:N/I:P/A:C/E:U/RL:W/RC:ND/CDP:L/TD:H/CR:ND/IR:ND/AR:M'
    c = CVSS2(vector)
    print(vector)
    print(c.clean_vector())
    print(c.scores())
    print(c.severities())

    print()

    vector = 'CVSS:3.0/S:C/C:H/I:H/A:N/AV:P/AC:H/PR:H/UI:R/E:H/RL:O/RC:R/CR:H/IR:X/AR:X/MAC:H/MPR:X/MUI:X/MC:L/MA:X'
    c = CVSS3(vector)
    print(vector)
    print(c.clean_vector())
    print(c.scores())
    print(c.severities())

    print()

    vector = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:N'
    c = CVSS4(vector)
    print(vector)
    print(c.clean_vector())
    print(c.scores())
    print(c.severities())

Sample output:

::

   AV:L/AC:L/Au:M/C:N/I:P/A:C/E:U/RL:W/RC:ND/CDP:L/TD:H/CR:ND/IR:ND/AR:M
   AV:L/AC:L/Au:M/C:N/I:P/A:C/E:U/RL:W/CDP:L/TD:H/AR:M
   (5.0, 4.0, 4.6)
   ('Medium', 'Medium', 'Medium')

   CVSS:3.0/S:C/C:H/I:H/A:N/AV:P/AC:H/PR:H/UI:R/E:H/RL:O/RC:R/CR:H/IR:X/AR:X/MAC:H/MPR:X/MUI:X/MC:L/MA:X
   CVSS:3.0/AV:P/AC:H/PR:H/UI:R/S:C/C:H/I:H/A:N/E:H/RL:O/RC:R/CR:H/MAC:H/MC:L
   (6.5, 6.0, 5.3)
   ('Medium', 'Medium', 'Medium')

   CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:N
   CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:N
   (9.9,)
   ('Critical',)

Pairwise priority matrix
~~~~~~~~~~~~~~~~~~~~~~~~

``cvss.priority`` compares environmental scores for the same alerts across approved deployment
contexts.  A safe edge requires dominance in every context; a context-local tie is preserved as
part of the witness, and a direction reversal makes the pair incomparable.  Vectors with different
CVSS versions are never compared numerically.

The input is a small JSON matrix (or the equivalent Python mapping):

.. code-block:: json

    {
      "contexts": {
        "prod": {
          "auth-api": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/CR:H/MC:H",
          "billing-worker": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/CR:M/MC:H"
        },
        "staging": {
          "auth-api": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/CR:M/MC:H",
          "billing-worker": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/CR:H/MC:H"
        }
      }
    }

.. code-block:: python

    from cvss.priority import pairwise_priority

    result = pairwise_priority("examples/priority_matrix.json")
    print(result.render_markdown())
    print(result.to_json())

The result contains:

* ``partial_order.edges`` and ``partial_order.covering_edges`` -- strict, all-context precedence.
* ``partial_order.ties`` -- pairs with equal scores in every context.
* ``partial_order.reversals`` -- pairs where different contexts prefer different alerts.
* ``partial_order.version_incomparable`` -- pairs containing different CVSS versions.
* ``majority.edges`` and ``majority.cycles`` -- a diagnostic majority view.  Cycles are reported
  with their winning/losing contexts and are deliberately not promoted to the safe partial order.

Pairs do not need identical vectors.  The per-context witness records which environmental metrics
are shared and which differ.  The included ``examples/priority_matrix.json`` demonstrates a stable
edge, an all-context tie, direction reversals, a CVSS 4.0/3.1 version conflict, and an
``auth-api -> billing-worker -> edge-gateway -> auth-api`` majority cycle.  A generated report is
available in ``examples/priority_report.md``.

The command-line entry point writes Markdown by default and full JSON with ``--json``:

::

    $ cvss_priority examples/priority_matrix.json
    $ python -m cvss.priority examples/priority_matrix.json --json

Interactive calculator
~~~~~~~~~~~~~~~~~~~~~~

For interactive calculator run the following:

::

    $ cvss_calculator

For help on the calculator options run:

::

    $ cvss_calculator --help

Testing
-------

For extensive testing, the test vectors were generated using official
JavaScript generators and `cvsslib <https://github.com/ctxis/cvsslib>`_.

To run all tests using all supported versions of Python 2 and Python 3 installed:

::

    $ tox
    $ tox -e py311   # Run tests using a specific version of Python
