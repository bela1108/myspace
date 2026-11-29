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

Interactive calculator
~~~~~~~~~~~~~~~~~~~~~~

For interactive calculator run the following:

::

    $ cvss_calculator

For help on the calculator options run:

::

    $ cvss_calculator --help

Offline compensating-control assessment
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

``evaluate_offline`` answers the question ``does this set of compensating
controls really bring the environment score to the target?`` rather than adding
up the score reduction each control claims on its own.  It applies all selected
environmental rewrites together, re-scores the resulting CVSS 3.1 vector with
the normal :class:`CVSS3` environmental calculation and rounding, and returns
every inclusion-minimal combination which reaches the target.  Each combination
keeps its vector so it can be re-scored when the remediation ticket is reviewed.

.. code-block:: python

    from cvss import Control, CVSS3, evaluate_offline

    base = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"

    # Neither control reaches 8.0 alone (8.4 and 9.4), but both together do (8.0).
    report = evaluate_offline(
        base,
        8.0,
        [
            Control("restrict-vector", {"MAV": "L"}),
            Control("limit-confidentiality", {"MC": "L"}),
        ],
    )
    combination = report.minimal_combinations[0]
    assert combination.control_ids == ("restrict-vector", "limit-confidentiality")
    assert combination.environmental_score == 8.0
    assert CVSS3(combination.vector).scores()[2] == combination.environmental_score

Score reductions are not additive.  In this second example the individual
reductions are 1.4 and 1.7, so ``9.8 - 1.4 - 1.7`` looks like 6.7.  Applying the
controls together gives 7.4, which still misses the 7.0 target, so the report
contains no qualifying combination.

.. code-block:: python

    assert CVSS3(base + "/MAV:L").scores()[2] == 8.4
    assert CVSS3(base + "/MAC:H").scores()[2] == 8.1
    assert CVSS3(base + "/MAV:L/MAC:H").scores()[2] == 7.4

    report = evaluate_offline(
        base,
        7.0,
        [
            Control("restrict-vector", {"MAV": "L"}),
            Control("raise-complexity", {"MAC": "H"}),
        ],
    )
    assert report.minimal_combinations == []

Two controls which rewrite the same environmental metric to different values
cannot be combined.  They are reported separately from the combinations:

.. code-block:: python

    report = evaluate_offline(
        base,
        7.0,
        [Control("a", {"MC": "L"}), Control("b", {"MC": "N"})],
    )
    assert report.conflicts[0].control_ids == ("a", "b")
    assert report.conflicts[0].metrics == {"MC": {"a": "L", "b": "N"}}

Controls may declare ``requires=`` and ``excludes=`` references to other control
ids.  A prerequisite cycle, an unknown reference, a duplicate id, more than
eight controls, or an attempt to rewrite a base or temporal metric raises a
``CVSS3ControlValidationError`` (with more specific subclasses
``CVSS3ControlCycleError``, ``CVSS3ControlReferenceError`` and
``CVSS3ControlMetricError``).

The same assessment is available from the command line.  ``controls.json`` may
contain the list of control mappings directly.

.. code-block:: console

    $ cvss_offline --vector 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' \
        --target 8.0 --controls controls.json --pretty

Testing
-------

For extensive testing, the test vectors were generated using official
JavaScript generators and `cvsslib <https://github.com/ctxis/cvsslib>`_.

To run all tests using all supported versions of Python 2 and Python 3 installed:

::

    $ tox
    $ tox -e py311   # Run tests using a specific version of Python
