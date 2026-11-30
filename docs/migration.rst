Migration audit
===============

When one historical CPE catalogue entry is split into two model entries, an
asset inventory cannot be reconciled by comparing totals alone.  A device can
be accepted by both new entries, a device can be accepted by neither, and a
double claim plus a lost device can leave the total unchanged.  The
:mod:`cpe.audit` module produces a deterministic, replayable report for this
case.

The primary relation is set intersection, not guidance matching.  For a
catalogue entry ``M`` and an asset ``A`` the asset is accepted by ``M`` when
their WFN sets are not disjoint.  This is deliberately different from
``CPESet2_3.name_match``, which asks whether a guidance rule applies to a
known platform (the orientation used by the existing examples).


Command line
------------

.. code-block:: bash

    python -m cpe.audit examples/migration_facts.json --pretty

The command writes JSON to stdout and exits with status ``0`` when the audit
passes, ``2`` when a blocking finding exists, and ``1`` for invalid input.
Use ``--output report.json`` to keep the report and ``--allow-unknown`` when
unknown models should be review items rather than blockers.

The facts file has three required members:

.. code-block:: json

    {
      "old": "cpe:/h:acme:edge_router",
      "new": {
        "A": "cpe:/h:acme:edge_router:er-1000",
        "B": "cpe:/h:acme:edge_router:er-2000"
      },
      "assets": [
        {"id": "dev-1", "cpe": "cpe:/h:acme:edge_router:er-1000"},
        {"id": "dev-2", "cpe": "cpe:/h:acme:edge_router"},
        {"id": "dev-3", "cpe": "cpe:/h:acme:edge_router:er-3000"},
        {"id": "dev-4", "cpe": "cpe:/h:other:switch:1"}
      ]
    }

An asset may instead provide ``part``, ``vendor``, ``product`` and
``version`` (or ``model``) facts without a CPE string.  ``device_type`` is an
alias for ``part``.  ``expected_owner`` or a top-level ``expected`` mapping
can pin the intended ownership and enables explicit swap detection.


Classification
--------------

Each asset receives a ``status`` plus independent boolean flags.  The flags
are important because an unknown model can also be accepted by both entries.

======================  =====================================================
Status                  Meaning
======================  =====================================================
``owned``               Applicable to the old entry and exactly one new entry.
``double_claimed``      Applicable to the old entry and both new entries.
``lost``                Applicable to the old entry and neither new entry.
``unknown_model``       A core identity or discriminating attribute is ``ANY``
                        (or the discriminating value is unknown/``NA``), so
                        ownership cannot be decided from the facts.
``out_of_scope``        Concrete facts are disjoint from the old entry and no
                        new entry accepts the device.  This is not a lost item.
``gained``              Disjoint from the old entry but accepted by a new one.
======================  =====================================================

``ANY`` is never treated as out of scope.  A device with
``product=ANY`` or an unknown model remains in scope and is reported as
indeterminate.  A concrete device with a different vendor/product/part is out
of scope, even if its model is unknown.  This is the distinction between
"we do not know the model" and "this device was never purchased".


Counts and swaps
----------------

The report exposes several count views because they answer different
questions:

* ``counts.old`` -- assets accepted by the old entry.
* ``counts.by_model`` -- per-new-entry matched and owned counts.
* ``counts.new`` / ``counts.new_naive`` -- sum of per-entry matches (a double
  claim counts twice, which is the risk exposure).
* ``counts.new_unique`` -- assets accepted by at least one new entry.
* ``counts.new_owned`` -- assets with exactly one definite owner.

``reconciliation.equal_count_views`` lists which of these views happen to
equal the old total.  If any equal view has a different asset-id set,
``count_preserving_substitution`` is raised.  This catches the classic
net-zero error where one device is double-claimed and another is lost.

When ``expected_owner`` (or ``old_owner``) is supplied, the audit also follows
the expected-owner graph and reports ``ownership_swap`` cycles.  A pair of
assets that exchange owners therefore blocks even when every per-model count
is unchanged.


Python API
----------

.. code-block:: python

    from cpe import audit_migration

    report = audit_migration(old, {"A": model_a, "B": model_b}, assets)
    assert report["counts"]["double_claimed"] == 0

The accepted call shapes include ``(old, [a, b], assets)``,
``(old, a, b, assets)``, a single facts dictionary, and keyword forms.  The
result is a dictionary subclass with ``counts``, ``assets``, ``findings``,
``blockers``, ``ok`` and ``to_json()`` accessors.

Every report embeds its normalized facts and two SHA-256 digests.  Replay it
with:

.. code-block:: bash

    python -m cpe.audit --replay report.json

or :func:`cpe.audit.replay_audit`.  Replay recomputes the audit and reports
whether the facts digest, ledger digest and counts still match.
