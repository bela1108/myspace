Offline COSE Approval Responsibility Verification
================================================

The ``pycose.approval`` sub-package adds an **offline responsibility audit**
layer on top of the existing pycose COSE signature verification.  It targets
the countersigning workflow where two signing teams co-sign a COSE approval
package, a rollback/resend replaces the payload, and some signatures keep
pointing at the replaced payload or at duplicate role grants.

The central guarantee is:

    A signature that passes cryptographic verification is not necessarily a
    valid approval for the *current* revision.

Three independent gates are evaluated for every signature:

1. **Cryptographic validity** - ``SignMessage`` / ``CoseSignature``
   ``verify_signature()`` from pycose against the exact Sig_Structure bytes.
2. **Revision binding** - the signed payload digest must equal the current
   revision digest; otherwise the signature is only verifiable against an
   archived predecessor (a superseded 件 / old document).
3. **Role authority** - the KID resolves through the versioned roster to an
   active, unambiguous grant for the team/role slot required by the current
   approval policy.  Duplicate active grants for one slot fail closed.

Only a signature passing all three gates is counted toward the current
approval.

Verdict codes
-------------

.. list-table::
   :header-rows: 1

   * - Code
     - Meaning
     - Counts for current approval?
   * - ``counted_current_approval``
     - Crypto-valid over the current payload with a unique current role grant.
     - Yes
   * - ``payload_superseded``
     - Verifies only against an archived older revision (often with an old
       receipt / 旧件回单).
     - No
   * - ``duplicate_role_conflict``
     - Crypto-valid over the current payload but several active credentials
       hold the same role slot; attribution is ambiguous (fail-closed).
     - No
   * - ``grant_inactive``
     - The matching grant is revoked/superseded or outside the revision scope.
     - No
   * - ``role_not_granted`` / ``unknown_identity``
     - The key verifies but the roster grants no required role.
     - No
   * - ``crypto_invalid`` / ``crypto_error`` / ``unknown_key``
     - Verification failed, the structure cannot be processed, or the KID is
       not in the offline keyring.
     - No

Modules
-------

* ``pycose.approval.canonical`` - deterministic JSON encoding and SHA-256
  content identifiers.
* ``pycose.approval.model`` - report/finding/slot/decision dataclasses and
  verdict enums.
* ``pycose.approval.keyring`` - offline trust anchors (public COSE keys only
  for verification).
* ``pycose.approval.roster`` - identities, versioned ``RoleGrant`` records,
  ``RoleSlot`` / ``ApprovalPolicy`` and duplicate-role resolution.
* ``pycose.approval.ledger`` - append-only, hash-chained ``HashChainLedger``
  with JSONL persistence and tamper detection (the historical account / 历史账).
* ``pycose.approval.receipts`` - custodian-signed COSE_Sign1 old-document
  receipts (旧件回单) and their verification.
* ``pycose.approval.cosebridge`` - thin wrappers around pycose construction,
  decoding and safe verification.
* ``pycose.approval.auditor`` - ``OfflineAuditor`` producing an
  ``AuditReport``.
* ``pycose.approval.report`` - Chinese Markdown report rendering.
* ``pycose.approval.scenario`` - reproducible synthetic two-team case.

Run the synthetic case
---------------------

The scenario generates all signing material in-process (ES256 P-256 keys),
builds the COSE packages, roster snapshots, receipts and ledger, runs both
the incident and the corrected audits, and writes a full evidence bundle:

.. code-block:: bash

    python -m pycose.approval --out audit_demo --check

The command exits non-zero if the expected classifications do not hold.  The
bundle contains ``audit_report_incident.md`` / ``audit_report_final.md``,
JSON reports, the hash-chained ``ledger.jsonl``, COSE packages, payloads,
receipts, roster snapshots and the public keyring.

The built-in story
-----------------

1. Revision 1 of ``APPR-COSE-2026-001`` is countersigned by team ``alpha``
   (``team-alpha-lead``) and team ``beta`` (``team-beta-old``); the package is
   archived and each signature receives a custodian-signed receipt.
2. A rollback/resend replaces the payload with revision 2 (different digest).
   The re-sent COSE_Sign envelope contains:

   - a fresh ``alpha`` signature over revision 2 with the unique active
     ``G-ALPHA-1`` grant -> **counted**;
   - the grafted ``beta-old`` signature block from revision 1 -> pycose
     verification against revision 2 returns ``False``, while the archived
     revision-1 package and the verified receipt prove the historical
     responsibility -> ``payload_superseded``;
   - a fresh ``beta-dup`` signature over revision 2 -> pycose verification
     succeeds, but roster ``r3`` has two active grants for the beta slot
     (``G-BETA-1`` and ``G-BETA-DUP``) -> ``duplicate_role_conflict`` and the
     signature is **not** counted.

The incident decision is therefore ``approved = False`` (one of two slots
satisfied).  After the roster correction (``G-BETA-DUP`` superseded by
``G-BETA-1``, roster ``r4``) the designated beta approver
``team-beta-primary`` signs revision 2; the final audit approves with both
slots satisfied, and the ledger retains every event including the rollback,
receipts, duplicate-role interception and correction.

Programmatic use
----------------

.. code-block:: python

    from pycose.approval import (
        ApprovalPolicy, AuditInput, HashChainLedger, Keyring,
        OfflineAuditor, Roster, RoleSlot,
    )

    policy = ApprovalPolicy(
        package_id="APPR-001", revision=2, roster_version="r4",
        slots=[RoleSlot("alpha", "countersign_approver"),
               RoleSlot("beta", "countersign_approver")],
        duplicate_policy="fail_closed",
        expected_payload_digest="sha256:...",
    )
    report = OfflineAuditor(AuditInput(
        policy=policy,
        current_package_cbor=package_cbor,
        keyring=keyring,          # public COSE keys keyed by KID
        roster=roster,            # versioned grants
        ledger=ledger,            # hash-chained historical account
        archives=[...],           # archived revision COSE packages
        receipts=[...],           # old-document receipts
    )).audit()

    print(report.decision.approved)
    for finding in report.findings:
        print(finding.kid_hex, finding.verdict, finding.counts_toward_current)

Testing
-------

The full scenario and its failure modes (ledger tampering, receipt forgery,
corrupted signatures, wrong keys, duplicate roles, CLI end-to-end) are covered
by ``tests/test_approval_audit.py``:

.. code-block:: bash

    pytest tests/test_approval_audit.py

All verification is offline and deterministic apart from synthetic key
generation; the COSE signatures themselves use pycose's deterministic ES256
signing path.
