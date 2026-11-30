.. # Licensed under the Apache License, Version 2.0 (the "License");
   # you may not use this file except in compliance with the License.
   # You may obtain a copy of the License at
   #
   #     http://www.apache.org/licenses/LICENSE-2.0
   #
   # Unless required by applicable law or agreed to in writing, software
   # distributed under the License is distributed on an "AS IS" BASIS,
   # WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   # See the License for the specific language governing permissions and
   # limitations under the License.
   #
   # SPDX-License-Identifier: Apache-2.0

Redacted BOMs and public license witnesses
===========================================

``cyclonedx.contrib.redacted_bom`` builds a disclosure-safe BOM for an external
reviewer while retaining the license facts needed to review high-risk license
combinations.  It is a contrib extension, not part of the CycloneDX
specification.

The feature is intended for a concrete split of responsibilities:

* the auditor holds the original BOM and a secret redaction salt;
* the reviewer receives a redacted CycloneDX BOM and a JSON public witness;
* both parties can recompute structural license conclusions from the witness;
* neither the component names, versions, PURLs, hashes, nor the salt are in the
  public artifact.

Public and private data
-----------------------

.. list-table::
   :header-rows: 1

   * - Public in the witness
     - Private to the auditor
   * - approved group ids and group Merkle roots
     - the salt and the group membership lists
   * - keyed identity commitments and subjects
     - component names, versions, PURLs, hashes, descriptions
   * - license expressions, license states, unknown terms
     - which hidden identity produced a given license fact
   * - dependency connections between subjects
     - the original ``bom-ref`` values and dependency metadata
   * - computed assertions and digests
     - the opening of each identity commitment

Construction
------------

For a component in approved group ``g`` the builder computes::

    identityCommitment = HMAC-SHA256(salt, "identity|g" || canonical(identity))
    subject            = "urn:cdx:redacted:" + SHA-256("subject" || identityCommitment)

The identity material includes the original ``bom-ref``, name, version, PURL,
component group, type, and hashes.  The salt is never serialized.  Only a
one-way ``keyId`` fingerprint is published so the auditor can select the key.

Each approved group publishes a deterministic Merkle root over the sorted
identity commitments of its members.  Every node carries an inclusion proof,
and every assertion carries copies of the relevant group root, group
commitment, subject commitment, and inclusion proof.  Consequently a reviewer
can verify that an assertion is bound to an approved group without learning the
other identities in that group.

License facts and connections
-----------------------------

The witness keeps, rather than summarizes away:

* every component's license expression strings, including ``AND``, ``OR`` and
  ``WITH`` structure;
* the effective obligation class used by the policy (permissive, weak
  copyleft, strong copyleft, network copyleft, unknown);
* every dependency edge between published components;
* explicit unknown and ``NOASSERTION`` terms, and components with no license;
* the rule and severity of every connection-level review finding.

The redacted BOM copies license identifiers, expressions, and acknowledgement
state, but drops license ``bom-ref`` values, attached text, URLs, and license
properties.  Those fields are not needed to recompute the structural result.

The license summary is intentionally weaker than the connection graph.  Two
BOMs can have exactly the same expression counts and obligation counts while
having different connections.  The ``licenseSummaryDigest`` is then equal, but
``topologyDigest``, the findings, and ``conclusionDigest`` differ.  This is the
property exercised by ``tests/test_contrib/test_redacted_bom.py``.

The default ``LicenseRiskPolicy`` is a structural review heuristic, not a
legal compatibility decision.  It flags, for example, an edge joining a strong
copyleft component to a differently licensed component, and an edge touching an
unknown license.  Organizations can supply a pinned policy and compare
``policyDigest`` in the witness.

Usage
-----

.. code-block:: python

    from datetime import datetime, timezone
    from cyclonedx.contrib.redacted_bom import RedactionPolicy, redact_bom

    policy = RedactionPolicy.from_members({
        'backend': ('component-ref-a', 'component-ref-b'),
        'frontend': ('component-ref-c',),
    }, salt=load_audit_secret())

    bundle = redact_bom(source_bom, policy, issued_at=datetime.now(timezone.utc))
    recipient_payload = bundle.to_json(indent=2)
    # The private ledger stays on the auditor side.
    private_ledger = bundle.ledger

The recipient can verify structural integrity with:

.. code-block:: python

    from cyclonedx.contrib.redacted_bom import verify_public_witness

    report = verify_public_witness(
        witness,
        expected_policy=pinned_policy,
        expected_witness_digest=pinned_witness_digest,
    )
    report.raise_for_errors()

``verify_public_witness`` rechecks Merkle roots and proofs, subject derivation,
license profiles, edge findings, unknown-item coverage, the license summary,
the group manifest, the conclusion list, and every digest.  ``groupManifestDigest``
covers the approved group ids, roots, commitments, and member counts, so it can
be pinned separately from the full witness.  A SHA-256 digest detects corruption;
it does not by itself prove who issued the witness.  The reviewer should pin
``witnessDigest`` or the ``policyDigest`` over an authenticated channel.

When the reviewer receives both artifacts, ``verify_redacted_bom(bom, witness)``
additionally checks that component subjects, approved groups, license
expressions, identity commitments, license states, and dependency edges in the
redacted BOM match the witness.

Limitations
-----------

Redaction is not anonymity.  A unique license combination, a group of size one,
or an unusual dependency shape can still fingerprint a component.  Salt reuse
also makes subjects linkable across disclosures.  Use a fresh high-entropy salt
per disclosure when cross-document linkability is not desired.

License expression text is treated as approved for disclosure.  If a
``LicenseRef-...`` identifier itself embeds a confidential name, replace it in a
pre-redaction pass before building the witness.  Services, vulnerabilities, and
other non-component material are not copied into the redacted BOM; edges that
touch a service are counted in ``scope.elidedEdges``.

The public witness deliberately proves statements about *published* components.
With the default ``strict=True`` every component, including the metadata root,
must be assigned to an approved group; otherwise building fails closed.  With
``strict=False`` the witness covers the approved-only subgraph and records
elided node and edge counts in ``scope``.
