Sign-off Policy Approval
========================

.. module:: pycose.policy

The standard :class:`~pycose.messages.signer.CoseSignature.verify_signature`
call answers whether one COSE signature is cryptographically valid.  Archive and
algorithm-transition workflows often need a second question: whether the
present signatures match an explicit receiver trust table and whether the
required policy families are covered by independent responsible parties.

``evaluate_signoff`` is an optional receiver-side layer.  It still verifies
every signature through the existing pycose verification path, then checks:

- the signer KID has an explicit approval entry;
- the COSE algorithm is in that signer's approved algorithm list;
- each required policy family has at least one valid, approved signer;
- coverage is attributed to explicit responsible parties rather than only to
  distinct KIDs or key pairs;
- cross-family independence has enough distinct responsible parties.

The original single-signature API and ``Sign1Message`` verification remain
unchanged.

Example: two valid signatures, one responsible person
-----------------------------------------------------

The following package uses two different algorithm families, ES256 and
EdDSA.  Both signatures verify, but both test keys are assigned to the same
on-call responsible party.  With two required policy families, the default
cross-family independence rule requires two distinct responsible parties.

.. code-block:: python

    from pycose.algorithms import EdDSA, Es256
    from pycose.headers import Algorithm, KID
    from pycose.keys.ec2 import EC2Key
    from pycose.keys.okp import OKPKey
    from pycose.messages.signmessage import SignMessage
    from pycose.messages.signer import CoseSignature
    from pycose.policy import ApprovalTable, SignerApproval, evaluate_signoff

    payload = b"archive algorithm-switch package"

    ecdsa_key = EC2Key.generate_key(crv="P_256", optional_params={"ALG": Es256})
    ecdsa_key.kid = b"ecdsa-duty-key"

    eddsa_key = OKPKey.generate_key(crv="ED25519", optional_params={"ALG": EdDSA})
    eddsa_key.kid = b"eddsa-duty-key"

    message = SignMessage(
        phdr={},
        payload=payload,
        signers=[
            CoseSignature(phdr={Algorithm: Es256, KID: ecdsa_key.kid}, key=ecdsa_key),
            CoseSignature(phdr={Algorithm: EdDSA, KID: eddsa_key.kid}, key=eddsa_key),
        ],
    )
    received = SignMessage.decode(message.encode())

    table = ApprovalTable(
        [
            SignerApproval(
                kid=ecdsa_key.kid,
                algorithms=["ES256"],
                families=["algorithm-switch/ecdsa"],
                responsible_party="oncall-zhao",
                key=ecdsa_key,
            ),
            SignerApproval(
                kid=eddsa_key.kid,
                algorithms=["EDDSA"],
                families=["algorithm-switch/eddsa"],
                responsible_party="oncall-zhao",
                key=eddsa_key,
            ),
        ],
        required_families=["algorithm-switch/ecdsa", "algorithm-switch/eddsa"],
    )

    report = evaluate_signoff(received, table)

    assert [signer.signature_valid for signer in report.signers] == [True, True]
    assert all(signer.approved for signer in report.signers)
    assert report.accepted is False
    assert report.responsible_parties == ["oncall-zhao"]
    assert report.required_distinct_parties == 2
    assert "independent_witness_missing" in report.reason_codes

    print(report.explain_zh())

The report explains the apparent contradiction: cryptographic validity proves
that each signature was made by the key named in its COSE header, while the
approval table attributes both keys to the same responsible party.  Different
KIDs and different algorithm families do not create independent witnesses.
Replacing only the second approval's ``responsible_party`` with a different
archive witness makes the same two already-valid signatures satisfy the policy;
the signatures do not need to be recomputed.

For a one-family policy or a legacy ``Sign1Message``, the default requirement
is one distinct responsible party and the existing direct
``verify_signature()`` call continues to work.

API Reference
-------------

.. autofunction:: evaluate_signoff

.. autofunction:: verify_signoff_policy

.. autoclass:: ApprovalTable
    :members:

.. autoclass:: SignerApproval
    :members:

.. autoclass:: SignoffReport
    :members:

.. autoclass:: SignerReport
    :members:

.. autoclass:: FamilyCoverage
    :members:

.. autoclass:: PolicyIssue
    :members:
