"""
Versioned signature policies: separate cryptographic verification facts from policy-driven disposition decisions.

XML Signature verification (see :class:`signxml.XMLVerifier`) answers a single question: is the signature
cryptographically valid, what data was signed, and which key validated it? That result is policy-neutral and does not
change when an organization renews its contracts. Whether the signature is accepted, or whether the signer must
re-sign, is a separate decision governed by the version of the contract (the "policy") that applies to the signature.

This subpackage keeps those two artifacts separate:

* Build :class:`VerificationFacts` once from a :class:`signxml.VerifyResult`. The facts are immutable and identified
  by a stable :attr:`~VerificationFacts.facts_id`, so the same local signature yields the same facts every time.
* Define each generation of contract terms as a versioned :class:`SignaturePolicy` made of
  :class:`PolicyConstraint` rules, and register them in a :class:`PolicyRegistry`.
* Evaluate the shared facts under any policy version. Each :class:`PolicyEvaluationResult` is stored separately,
  references the facts by :attr:`~PolicyEvaluationResult.facts_id`, cites the contract identifier and policy version,
  and reports which constraint forces re-signing when the signature is rejected.

Example:

.. code-block:: python

    from signxml import XMLVerifier, SignatureMethod, DigestAlgorithm
    from signxml.policy import (
        AllowedDigestAlgorithms,
        AllowedSignatureMethods,
        PolicyRegistry,
        SignaturePolicy,
        VerificationFacts,
    )

    verify_result = XMLVerifier().verify(signed_document, x509_cert=certificate)
    facts = VerificationFacts.from_verify_result(verify_result)

    registry = PolicyRegistry()
    registry.register(SignaturePolicy(
        contract_id="supplier-contract",
        version="v1",
        constraints=(AllowedSignatureMethods(frozenset(SignatureMethod)),),
    ))
    registry.register(SignaturePolicy(
        contract_id="supplier-contract",
        version="v2",
        constraints=(
            AllowedSignatureMethods(frozenset({SignatureMethod.RSA_SHA384})),
            AllowedDigestAlgorithms(frozenset({DigestAlgorithm.SHA384})),
        ),
    ))

    v1_decision = registry.evaluate(facts, contract_id="supplier-contract", version="v1")
    v2_decision = registry.evaluate(facts, contract_id="supplier-contract", version="v2")
    assert v1_decision.facts_id == v2_decision.facts_id == facts.facts_id
    if v2_decision.requires_resign:
        print(v2_decision.resign_reasons)
"""

from ._evaluation import (
    AllowedDigestAlgorithms,
    AllowedSignatureMethods,
    ConstraintFinding,
    Disposition,
    MinimumReferenceCount,
    PolicyConstraint,
    PolicyEvaluationResult,
    PolicyRegistry,
    SignaturePolicy,
    VerificationFacts,
)
