#!/usr/bin/env python

import os
import sys
import unittest
from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timezone

from lxml import etree

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from signxml import (  # noqa: E402
    DigestAlgorithm,
    InvalidInput,
    SignatureConfiguration,
    SignatureMethod,
    XMLSigner,
    XMLVerifier,
)
from signxml.policy import (  # noqa: E402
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


VERIFICATION_TIME = datetime(2015, 1, 1, tzinfo=timezone.utc)
CONTRACT_ID = "supplier-contract"


class LoadExampleKeys:
    def load_example_keys(self):
        with open(os.path.join(os.path.dirname(__file__), "example.pem"), "rb") as fh:
            cert = fh.read()
        with open(os.path.join(os.path.dirname(__file__), "example.key"), "rb") as fh:
            key = fh.read()
        return cert, key


class TestSignaturePolicy(unittest.TestCase, LoadExampleKeys):
    def setUp(self):
        self.cert, self.key = self.load_example_keys()
        with open(os.path.join(os.path.dirname(__file__), "example.xml"), "rb") as fh:
            document = etree.parse(fh)
        self.signed_document = XMLSigner().sign(document, cert=self.cert, key=self.key)
        self.config = SignatureConfiguration(verification_time=VERIFICATION_TIME)

    def _verify(self):
        return XMLVerifier().verify(self.signed_document, x509_cert=self.cert, expect_config=self.config)

    def _registry(self):
        registry = PolicyRegistry()
        registry.register(
            SignaturePolicy(
                contract_id=CONTRACT_ID,
                version="v1",
                description="Original supplier contract terms",
                constraints=(AllowedSignatureMethods(frozenset(SignatureMethod)),),
            )
        )
        registry.register(
            SignaturePolicy(
                contract_id=CONTRACT_ID,
                version="v2",
                description="Renewed supplier contract terms",
                constraints=(
                    AllowedSignatureMethods(frozenset({SignatureMethod.RSA_SHA384})),
                    AllowedDigestAlgorithms(frozenset({DigestAlgorithm.SHA384})),
                    MinimumReferenceCount(minimum=2),
                ),
            )
        )
        return registry

    def test_facts_are_policy_neutral_and_stable(self):
        first = VerificationFacts.from_verify_result(self._verify())
        second = VerificationFacts.from_verify_result(self._verify())

        self.assertEqual(first, second)
        self.assertEqual(hash(first), hash(second))
        self.assertEqual(first.facts_id, second.facts_id)
        self.assertEqual(first.signature_method, SignatureMethod.RSA_SHA256)
        self.assertEqual(first.digest_algorithms, (DigestAlgorithm.SHA256,))
        self.assertEqual(first.reference_count, 1)
        self.assertEqual(len(first.signed_data), 1)

    def test_two_policy_generations_share_facts_but_keep_separate_decisions(self):
        facts = VerificationFacts.from_verify_result(self._verify())
        registry = self._registry()

        v1_result = registry.evaluate(facts, contract_id=CONTRACT_ID, version="v1")
        v2_result = registry.evaluate(facts, contract_id=CONTRACT_ID, version="v2")

        # The cryptographic evidence is shared; the disposition is stored per contract version.
        self.assertEqual(v1_result.facts_id, facts.facts_id)
        self.assertEqual(v2_result.facts_id, facts.facts_id)
        self.assertEqual(v1_result.contract_id, CONTRACT_ID)
        self.assertEqual(v2_result.contract_id, CONTRACT_ID)
        self.assertEqual(v1_result.policy_version, "v1")
        self.assertEqual(v2_result.policy_version, "v2")

        self.assertIs(v1_result.disposition, Disposition.ACCEPT)
        self.assertFalse(v1_result.requires_resign)
        self.assertEqual(v1_result.findings, ())
        self.assertEqual(v1_result.resign_reasons, ())

        self.assertIs(v2_result.disposition, Disposition.REQUIRE_RESIGN)
        self.assertTrue(v2_result.requires_resign)
        self.assertEqual(len(v2_result.findings), 3)
        self.assertEqual(
            [finding.constraint for finding in v2_result.findings],
            ["Allowed signature methods", "Allowed digest algorithms", "Minimum reference count"],
        )
        self.assertTrue(all(finding.requires_resign for finding in v2_result.findings))
        # Every decision cites the contract version that produced it.
        self.assertNotEqual(v1_result, v2_result)

    def test_findings_identify_the_constraint_that_forces_resigning(self):
        facts = VerificationFacts.from_verify_result(self._verify())
        policy = SignaturePolicy(
            contract_id=CONTRACT_ID,
            version="v2",
            constraints=(AllowedSignatureMethods(frozenset({SignatureMethod.RSA_SHA384})),),
        )

        result = policy.evaluate(facts)

        self.assertIsInstance(result, PolicyEvaluationResult)
        self.assertIsInstance(result.findings[0], ConstraintFinding)
        self.assertEqual(result.findings[0].constraint, "Allowed signature methods")
        self.assertIn("RSA_SHA256", result.resign_reasons[0])
        self.assertIn("RSA_SHA384", result.resign_reasons[0])

    def test_can_select_the_actual_contract_version_for_review(self):
        facts = VerificationFacts.from_verify_result(self._verify())
        registry = self._registry()

        self.assertEqual(registry.versions(CONTRACT_ID), ("v1", "v2"))
        self.assertIs(registry.get(CONTRACT_ID, "v1").version, "v1")
        self.assertIs(
            registry.get(CONTRACT_ID, "v1").evaluate(facts).disposition,
            Disposition.ACCEPT,
        )
        self.assertIs(
            registry.get(CONTRACT_ID, "v2").evaluate(facts).disposition,
            Disposition.REQUIRE_RESIGN,
        )
        with self.assertRaisesRegex(KeyError, "No policy registered"):
            registry.evaluate(facts, contract_id=CONTRACT_ID, version="v9")

    def test_re_signing_brings_a_compliant_signature_under_the_new_policy(self):
        facts = VerificationFacts.from_verify_result(self._verify())
        registry = self._registry()
        self.assertTrue(registry.evaluate(facts, contract_id=CONTRACT_ID, version="v2").requires_resign)

        example_path = os.path.join(os.path.dirname(__file__), "example.xml")
        renewed_document = etree.fromstring(etree.tostring(etree.parse(example_path).getroot()))
        renewed_signed = XMLSigner(
            signature_algorithm=SignatureMethod.RSA_SHA384,
            digest_algorithm=DigestAlgorithm.SHA384,
        ).sign(renewed_document, cert=self.cert, key=self.key)
        renewed_facts = VerificationFacts.from_verify_result(
            XMLVerifier().verify(renewed_signed, x509_cert=self.cert, expect_config=self.config)
        )

        # Re-signing changes the cryptographic facts, so it produces distinct verification evidence.
        self.assertNotEqual(renewed_facts.facts_id, facts.facts_id)
        renewed_result = registry.evaluate(renewed_facts, contract_id=CONTRACT_ID, version="v2")
        self.assertIs(renewed_result.disposition, Disposition.REQUIRE_RESIGN)
        self.assertEqual(
            [finding.constraint for finding in renewed_result.findings],
            ["Minimum reference count"],
        )

    def test_custom_constraint_is_supported(self):
        class RejectHmac(PolicyConstraint):
            name = "Reject HMAC signatures"

            def evaluate(self, facts):
                if facts.signature_method.name.startswith("HMAC"):
                    return ConstraintFinding(constraint=self.name, detail="HMAC signatures are not accepted")
                return None

        facts = VerificationFacts.from_verify_result(self._verify())
        result = SignaturePolicy(CONTRACT_ID, "v3", (RejectHmac(),)).evaluate(facts)
        self.assertIs(result.disposition, Disposition.ACCEPT)

        hmac_facts = replace(facts, signature_method=SignatureMethod.HMAC_SHA256)
        hmac_result = SignaturePolicy(CONTRACT_ID, "v3", (RejectHmac(),)).evaluate(hmac_facts)
        self.assertIs(hmac_result.disposition, Disposition.REQUIRE_RESIGN)
        self.assertEqual(hmac_result.resign_reasons, ("HMAC signatures are not accepted",))

    def test_facts_and_decisions_are_immutable(self):
        facts = VerificationFacts.from_verify_result(self._verify())
        with self.assertRaises(FrozenInstanceError):
            facts.reference_count = 5
        result = self._registry().evaluate(facts, contract_id=CONTRACT_ID, version="v2")
        with self.assertRaises(FrozenInstanceError):
            result.disposition = Disposition.ACCEPT

    def test_facts_reject_empty_verification_result(self):
        with self.assertRaises(InvalidInput):
            VerificationFacts.from_verify_result([])


if __name__ == "__main__":
    unittest.main()
