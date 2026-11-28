"""
Separation of cryptographic verification facts from versioned signature policy evaluation.

The XML Signature verification performed by :class:`signxml.XMLVerifier` establishes a policy-neutral fact: the
signature is cryptographically valid, the digest matches, and a specific key was used. Whether an organization accepts
that signature for a given contract is a separate decision that changes over time as contract terms ("policies") are
renewed. This module keeps the two concerns apart:

* :class:`VerificationFacts` captures the immutable, policy-neutral result of a verification. The same facts can be
  shared when the same local signature is re-checked under any number of policies.
* :class:`SignaturePolicy` is a versioned set of :class:`PolicyConstraint` rules. Evaluating facts under a policy
  produces a :class:`PolicyEvaluationResult` describing the disposition and, when re-signing is required, exactly
  which constraint forced it. Each evaluation references the contract identifier and policy version against which it
  was made.
"""

from __future__ import annotations

import hashlib
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, ClassVar, Iterable

from lxml import etree

from ..algorithms import DigestAlgorithm, SignatureMethod
from ..exceptions import InvalidInput
from ..util import namespaces

if TYPE_CHECKING:
    from ..verifier import VerifyResult


def _canonicalize(element: etree._Element) -> bytes:
    return etree.tostring(element, method="c14n")


def _format_algorithm_names(algorithms: Iterable[DigestAlgorithm | SignatureMethod]) -> str:
    return ", ".join(sorted(algorithm.name for algorithm in algorithms))


@dataclass(frozen=True)
class VerificationFacts:
    """
    Immutable, policy-neutral facts established by verifying an XML Signature.

    A ``VerificationFacts`` object is built from the :class:`signxml.VerifyResult` returned by
    :meth:`signxml.XMLVerifier.verify`. It contains no policy decision: the same object can be shared and evaluated
    repeatedly under different :class:`SignaturePolicy` versions without re-running cryptographic verification. The
    ``facts_id`` is a deterministic digest of the canonicalized ``ds:Signature`` element, so two verifications of
    the same local signature produce the same identifier and therefore the same shared facts.
    """

    facts_id: str
    "Stable identifier of the underlying signature (SHA-256 of its canonicalized ds:Signature element)"

    signature_method: SignatureMethod
    "The signature algorithm used by the signature"

    digest_algorithms: tuple[DigestAlgorithm, ...]
    "The digest algorithm used by each signed reference, in reference order"

    reference_count: int
    "The number of ds:Reference elements carried by the signature"

    signature_key: bytes
    "The cryptographic key that verified the signature, in PEM form for asymmetric keys or raw bytes for HMAC keys"

    signed_data: tuple[bytes, ...]
    "The binary data that was signed, one entry per reference, in reference order"

    signature_c14n: bytes
    "The canonicalized ds:Signature element, retained for auditing and re-verification"

    @classmethod
    def from_verify_result(cls, verify_result: VerifyResult | list[VerifyResult]) -> VerificationFacts:
        """
        Build shared verification facts from one or more :class:`signxml.VerifyResult` objects returned by
        :meth:`signxml.XMLVerifier.verify`. The result is independent of any policy and can be evaluated under any
        number of :class:`SignaturePolicy` versions.
        """
        results = verify_result if isinstance(verify_result, list) else [verify_result]
        if len(results) == 0:
            raise InvalidInput("Cannot build verification facts from an empty verification result")

        signature_node = results[0].signature_xml
        signature_c14n = _canonicalize(signature_node)
        facts_id = hashlib.sha256(signature_c14n).hexdigest()

        signature_method_node = signature_node.find("ds:SignedInfo/ds:SignatureMethod", namespaces=namespaces)
        if signature_method_node is None or signature_method_node.get("Algorithm") is None:
            raise InvalidInput("Expected to find a ds:SignatureMethod element in the verified signature")
        signature_method = SignatureMethod(signature_method_node.get("Algorithm"))

        digest_method_nodes = signature_node.findall(
            "ds:SignedInfo/ds:Reference/ds:DigestMethod", namespaces=namespaces
        )
        digest_algorithms = tuple(
            DigestAlgorithm(node.get("Algorithm"))
            for node in digest_method_nodes
            if node.get("Algorithm") is not None
        )

        return cls(
            facts_id=facts_id,
            signature_method=signature_method,
            digest_algorithms=digest_algorithms,
            reference_count=len(results),
            signature_key=results[0].signature_key,
            signed_data=tuple(result.signed_data for result in results),
            signature_c14n=signature_c14n,
        )


@dataclass(frozen=True)
class ConstraintFinding:
    """
    A single policy constraint that the verification facts did not satisfy.
    """

    constraint: str
    "The name of the constraint that produced this finding"

    detail: str
    "A human-readable explanation of why the constraint was not satisfied"

    requires_resign: bool = True
    "Whether satisfying the constraint requires the signer to re-sign (True for all built-in constraints)"


@dataclass(frozen=True)
class PolicyConstraint(ABC):
    """
    Abstract base class for a policy constraint. A constraint inspects policy-neutral :class:`VerificationFacts` and
    returns a :class:`ConstraintFinding` describing the violation, or ``None`` when the facts satisfy the
    constraint. Implement :meth:`evaluate` in a subclass to define custom contract rules.
    """

    name: str = "policy constraint"

    @abstractmethod
    def evaluate(self, facts: VerificationFacts) -> ConstraintFinding | None:
        """Evaluate the constraint against the given facts and return a finding or None."""


@dataclass(frozen=True)
class AllowedSignatureMethods(PolicyConstraint):
    """
    Require the signature to use one of an allow-listed set of :class:`signxml.SignatureMethod` algorithms.
    """

    allowed_methods: frozenset[SignatureMethod]
    "The signature algorithms accepted by this contract version"

    name: ClassVar[str] = "Allowed signature methods"

    def evaluate(self, facts: VerificationFacts) -> ConstraintFinding | None:
        if facts.signature_method not in self.allowed_methods:
            return ConstraintFinding(
                constraint=self.name,
                detail=(
                    f"Signature method {facts.signature_method.name} is not permitted under this contract version; "
                    f"allowed methods: {_format_algorithm_names(self.allowed_methods)}"
                ),
            )
        return None


@dataclass(frozen=True)
class AllowedDigestAlgorithms(PolicyConstraint):
    """
    Require every signed reference to use one of an allow-listed set of :class:`signxml.DigestAlgorithm` algorithms.
    """

    allowed_algorithms: frozenset[DigestAlgorithm]
    "The digest algorithms accepted by this contract version"

    name: ClassVar[str] = "Allowed digest algorithms"

    def evaluate(self, facts: VerificationFacts) -> ConstraintFinding | None:
        for digest_algorithm in facts.digest_algorithms:
            if digest_algorithm not in self.allowed_algorithms:
                return ConstraintFinding(
                    constraint=self.name,
                    detail=(
                        f"Digest algorithm {digest_algorithm.name} is not permitted under this contract version; "
                        f"allowed algorithms: {_format_algorithm_names(self.allowed_algorithms)}"
                    ),
                )
        return None


@dataclass(frozen=True)
class MinimumReferenceCount(PolicyConstraint):
    """
    Require the signature to carry at least a minimum number of signed ``ds:Reference`` elements.
    """

    minimum: int
    "The minimum number of signed references accepted by this contract version"

    name: ClassVar[str] = "Minimum reference count"

    def evaluate(self, facts: VerificationFacts) -> ConstraintFinding | None:
        if facts.reference_count < self.minimum:
            return ConstraintFinding(
                constraint=self.name,
                detail=(
                    f"Signature carries {facts.reference_count} reference(s), but this contract version requires at "
                    f"least {self.minimum}"
                ),
            )
        return None


class Disposition(Enum):
    """
    The disposition decided by a policy evaluation.
    """

    ACCEPT = "accept"
    "The facts satisfy every constraint of the policy version"

    REQUIRE_RESIGN = "require_resign"
    "At least one constraint failed; the signer must re-sign to comply"


@dataclass(frozen=True)
class PolicyEvaluationResult:
    """
    The outcome of evaluating shared :class:`VerificationFacts` under one specific :class:`SignaturePolicy` version.

    The result is stored separately from the verification facts: it only references the shared facts by
    ``facts_id`` and records the contract identifier and policy version that produced the disposition. Two
    evaluations of the same facts under different policy versions therefore share the same cryptographic evidence
    while citing different contract versions.
    """

    facts_id: str
    "Identifier of the shared VerificationFacts on which this evaluation is based"

    contract_id: str
    "The identifier of the contract whose policy was evaluated"

    policy_version: str
    "The contract policy version against which the facts were evaluated"

    disposition: Disposition
    "The disposition decided under this policy version"

    findings: tuple[ConstraintFinding, ...]
    "The constraints that were not satisfied (empty when the signature is accepted)"

    @property
    def requires_resign(self) -> bool:
        "Whether this policy version requires the signer to re-sign."
        return self.disposition is Disposition.REQUIRE_RESIGN

    @property
    def resign_reasons(self) -> tuple[str, ...]:
        "Human-readable explanations of each constraint that forces re-signing."
        return tuple(finding.detail for finding in self.findings if finding.requires_resign)


@dataclass(frozen=True)
class SignaturePolicy:
    """
    A versioned contract policy: an ordered set of :class:`PolicyConstraint` rules identified by a contract
    identifier and a policy version. Register each generation of contract terms as a separate ``SignaturePolicy``
    under the same ``contract_id`` so historical signatures can be re-checked against the actual version in force
    at the time.
    """

    contract_id: str
    "The identifier of the contract governed by this policy"

    version: str
    "The version of the contract policy (for example v1 or v2)"

    constraints: tuple[PolicyConstraint, ...]
    "The constraints applied to verification facts under this contract version"

    description: str = ""
    "An optional human-readable description of the contract version"

    def evaluate(self, facts: VerificationFacts) -> PolicyEvaluationResult:
        """
        Evaluate the given shared verification facts under this policy version. The cryptographic facts are not
        modified; the returned :class:`PolicyEvaluationResult` references them by ``facts_id`` and cites this
        policy's contract identifier and version.
        """
        findings = tuple(
            finding
            for finding in (constraint.evaluate(facts) for constraint in self.constraints)
            if finding is not None
        )
        disposition = Disposition.REQUIRE_RESIGN if findings else Disposition.ACCEPT
        return PolicyEvaluationResult(
            facts_id=facts.facts_id,
            contract_id=self.contract_id,
            policy_version=self.version,
            disposition=disposition,
            findings=findings,
        )


@dataclass
class PolicyRegistry:
    """
    A registry of versioned :class:`SignaturePolicy` objects, keyed by ``(contract_id, version)``. Use it to look
    up the actual contract version to apply when re-checking a historical signature, and to enumerate the available
    versions of a contract.
    """

    _policies: dict[tuple[str, str], SignaturePolicy] = field(default_factory=dict)

    def register(self, policy: SignaturePolicy) -> None:
        "Add a contract policy version to the registry."
        self._policies[(policy.contract_id, policy.version)] = policy

    def get(self, contract_id: str, version: str) -> SignaturePolicy:
        "Return the policy registered for the given contract identifier and version."
        try:
            return self._policies[(contract_id, version)]
        except KeyError:
            raise KeyError(
                f"No policy registered for contract {contract_id!r} version {version!r}; "
                f"available versions: {list(self.versions(contract_id))}"
            ) from None

    def versions(self, contract_id: str) -> tuple[str, ...]:
        "Return the registered policy versions for a contract, in registration order."
        return tuple(version for (identifier, version) in self._policies if identifier == contract_id)

    def evaluate(self, facts: VerificationFacts, *, contract_id: str, version: str) -> PolicyEvaluationResult:
        """
        Look up the selected contract policy version and evaluate the shared facts under it. This is the entry point
        for re-checking a historical signature against the actual version of the contract that applies to it.
        """
        return self.get(contract_id, version).evaluate(facts)
