"""
Delivery proofs for signed COSE messages.

A :class:`SignatureProof` bundles the three pieces of information a packaging
team needs in order to compare two signed artifacts:

1. the description of the signature algorithm (algorithm name and COSE
   algorithm identifier);
2. the type of key that holds the signature (key type, curve or RSA modulus);
3. the verification result obtained against the data that was actually signed.

The verification is always performed on the existing signature of an already
signed message.  Proof generation never re-signs the payload and never changes
the return values of the legacy
:meth:`~pycose.messages.signcommon.SignCommon.compute_signature`,
:meth:`~pycose.messages.signcommon.SignCommon.verify_signature` or
:meth:`~pycose.messages.sign1message.Sign1Message.encode` interfaces.

Every result points at the policy clause (the section of RFC 8152) that
describes the algorithm.  When the supported policy changes, updating
:data:`SIGNATURE_POLICY` is enough to attach the new clause to the results.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, TYPE_CHECKING, Type

from pycose.algorithms import (
    CoseAlgorithm,
    EdDSA,
    Es256,
    Es384,
    Es512,
    Ps256,
    Ps384,
    Ps512,
    RsaPkcs1Sha1,
    RsaPkcs1Sha256,
    RsaPkcs1Sha384,
    RsaPkcs1Sha512,
)
from pycose.headers import Algorithm
from pycose.keys.ec2 import EC2Key
from pycose.keys.keytype import KtyEC2, KtyOKP, KtyRSA
from pycose.keys.okp import OKPKey
from pycose.keys.rsa import RSAKey

if TYPE_CHECKING:
    from pycose.keys.cosekey import CoseKey
    from pycose.messages.signcommon import SignCommon


@dataclass(frozen=True)
class SignaturePolicy:
    """Policy entry describing one accepted signature algorithm."""

    algorithm: Type[CoseAlgorithm]
    clause: str
    description: str
    key_types: frozenset

    def as_dict(self) -> Dict[str, Any]:
        return {
            'algorithm': self.algorithm.fullname,
            'identifier': self.algorithm.identifier,
            'description': self.description,
            'clause': self.clause,
            'key_types': sorted(key_type.fullname for key_type in self.key_types),
        }


#: Policy clauses follow RFC 8152 (CBOR Object Signing and Encryption).
#: Section 8 lists the COSE algorithms; the section number of each algorithm
#: table entry is used as the traceable clause of the delivery policy.
SIGNATURE_POLICY: Dict[Type[CoseAlgorithm], SignaturePolicy] = {
    policy.algorithm: policy
    for policy in (
        SignaturePolicy(EdDSA, 'RFC 8152 Section 8.2',
                        'EdDSA signature algorithm', frozenset({KtyOKP})),
        SignaturePolicy(Es256, 'RFC 8152 Section 8.1',
                        'ECDSA w/ SHA-256', frozenset({KtyEC2})),
        SignaturePolicy(Es384, 'RFC 8152 Section 8.1',
                        'ECDSA w/ SHA-384', frozenset({KtyEC2})),
        SignaturePolicy(Es512, 'RFC 8152 Section 8.1',
                        'ECDSA w/ SHA-512', frozenset({KtyEC2})),
        SignaturePolicy(Ps256, 'RFC 8152 Section 8.1',
                        'RSASSA-PSS w/ SHA-256', frozenset({KtyRSA})),
        SignaturePolicy(Ps384, 'RFC 8152 Section 8.1',
                        'RSASSA-PSS w/ SHA-384', frozenset({KtyRSA})),
        SignaturePolicy(Ps512, 'RFC 8152 Section 8.1',
                        'RSASSA-PSS w/ SHA-512', frozenset({KtyRSA})),
        SignaturePolicy(RsaPkcs1Sha1, 'RFC 8152 Section 8.1',
                        'RSASSA-PKCS1-v1_5 using SHA-1', frozenset({KtyRSA})),
        SignaturePolicy(RsaPkcs1Sha256, 'RFC 8152 Section 8.1',
                        'RSASSA-PKCS1-v1_5 using SHA-256', frozenset({KtyRSA})),
        SignaturePolicy(RsaPkcs1Sha384, 'RFC 8152 Section 8.1',
                        'RSASSA-PKCS1-v1_5 using SHA-384', frozenset({KtyRSA})),
        SignaturePolicy(RsaPkcs1Sha512, 'RFC 8152 Section 8.1',
                        'RSASSA-PKCS1-v1_5 using SHA-512', frozenset({KtyRSA})),
    )
}


def list_signature_policies() -> List[Dict[str, Any]]:
    """ Return the accepted signature algorithms as comparable dictionaries. """

    return [policy.as_dict() for policy in SIGNATURE_POLICY.values()]


@dataclass(frozen=True)
class SignatureProof:
    """Comparable delivery proof for a single COSE signature."""

    algorithm: str
    algorithm_id: int
    algorithm_description: str
    key_type: str
    key_description: str
    clause: str
    valid: bool
    signature: bytes
    error: Optional[str] = None
    context: Optional[str] = None
    key_id: bytes = field(default=b'')

    def as_dict(self) -> Dict[str, Any]:
        """ Return the proof as a JSON/CBOR-friendly plain dictionary. """

        result = {
            'algorithm': self.algorithm,
            'algorithm_id': self.algorithm_id,
            'algorithm_description': self.algorithm_description,
            'key_type': self.key_type,
            'key_description': self.key_description,
            'clause': self.clause,
            'valid': self.valid,
            'signature': self.signature,
            'key_id': self.key_id,
        }

        if self.context is not None:
            result['context'] = self.context
        if self.error is not None:
            result['error'] = self.error

        return result


def describe_key(key: 'CoseKey') -> Dict[str, str]:
    """ Return the key type and a human-readable description of a COSE key. """

    if isinstance(key, EC2Key):
        return {
            'key_type': KtyEC2.fullname,
            'key_description': f"EC2 public key on curve {key.crv.fullname}",
        }

    if isinstance(key, OKPKey):
        return {
            'key_type': KtyOKP.fullname,
            'key_description': f"OKP public key on curve {key.crv.fullname}",
        }

    if isinstance(key, RSAKey):
        modulus_bits = len(key.n) * 8
        return {
            'key_type': KtyRSA.fullname,
            'key_description': f"RSA public key with {modulus_bits}-bit modulus",
        }

    return {
        'key_type': type(key).__name__,
        'key_description': f"public key of type {type(key).__name__}",
    }


def build_signature_proof(message: 'SignCommon',
                          detached_payload: Optional[bytes] = None,
                          *args,
                          **kwargs) -> SignatureProof:
    """
    Build a delivery proof for the signature already carried by ``message``.

    The signature is verified against the signature structure built from the
    message data; the payload is never re-signed.

    :param message: A signed COSE message or COSE signature structure.
    :param detached_payload: Payload that is carried outside of the message.
    :returns: A :class:`SignatureProof` describing algorithm, key and result.
    """

    alg = message.get_attr(Algorithm)
    signature = bytes(message.signature)
    if message.key is None:
        key_info = {
            'key_type': 'NONE',
            'key_description': 'No verification key attached to the message',
        }
        key_id = b''
    else:
        key_info = describe_key(message.key)
        key_id = bytes(getattr(message.key, 'kid', b''))
    context = getattr(message, 'context', None)

    policy = SIGNATURE_POLICY.get(alg)
    if policy is None:
        return SignatureProof(
            algorithm=getattr(alg, 'fullname', str(alg)),
            algorithm_id=getattr(alg, 'identifier', -1),
            algorithm_description='Unregistered signature algorithm',
            clause='No policy clause registered',
            valid=False,
            signature=signature,
            error=f"Algorithm {getattr(alg, 'fullname', alg)} is not part of the signature policy",
            context=context,
            key_id=key_id,
            **key_info,
        )

    try:
        valid = message.verify_signature(detached_payload, *args, **kwargs)
        error = None if valid else 'Signature verification failed'
    except Exception as exc:
        valid = False
        error = f'{type(exc).__name__}: {exc}'

    return SignatureProof(
        algorithm=alg.fullname,
        algorithm_id=alg.identifier,
        algorithm_description=policy.description,
        clause=policy.clause,
        valid=valid,
        signature=signature,
        error=error,
        context=context,
        key_id=key_id,
        **key_info,
    )
