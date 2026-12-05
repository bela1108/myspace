"""
Use :class:`signxml.XMLSigner` and :class:`signxml.XMLVerifier` to sign and verify XML Signatures, respectively.
See `SignXML documentation <#synopsis>`_ for examples.
"""

from .algorithms import CanonicalizationMethod, DigestAlgorithm, SignatureConstructionMethod, SignatureMethod
from .composite_contract import (
    CompositeContract,
    CompositeContractBuilder,
    CompositeContractSegment,
    SegmentReleaseFailure,
    SegmentReleasePolicy,
    build_composite_contract,
    composite_contract_segment,
)
from .exceptions import InvalidCertificate, InvalidDigest, InvalidInput, InvalidSignature
from .external import ExternalSigningKey, SigningRequest
from .processor import XMLSignatureProcessor
from .signer import SignatureReference, XMLSigner
from .util import namespaces
from .verifier import SignatureConfiguration, VerifyResult, XMLVerifier

methods = SignatureConstructionMethod
