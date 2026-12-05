"""
Use :class:`signxml.XMLSigner` and :class:`signxml.XMLVerifier` to sign and verify XML Signatures, respectively.
See `SignXML documentation <#synopsis>`_ for examples.
"""

from .algorithms import CanonicalizationMethod, DigestAlgorithm, SignatureConstructionMethod, SignatureMethod
from .exceptions import InvalidCertificate, InvalidDigest, InvalidInput, InvalidSignature
from .external import ExternalSigningKey, SigningRequest
from .processor import XMLSignatureProcessor
from .signer import SignatureReference, XMLSigner
from .util import namespaces
from .verifier import SignatureConfiguration, VerifyResult, XMLVerifier
from .purpose import (
    CertificatePurpose,
    LegacyChainApproval,
    LoadedCertificate,
    PurposeAdjudicator,
    PurposeDecision,
    PurposeRule,
    build_evidence_record,
    extract_signing_certificate,
    load_certificate,
    load_certificate_chain,
    render_evidence_markdown,
    verify_signature,
    write_evidence,
)

methods = SignatureConstructionMethod
