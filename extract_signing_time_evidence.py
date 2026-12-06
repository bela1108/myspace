"""Extract citable signing-time evidence from XAdES-signed XML handover attachments.

Separates three kinds of time sources for each sample:
  1. signer-claimed time (xades:SigningTime, a signed property);
  2. independent time (xades:SignatureTimeStamp TSA genTime; external receipt records);
  3. certificate validity windows (signing cert and TSA cert).

All times are normalized to UTC. Run with the repo venv:
    .venv/bin/python extract_signing_time_evidence.py
"""

import hashlib
import os
from base64 import b64decode

from lxml import etree

from cryptography import x509
from cryptography.hazmat.primitives.serialization import pkcs7

from signxml.algorithms import DigestAlgorithm, SignatureMethod
from signxml.xades import XAdESSignatureConfiguration, XAdESVerifier, XAdESVerifyResult

DS = "http://www.w3.org/2000/09/xmldsig#"
XADES = "http://uri.etsi.org/01903/v1.3.2#"
NS = {"ds": DS, "xades": XADES}
TST_INFO_OID = bytes.fromhex("2a864886f70d0109100104")  # id-ct-TSTInfo (RFC 3161)

REPO = os.path.dirname(os.path.abspath(__file__))
SAMPLES = [
    os.path.join(REPO, "test", "xades", "xades-extended-t.xml"),
    os.path.join(REPO, "test", "xades", "document.signed.bes.ptcc.xml"),
]


def _read_tlv(buf, pos):
    tag = buf[pos]
    pos += 1
    length = buf[pos]
    pos += 1
    if length & 0x80:
        nbytes = length & 0x7F
        length = int.from_bytes(buf[pos : pos + nbytes], "big")
        pos += nbytes
    return tag, length, pos


def _children(buf):
    pos, out = 0, []
    while pos < len(buf):
        tag, length, hstart = _read_tlv(buf, pos)
        out.append((tag, buf[hstart : hstart + length]))
        pos = hstart + length
    return out


def _parse_tst_info(token):
    """Minimal RFC 3161 TSTInfo parse: messageImprint digest and genTime."""
    offset = token.find(TST_INFO_OID)
    if offset < 0:
        return None
    _, _, pos = _read_tlv(token, offset + len(TST_INFO_OID))  # [0]
    _, _, pos = _read_tlv(token, pos)  # OCTET STRING wrapping TSTInfo
    _, seq_len, seq_start = _read_tlv(token, pos)
    tst_fields = _children(token[seq_start : seq_start + seq_len])
    info = {}
    for tag, value in tst_fields:
        if tag == 0x30 and "message_imprint" not in info:
            for inner_tag, inner_value in _children(value):
                if inner_tag == 0x04:
                    info["message_imprint"] = inner_value
        elif tag == 0x18:  # GeneralizedTime
            info["gen_time"] = value.decode()
    return info


def analyze(path):
    print("=" * 78)
    print("SAMPLE:", os.path.basename(path))
    doc = etree.parse(path)

    cert_text = doc.find(f".//{{{DS}}}X509Certificate").text
    cert = x509.load_der_x509_certificate(b64decode("".join(cert_text.split())))

    # Certs are expired today; verify at the midpoint of the signing cert
    # validity window, matching the repo interop-test convention.
    midpoint = cert.not_valid_before_utc + (cert.not_valid_after_utc - cert.not_valid_before_utc) / 2
    config = XAdESSignatureConfiguration(
        signature_methods=list(SignatureMethod),
        digest_algorithms=list(DigestAlgorithm),
        verification_time=midpoint,
    )
    results = XAdESVerifier().verify(doc, x509_cert=cert_text, expect_references=2, expect_config=config)
    print(f"[1] basic validation: PASS ({len(results)} verify result(s))")
    print(f"    SignedProperties covered by signature: {any(isinstance(r, XAdESVerifyResult) for r in results)}")

    print(f"[2] signing cert subject: {cert.subject.rfc4514_string()}")
    print(f"    issuer: {cert.issuer.rfc4514_string()}")
    print(f"    validity (UTC): {cert.not_valid_before_utc.isoformat()} .. {cert.not_valid_after_utc.isoformat()}")

    signing_time = doc.find(".//xades:SigningTime", NS)
    if signing_time is not None:
        print(f"[3] SigningTime (signer-claimed, signed property): {signing_time.text}")
    else:
        print("[3] SigningTime: ABSENT (no signer-claimed time among signed properties)")

    ets = doc.find(".//xades:SignatureTimeStamp/xades:EncapsulatedTimeStamp", NS)
    if ets is None:
        print("[4] SignatureTimeStamp: ABSENT (no independent TSA attestation)")
        return

    token = b64decode("".join(ets.text.split()))
    info = _parse_tst_info(token)
    print(f"[4] SignatureTimeStamp present; TSTInfo genTime (UTC): {info['gen_time']}")
    print(f"    messageImprint: {info['message_imprint'].hex()}")

    ts_el = doc.find(".//xades:SignatureTimeStamp", NS)
    c14n_alg = ts_el.find(f"{{{DS}}}CanonicalizationMethod").get("Algorithm")
    sig_value = doc.find(f".//{{{DS}}}SignatureValue")
    digest = hashlib.sha256(etree.tostring(sig_value, method="c14n", exclusive=True)).digest()
    print(f"    exc-c14n ({c14n_alg}) SHA-256 of ds:SignatureValue: {digest.hex()}")
    print(f"    imprint binds this signature: {digest == info['message_imprint']}")

    for token_cert in pkcs7.load_der_pkcs7_certificates(token):
        print(f"    token cert subject: {token_cert.subject.rfc4514_string()}")
        print(
            f"      validity (UTC): {token_cert.not_valid_before_utc.isoformat()}"
            f" .. {token_cert.not_valid_after_utc.isoformat()}"
        )


if __name__ == "__main__":
    for sample in SAMPLES:
        analyze(sample)
