"""Offline verification keyring (trust anchors).

The auditor only needs public COSE keys.  Signing keys are produced by the
synthetic material builder and never enter the audit path; the keyring is the
set of credentials the offline responsibility check trusts.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from pycose.keys.ec2 import EC2Key
from pycose.keys.keyops import VerifyOp
from pycose.keys.keyparam import KpAlg, KpKid

from .canonical import kid_hex

DEFAULT_ALG = "ES256"
DEFAULT_CURVE = "P_256"


def public_ec2_key(signing_key: EC2Key, kid: bytes,
                   alg: str = DEFAULT_ALG, curve: str = DEFAULT_CURVE) -> EC2Key:
    """Derive a public-only ES256 COSE key with VERIFY operations."""
    public_key = EC2Key(
        crv=curve,
        x=signing_key.x,
        y=signing_key.y,
        optional_params={KpAlg: alg, KpKid: kid},
    )
    public_key.key_ops = [VerifyOp]
    return public_key


class Keyring:
    """Maps COSE KID values to public verification keys."""

    def __init__(self, keys: Optional[dict[bytes, EC2Key]] = None):
        self._keys: dict[bytes, EC2Key] = dict(keys or {})

    def add(self, kid: bytes, key: EC2Key) -> None:
        if not isinstance(kid, bytes):
            raise TypeError("KID must be bytes")
        self._keys[kid] = key

    def add_signing_key_public(self, signing_key: EC2Key, kid: bytes) -> EC2Key:
        public_key = public_ec2_key(signing_key, kid)
        self.add(kid, public_key)
        return public_key

    def get(self, kid: Optional[bytes]) -> Optional[EC2Key]:
        if kid is None:
            return None
        return self._keys.get(kid)

    def has(self, kid: Optional[bytes]) -> bool:
        return kid is not None and kid in self._keys

    def kids(self) -> list[bytes]:
        return sorted(self._keys.keys(), key=lambda value: value.hex())

    def export_public_material(self) -> list[dict]:
        """Serializable public material for the synthetic evidence bundle."""
        material = []
        for kid in self.kids():
            key = self._keys[kid]
            material.append({
                "kid_hex": kid_hex(kid),
                "kty": "EC2",
                "crv": DEFAULT_CURVE,
                "alg": DEFAULT_ALG,
                "x_hex": key.x.hex(),
                "y_hex": key.y.hex(),
            })
        return material

    def write_json(self, path: Path | str) -> Path:
        import json

        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            json.dumps(self.export_public_material(), indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        return target
