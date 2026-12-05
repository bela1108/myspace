"""Tests for public key references, capability checks and key store fallback."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from collections.abc import Iterator
from contextlib import contextmanager
from io import BytesIO
from typing import BinaryIO

from securesystemslib.exceptions import (
    CapabilityError,
    KeySourceError,
    KeyStoreError,
    KeyUnavailableError,
    StorageError,
    TransientError,
    UnverifiedSignatureError,
)
from securesystemslib.signer import (
    CryptoSigner,
    KeyIndex,
    KeyReference,
    KeyStore,
    Signature,
    Signer,
    SignerCapability,
)
from securesystemslib.storage import (
    ALL_STORAGE_CAPABILITIES,
    StorageBackendInterface,
    StorageCapability,
)


class _MemoryBackend(StorageBackendInterface):
    """Small in-memory storage backend used only by these tests."""

    CAPABILITIES = ALL_STORAGE_CAPABILITIES

    def __init__(self, data: dict[str, bytes] | None = None):
        self.data = dict(data or {})

    @contextmanager
    def get(self, filepath: str) -> Iterator[BinaryIO]:
        if filepath not in self.data:
            raise StorageError(f"secret internal path {filepath}")
        yield BytesIO(self.data[filepath])

    def put(
        self, fileobj: BinaryIO, filepath: str, restrict: bool | None = False
    ) -> None:
        self.data[filepath] = fileobj.read()

    def remove(self, filepath: str) -> None:
        self.data.pop(filepath, None)

    def getsize(self, filepath: str) -> int:
        return len(self.data[filepath])

    def create_folder(self, filepath: str) -> None:
        return None

    def list_folder(self, filepath: str) -> list[str]:
        return [name for name in self.data if name.startswith(filepath)]


class _ReadOnlyBackend(_MemoryBackend):
    CAPABILITIES = (
        StorageCapability.READ | StorageCapability.SIZE | StorageCapability.LIST
    )


class _FailingBackend(_MemoryBackend):
    """Backend whose failures contain data that must never reach a report."""

    @contextmanager
    def get(self, filepath: str) -> Iterator[BinaryIO]:
        raise StorageError(
            "failed remote handle /private/secret/key.pem "
            "-----BEGIN PRIVATE KEY----- leaked"
        )
        yield BytesIO()  # pragma: no cover


class _SignOnlySigner(Signer):
    """Remote stand-in that can only sign and exposes a public identifier."""

    CAPABILITIES = SignerCapability.SIGN

    def __init__(
        self,
        keyid: str,
        delegate: CryptoSigner | None = None,
        *,
        transient_failure: bool = False,
    ):
        self._keyid = keyid
        self._delegate = delegate
        self._transient_failure = transient_failure

    @property
    def keyid(self) -> str:
        return self._keyid

    def sign(self, payload: bytes) -> Signature:
        if self._transient_failure:
            raise TransientError(
                "remote signer unavailable; internal handle /private/secret/signing.key"
            )
        assert self._delegate is not None
        return self._delegate.sign(payload)


class _PermanentFailureSigner(_SignOnlySigner):
    def sign(self, payload: bytes) -> Signature:
        raise ValueError("failed handle /private/secret/permanent.key")


class TestKeyReference(unittest.TestCase):
    """Public key reference serialization."""

    def test_roundtrip(self):
        reference = KeyReference("aa", "public", "keys/aa.pub", 2)
        data = reference.to_dict()

        self.assertEqual(data["keyid"], "aa")
        self.assertEqual(data["source"], "public")
        self.assertNotIn("private", data)
        self.assertEqual(KeyReference.from_dict(data), reference)

    def test_invalid_reference(self):
        with self.assertRaises(ValueError):
            KeyReference("", "public", "keys/aa.pub")
        with self.assertRaises(ValueError):
            KeyReference("aa", "public", "keys/aa.pub", 0)


class TestKeyIndex(unittest.TestCase):
    """Key index version handling and duplicate identifiers."""

    def test_duplicate_public_identifiers_are_retained(self):
        index = KeyIndex(
            [
                KeyReference("aa", "local", "keys/aa.pub"),
                KeyReference("aa", "backup", "keys/aa.pub"),
            ]
        )

        self.assertEqual(len(index.for_keyid("aa")), 2)
        exported = index.to_dict()
        self.assertEqual(exported["version"], KeyIndex.VERSION)
        self.assertEqual(len(exported["keys"]["aa"]), 2)

    def test_version_upgrade(self):
        legacy = {
            "keys": [
                {
                    "keyid": "aa",
                    "backend": "local",
                    "handle": "keys/aa.pub",
                    "version": 1,
                }
            ]
        }
        index = KeyIndex.from_dict(legacy)

        self.assertEqual(index.version, KeyIndex.VERSION)
        reference = index.for_keyid("aa")[0]
        self.assertEqual(reference.source, "local")
        self.assertEqual(reference.reference, "keys/aa.pub")
        self.assertEqual(index.to_dict()["version"], KeyIndex.VERSION)

    def test_future_version_is_rejected(self):
        with self.assertRaises(ValueError):
            KeyIndex.from_dict({"version": KeyIndex.VERSION + 1, "keys": {}})


class TestKeyStore(unittest.TestCase):
    """Capability checks, source verification, fallback and offline use."""

    def setUp(self):
        self.signer = CryptoSigner.generate_ed25519()
        self.public_key = self.signer.public_key
        self.keyid = self.public_key.keyid
        self.store = KeyStore()

    def _public_key_document(self) -> bytes:
        document = self.public_key.to_dict()
        document["keyid"] = self.keyid
        return json.dumps(document).encode("utf-8")

    def test_local_and_sign_only_remote_share_public_identifier(self):
        remote = _SignOnlySigner(self.keyid, self.signer)
        self.store.register_public_key(self.public_key, "local", "keys/aa.pub")
        self.store.register_signer(self.signer, "local", reference="keys/aa.pub")
        self.store.register_signer(
            remote, "remote", keyid=self.keyid, reference="keys/aa.pub"
        )

        identifiers = self.store.public_identifiers()
        self.assertEqual(len(identifiers[self.keyid]), 2)
        exported = json.dumps(identifiers)
        self.assertNotIn("keyval", exported)
        self.assertNotIn("private", exported)

    def test_transient_signer_failure_falls_back(self):
        failed = _SignOnlySigner(self.keyid, transient_failure=True)
        remote = _SignOnlySigner(self.keyid, self.signer)
        self.store.register_signer(failed, "remote-a", keyid=self.keyid)
        self.store.register_signer(remote, "remote-b", keyid=self.keyid)

        payload = b"data"
        signature = self.store.sign(self.keyid, payload)
        self.assertEqual(signature.keyid, self.keyid)
        self.public_key.verify_signature(signature, payload)

    def test_all_transient_signer_failures_are_sanitized(self):
        failed = _SignOnlySigner(self.keyid, transient_failure=True)
        self.store.register_signer(failed, "remote", keyid=self.keyid)

        with self.assertRaises(KeyUnavailableError) as ctx:
            self.store.sign(self.keyid, b"data")

        message = str(ctx.exception)
        self.assertNotIn("/private/secret", message)
        self.assertNotIn("BEGIN PRIVATE KEY", message)
        self.assertIsNone(ctx.exception.__context__)

    def test_permanent_signer_failure_does_not_fall_back(self):
        failed = _PermanentFailureSigner(self.keyid, self.signer)
        fallback = _SignOnlySigner(self.keyid, self.signer)
        self.store.register_signer(failed, "remote-a", keyid=self.keyid)
        self.store.register_signer(fallback, "remote-b", keyid=self.keyid)

        with self.assertRaises(KeyStoreError) as ctx:
            self.store.sign(self.keyid, b"data")

        message = str(ctx.exception)
        self.assertNotIn("/private/secret", message)
        self.assertIsNone(ctx.exception.__context__)

    def test_storage_capability_check_at_boundary(self):
        writable = _MemoryBackend()
        self.store.add_backend("public", writable)
        self.store.register_public_key(self.public_key, "public", "keys/aa.pub")
        self.store.save_index("public", "index.json")

        read_only = _ReadOnlyBackend(writable.data)
        self.store.add_backend("audit", read_only)
        with self.assertRaises(CapabilityError):
            self.store.save_index("audit", "index.json")

    def test_index_roundtrip_and_offline_verify(self):
        backend = _MemoryBackend()
        self.store.add_backend("public", backend)
        self.store.register_public_key(self.public_key, "public", "keys/aa.pub")
        self.store.save_index("public", "index.json")

        loaded = self.store.load_index("public", "index.json")
        self.assertEqual(loaded.version, KeyIndex.VERSION)

        store = KeyStore(loaded)
        payload = b"offline data"
        signature = self.signer.sign(payload)
        verified = store.verify(self.keyid, signature, payload, keys=[self.public_key])
        self.assertEqual(verified.keyid, self.keyid)

    def test_public_only_index_is_still_usable_for_offline_verification(self):
        index = KeyIndex([KeyReference(self.keyid, "offline", "keys/aa.pub")])
        store = KeyStore(index)

        payload = b"public index data"
        signature = self.signer.sign(payload)
        store.verify(self.keyid, signature, payload, keys=[self.public_key])

        with self.assertRaises(UnverifiedSignatureError):
            store.verify(self.keyid, signature, b"other data", keys=[self.public_key])

    def test_resolution_falls_back_after_remote_failure(self):
        backup = _MemoryBackend({"keys/aa.pub": self._public_key_document()})
        self.store.add_backend("remote", _FailingBackend())
        self.store.add_backend("backup", backup)
        self.store.index.add(KeyReference(self.keyid, "remote", "keys/aa.pub"))
        self.store.index.add(KeyReference(self.keyid, "backup", "keys/aa.pub"))

        resolved = self.store.resolve(self.keyid)
        self.assertEqual(resolved, self.public_key)

    def test_same_public_identifier_can_be_filtered_by_source(self):
        other_signer = CryptoSigner.generate_ed25519()
        other_key = other_signer.public_key
        other_key.keyid = self.keyid
        other_document = other_key.to_dict()
        other_document["keyid"] = self.keyid

        self.store.register_public_key(self.public_key, "local", "keys/aa.pub")
        self.store.add_backend(
            "backup",
            _MemoryBackend({"keys/aa.pub": json.dumps(other_document).encode()}),
        )
        self.store.index.add(KeyReference(self.keyid, "backup", "keys/aa.pub"))

        self.assertEqual(self.store.resolve(self.keyid, source="backup"), other_key)

    def test_failed_remote_handle_report_is_sanitized(self):
        self.store.add_backend("remote", _FailingBackend())
        self.store.index.add(KeyReference(self.keyid, "remote", "keys/aa.pub"))

        with self.assertRaises(KeyUnavailableError) as ctx:
            self.store.resolve(self.keyid)

        message = str(ctx.exception)
        self.assertNotIn("/private/secret", message)
        self.assertNotIn("BEGIN PRIVATE KEY", message)
        self.assertIsNone(ctx.exception.__cause__)
        self.assertIsNone(ctx.exception.__context__)

    def test_failed_index_load_report_is_sanitized(self):
        self.store.add_backend("remote", _FailingBackend())

        with self.assertRaises(KeyStoreError) as ctx:
            self.store.load_index("remote", "index.json")

        message = str(ctx.exception)
        self.assertNotIn("/private/secret", message)
        self.assertNotIn("BEGIN PRIVATE KEY", message)
        self.assertIsNone(ctx.exception.__context__)

    def test_source_verification_is_separate(self):
        backend = _MemoryBackend()
        self.store.add_backend("local", backend)
        reference = self.store.register_public_key(
            self.public_key, "local", "keys/aa.pub"
        )

        self.store.verify_source(reference, {"local"})
        with self.assertRaises(KeySourceError):
            self.store.verify_source(reference, {"remote"})

    def test_signer_capability_is_checked(self):
        signer = _SignOnlySigner(self.keyid, self.signer)
        signer.CAPABILITIES = SignerCapability.PUBLIC_KEY

        with self.assertRaises(CapabilityError):
            self.store.register_signer(signer, "remote", keyid=self.keyid)

    def test_private_key_path_is_not_reported(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            os.environ[CryptoSigner.PREFIX_ENV_VAR] = temp_dir
            try:
                with self.assertRaises(FileNotFoundError) as ctx:
                    CryptoSigner.from_priv_key_uri(
                        "file2:private/missing.pem", self.public_key
                    )
            finally:
                del os.environ[CryptoSigner.PREFIX_ENV_VAR]

            message = str(ctx.exception)
            self.assertNotIn(temp_dir, message)
            self.assertNotIn("private/missing.pem", message)
            self.assertIsNone(ctx.exception.__context__)


class TestStorageCapabilities(unittest.TestCase):
    """Storage backends advertise capabilities."""

    def test_capability_queries(self):
        backend = _ReadOnlyBackend()
        self.assertEqual(
            backend.capabilities,
            StorageCapability.READ | StorageCapability.SIZE | StorageCapability.LIST,
        )
        self.assertTrue(backend.supports(StorageCapability.READ))
        self.assertFalse(backend.supports(StorageCapability.WRITE))

        writable = _MemoryBackend()
        for capability in StorageCapability:
            self.assertTrue(writable.supports(capability))


if __name__ == "__main__":
    unittest.main()
