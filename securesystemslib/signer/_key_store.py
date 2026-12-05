"""Capability-aware public key references and stores.

The key store keeps *public* key references separate from private signing
handles.  A reference is safe to export to a low-privilege audit process; a
privileged process can resolve the reference and separately verify its source.
The store also routes signing through one or more signers for the same public
identifier, falling back to the next signer after a transient failure.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable, Mapping
from io import BytesIO
from typing import Any

from securesystemslib import exceptions
from securesystemslib.signer._key import Key
from securesystemslib.signer._signature import Signature
from securesystemslib.signer._signer import Signer, SignerCapability
from securesystemslib.storage import StorageBackendInterface, StorageCapability

KeyLoader = Callable[[str, bytes], Key]


class KeyReference:
    """A public, serializable reference to a key held by a key source.

    ``reference`` is an opaque public locator (for example a filename in a
    public key directory) and must not contain private handles or key material.
    Private key URIs are managed separately by the signing layer.
    """

    def __init__(
        self,
        keyid: str,
        source: str,
        reference: str,
        version: int = 1,
    ):
        if not all(
            isinstance(value, str) and value for value in (keyid, source, reference)
        ):
            raise ValueError("Key reference fields must be non-empty strings")
        if not isinstance(version, int) or version < 1:
            raise ValueError("Key reference version must be a positive integer")

        self.keyid = keyid
        self.source = source
        self.reference = reference
        self.version = version

    def __eq__(self, other: Any) -> bool:
        if not isinstance(other, KeyReference):
            return False
        return (
            self.keyid == other.keyid
            and self.source == other.source
            and self.reference == other.reference
            and self.version == other.version
        )

    def __hash__(self) -> int:
        return hash((self.keyid, self.source, self.reference, self.version))

    def to_dict(self) -> dict[str, Any]:
        """Return the public reference representation.

        The returned mapping contains no private key material and is suitable
        for an audit process with only public export permissions.
        """
        return {
            "keyid": self.keyid,
            "source": self.source,
            "reference": self.reference,
            "version": self.version,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> KeyReference:
        """Create a reference from a current or legacy serialization."""
        keyid = data.get("keyid")
        source = data.get("source", data.get("backend"))
        reference = data.get("reference", data.get("handle", data.get("path")))
        version = data.get("version", 1)

        if not isinstance(keyid, str):
            raise ValueError("Invalid key reference keyid")
        if not isinstance(source, str):
            raise ValueError("Invalid key reference source")
        if not isinstance(reference, str):
            raise ValueError("Invalid key reference locator")
        if not isinstance(version, int):
            raise ValueError("Invalid key reference version")

        return cls(keyid, source, reference, version)


class KeyIndex:
    """A versioned collection of public key references.

    Multiple references for one ``keyid`` are retained.  This makes it possible
    to describe the same public key as stored by several backends without
    silently collapsing them during export or import.
    """

    VERSION = 2

    def __init__(self, references: Iterable[KeyReference] | None = None):
        self._references: dict[str, list[KeyReference]] = {}
        if references is not None:
            self.extend(references)

    def add(self, reference: KeyReference) -> None:
        references = self._references.setdefault(reference.keyid, [])
        if reference not in references:
            references.append(reference)

    def extend(self, references: Iterable[KeyReference]) -> None:
        for reference in references:
            self.add(reference)

    def for_keyid(self, keyid: str) -> list[KeyReference]:
        """Return all references registered for ``keyid``."""
        return list(self._references.get(keyid, ()))

    def items(self) -> Iterable[tuple[str, list[KeyReference]]]:
        """Iterate over ``keyid`` and its references."""
        for keyid, references in self._references.items():
            yield keyid, list(references)

    @property
    def version(self) -> int:
        return self.VERSION

    def to_dict(self) -> dict[str, Any]:
        """Return a public-only, versioned serialization."""
        return {
            "version": self.VERSION,
            "keys": {
                keyid: [reference.to_dict() for reference in references]
                for keyid, references in self._references.items()
            },
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> KeyIndex:
        """Load a version 1 or version 2 index and upgrade it in memory."""
        version = data.get("version", 1)
        if not isinstance(version, int) or version < 1:
            raise ValueError("Invalid key index version")
        if version > cls.VERSION:
            raise ValueError(f"Unsupported key index version {version}")

        keys = data.get("keys", {})
        index = cls()

        if version == 1 and isinstance(keys, list):
            # Version 1 stored a flat list with the older backend/handle names.
            for entry in keys:
                index.add(KeyReference.from_dict(entry))
            return index

        if isinstance(keys, Mapping):
            for keyid, entries in keys.items():
                if not isinstance(keyid, str):
                    raise ValueError("Invalid key index keyid")
                if not isinstance(entries, list):
                    raise ValueError("Invalid key index entry list")
                for entry in entries:
                    if not isinstance(entry, Mapping):
                        raise ValueError("Invalid key index entry")
                    entry_data = dict(entry)
                    entry_data.setdefault("keyid", keyid)
                    reference = KeyReference.from_dict(entry_data)
                    if reference.keyid != keyid:
                        raise ValueError("Key reference keyid does not match index")
                    index.add(reference)
            return index

        raise ValueError("Invalid key index format")


class KeyStore:
    """Manage public key references, storage backends and signers.

    The store deliberately keeps two independent views of a key:

    * the public index, which can be exported or persisted by a low-privilege
      caller and contains only key identifiers and opaque references, and
    * the signer/backend bindings, which are only used by privileged callers to
      resolve key material or create signatures.

    Capabilities are checked before entering a backend or signer.  Resolution
    and signing try every suitable source for a key identifier, which allows
    the same public key to be available through multiple backends and permits
    fallback after a transient failure.
    """

    def __init__(self, index: KeyIndex | None = None):
        self.index = index if index is not None else KeyIndex()
        self._backends: dict[str, StorageBackendInterface] = {}
        self._loaders: dict[str, KeyLoader] = {}
        self._signers: dict[str, list[tuple[str, Signer]]] = {}
        self._public_keys: dict[tuple[str, str], Key] = {}

    def add_backend(
        self,
        source: str,
        backend: StorageBackendInterface,
        *,
        loader: KeyLoader | None = None,
    ) -> None:
        """Register a storage backend under a public source name."""
        if not isinstance(source, str) or not source:
            raise ValueError("Key source name must be a non-empty string")
        if source in self._backends:
            raise ValueError(f"Key source '{source}' is already registered")

        self._backends[source] = backend
        if loader is not None:
            self._loaders[source] = loader

    def register_public_key(
        self,
        key: Key,
        source: str,
        reference: str,
        version: int = 1,
    ) -> KeyReference:
        """Register an in-memory public key and add its public reference."""
        key_reference = KeyReference(key.keyid, source, reference, version)
        self._public_keys[(source, reference)] = key
        self.index.add(key_reference)
        return key_reference

    def register_signer(
        self,
        signer: Signer,
        source: str,
        *,
        keyid: str | None = None,
        reference: str | None = None,
        version: int = 1,
    ) -> str:
        """Register a signer for a public identifier.

        ``keyid`` must be supplied for sign-only implementations that cannot
        expose a public key.  Registering the same ``keyid`` with several
        sources is supported; signing tries them in registration order.
        """
        if not signer.supports(SignerCapability.SIGN):
            raise exceptions.CapabilityError(
                f"Signer for source '{source}' does not support signing"
            )

        if keyid is None:
            keyid = signer.keyid
        if not isinstance(keyid, str) or not keyid:
            raise ValueError("Signing key identifier must be a non-empty string")

        if signer.supports(SignerCapability.PUBLIC_KEY):
            public_key = signer.public_key
            if public_key is not None and public_key.keyid != keyid:
                raise ValueError(
                    f"Signer keyid does not match public key for source '{source}'"
                )

        self._signers.setdefault(keyid, []).append((source, signer))

        if reference is not None:
            self.index.add(KeyReference(keyid, source, reference, version))

        return keyid

    def export_index(self) -> KeyIndex:
        """Return a copy of the public-only key index."""
        return KeyIndex.from_dict(self.index.to_dict())

    def public_identifiers(self) -> dict[str, list[dict[str, Any]]]:
        """Return public identifiers and references safe for an auditor."""
        return {
            keyid: [reference.to_dict() for reference in references]
            for keyid, references in self.export_index().items()
        }

    def verify_source(
        self,
        reference: KeyReference,
        trusted_sources: Iterable[str],
    ) -> None:
        """Verify that a privileged caller trusts the reference's origin.

        This check is intentionally separate from :meth:`export_index` and
        :meth:`resolve`: a public-only index may be stored and inspected by a
        low-privilege process without making any provenance claim.  A
        privileged process explicitly supplies the set of trusted sources and
        may additionally use a backend's ``verify_reference`` hook for source
        attestation.
        """
        trusted = set(trusted_sources)
        if reference.source not in trusted:
            raise exceptions.KeySourceError(
                f"Key {reference.keyid} does not come from a trusted source"
            )

        backend = self._backends.get(reference.source)
        if backend is None:
            raise exceptions.KeySourceError(
                f"Key {reference.keyid} source '{reference.source}' is not configured"
            )

        verifier = getattr(backend, "verify_reference", None)
        if callable(verifier):
            verified = True
            try:
                verifier(reference.reference)
            except Exception:
                verified = False

            if not verified:
                raise exceptions.KeySourceError(
                    f"Key {reference.keyid} source '{reference.source}' "
                    "could not be verified"
                )

    def resolve(
        self,
        keyid: str,
        *,
        source: str | None = None,
        trusted_sources: Iterable[str] | None = None,
    ) -> Key:
        """Resolve a public key from the first usable reference.

        Only public key data is returned.  Temporary failures are retried using
        the next reference for the same key identifier, and all backend errors
        are replaced with a sanitized :class:`KeyUnavailableError`.
        """
        references = self.index.for_keyid(keyid)
        if source is not None:
            references = [ref for ref in references if ref.source == source]

        if not references:
            raise exceptions.KeyUnavailableError(f"No public key reference for {keyid}")

        for reference in references:
            if trusted_sources is not None:
                self.verify_source(reference, trusted_sources)

            key: Key | None
            try:
                key = self._load_reference(reference)
            except Exception:
                # Do not chain the original exception: it can contain backend
                # paths or key material and must not appear in audit reports.
                key = None

            if key is None or key.keyid != keyid:
                continue
            return key

        raise exceptions.KeyUnavailableError(
            f"Unable to resolve public key {keyid} from its sources"
        )

    def sign(self, keyid: str, payload: bytes) -> Signature:
        """Sign with the first signer whose transient failure does not occur."""
        signers = self._signers.get(keyid, [])
        if not signers:
            raise exceptions.KeyUnavailableError(f"No signer configured for {keyid}")

        permanent_failure = False
        for source, signer in signers:
            if not signer.supports(SignerCapability.SIGN):
                continue

            try:
                signature = signer.sign(payload)
            except (exceptions.TransientError, exceptions.StorageError, OSError):
                continue
            except Exception:
                permanent_failure = True
                break

            if signature.keyid != keyid:
                raise exceptions.KeyStoreError(
                    f"Signer for source '{source}' returned a different key"
                )
            return signature

        if permanent_failure:
            raise exceptions.KeyStoreError(f"Unable to sign with key {keyid}")
        raise exceptions.KeyUnavailableError(f"Unable to sign with key {keyid}")

    def verify(
        self,
        keyid: str,
        signature: Signature,
        data: bytes,
        *,
        keys: Mapping[str, Key] | Iterable[Key] | None = None,
    ) -> Key:
        """Verify a signature, optionally using a provided offline key set.

        A public-only index is sufficient for this method when ``keys`` is
        supplied by a subsequent offline verification step.  Without ``keys``
        the store resolves public material through its registered sources.
        """
        if keys is None:
            candidates: list[Key] = [self.resolve(keyid)]
        elif isinstance(keys, Mapping):
            candidates = [key for kid, key in keys.items() if kid == keyid]
        else:
            candidates = [key for key in keys if key.keyid == keyid]

        if not candidates:
            raise exceptions.KeyUnavailableError(f"No public key available for {keyid}")

        for key in candidates:
            try:
                key.verify_signature(signature, data)
                return key
            except exceptions.UnverifiedSignatureError:
                continue

        raise exceptions.VerificationError(
            f"Accepted signatures do not match key {keyid}"
        )

    def save_index(
        self,
        source: str,
        reference: str,
    ) -> None:
        """Persist the public key index through a writable backend."""
        backend = self._require_backend(source, StorageCapability.WRITE)
        payload = json.dumps(self.export_index().to_dict()).encode("utf-8")
        saved = True
        try:
            backend.put(BytesIO(payload), reference)
        except Exception:
            saved = False

        if not saved:
            raise exceptions.KeyStoreError(
                f"Unable to save key index to source '{source}'"
            )

    def load_index(self, source: str, reference: str) -> KeyIndex:
        """Load a public key index through a readable backend."""
        backend = self._require_backend(source, StorageCapability.READ)
        index: KeyIndex | None = None
        try:
            with backend.get(reference) as file_object:
                data = json.loads(file_object.read())
            index = KeyIndex.from_dict(data)
        except Exception:
            index = None

        if index is None:
            raise exceptions.KeyStoreError(
                f"Unable to load key index from source '{source}'"
            )
        return index

    def _require_backend(
        self,
        source: str,
        capability: StorageCapability,
    ) -> StorageBackendInterface:
        backend = self._backends.get(source)
        if backend is None:
            raise exceptions.KeySourceError(f"Key source '{source}' is not configured")
        if not backend.supports(capability):
            raise exceptions.CapabilityError(
                f"Key source '{source}' does not support {capability.name.lower()}"
            )
        return backend

    def _load_reference(self, reference: KeyReference) -> Key:
        direct_key = self._public_keys.get((reference.source, reference.reference))
        if direct_key is not None:
            return direct_key

        backend = self._require_backend(reference.source, StorageCapability.READ)
        with backend.get(reference.reference) as file_object:
            key_data = file_object.read()

        loader = self._loaders.get(reference.source)
        if loader is not None:
            return loader(reference.keyid, key_data)

        return self._key_from_json(reference.keyid, key_data)

    @staticmethod
    def _key_from_json(keyid: str, key_data: bytes) -> Key:
        """Load the default public key JSON format."""
        data = json.loads(key_data)
        if not isinstance(data, Mapping):
            raise ValueError("Public key document must be a mapping")

        document = dict(data)
        document_keyid = document.pop("keyid", keyid)
        if document_keyid != keyid:
            raise ValueError("Public key document keyid does not match reference")

        return Key.from_dict(keyid, document)
