# -*- coding: utf-8 -*-

"""Release responsibility ledger.

Records, for each product release, an immutable observation of the signature
verification together with the public key, the role configuration version and
the release timestamp. Responsibility can then be re-evaluated later either
against the historical role configuration (as of a given date) or against the
latest configuration, yielding different determinations while the underlying
signature observation still refers to the same signed data.
"""

import hashlib
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional

from canonicaljson import encode_canonical_json

from signedjson.key import encode_verify_key_base64
from signedjson.sign import SignatureVerifyException, verify_signed_json
from signedjson.types import VerifyKey

JsonDict = Dict[str, Any]

# Determination outcomes.
DECISION_AUTHORIZED = "authorized"
DECISION_UNOWNED = "unowned"
DECISION_INVALID_SIGNATURE = "invalid_signature"


class ReleaseLedgerError(Exception):
    """The ledger could not fulfil the request."""

    pass


def _parse_instant(value):
    # type: (str) -> datetime
    """Parse an ISO 8601 date or datetime into an aware UTC datetime."""
    instant = datetime.fromisoformat(value)
    if instant.tzinfo is None:
        instant = instant.replace(tzinfo=timezone.utc)
    return instant.astimezone(timezone.utc)


def _format_instant(instant):
    # type: (datetime) -> str
    return instant.astimezone(timezone.utc).isoformat()


def _canonical_digest(json_object):
    # type: (JsonDict) -> str
    """Stable digest of a JSON object, used to link records to the same data."""
    return hashlib.sha256(encode_canonical_json(json_object)).hexdigest()


def release_payload_digest(signed_json):
    # type: (JsonDict) -> str
    """Digest of the protected content of a signed release object.

    This covers exactly the bytes the signatures protect, so two
    determinations sharing this digest provably refer to the same data.
    """
    content = dict(signed_json)
    content.pop("signatures", None)
    content.pop("unsigned", None)
    return _canonical_digest(content)


class RoleConfig(object):
    """A versioned snapshot of which public keys may act in which roles.

    Args:
        version: Identifier of this configuration revision.
        effective_from: ISO 8601 date/datetime from which it applies.
        roles: Mapping of role name to the key IDs authorised for it.
        keys: Mapping of key ID to base64 encoded verify key.
    """

    def __init__(self, version, effective_from, roles, keys):
        # type: (str, str, Dict[str, List[str]], Dict[str, str]) -> None
        self.version = version
        self.effective_from = _format_instant(_parse_instant(effective_from))
        self.roles = {role: list(key_ids) for role, key_ids in roles.items()}
        self.keys = dict(keys)

    def authorized_key_ids(self, role):
        # type: (str) -> List[str]
        return list(self.roles.get(role, ()))

    def to_json(self):
        # type: () -> JsonDict
        return {
            "version": self.version,
            "effective_from": self.effective_from,
            "roles": {role: list(ids) for role, ids in self.roles.items()},
            "keys": dict(self.keys),
        }

    @classmethod
    def from_json(cls, json_object):
        # type: (JsonDict) -> RoleConfig
        return cls(
            version=json_object["version"],
            effective_from=json_object["effective_from"],
            roles=json_object["roles"],
            keys=json_object["keys"],
        )


class SignatureObservation(object):
    """Immutable fact captured when a release signature was checked."""

    def __init__(
        self,
        entity,  # type: str
        key_id,  # type: str
        verify_key_base64,  # type: str
        signature_valid,  # type: bool
        payload_digest,  # type: str
        observed_at,  # type: str
    ):
        self.entity = entity
        self.key_id = key_id
        self.verify_key_base64 = verify_key_base64
        self.signature_valid = signature_valid
        self.payload_digest = payload_digest
        self.observed_at = _format_instant(_parse_instant(observed_at))

    @property
    def observation_digest(self):
        # type: () -> str
        """Stable identity of this observation, shared by all determinations."""
        return _canonical_digest(self.to_json())

    def to_json(self):
        # type: () -> JsonDict
        return {
            "entity": self.entity,
            "key_id": self.key_id,
            "verify_key_base64": self.verify_key_base64,
            "signature_valid": self.signature_valid,
            "payload_digest": self.payload_digest,
            "observed_at": self.observed_at,
        }

    @classmethod
    def from_json(cls, json_object):
        # type: (JsonDict) -> SignatureObservation
        return cls(
            entity=json_object["entity"],
            key_id=json_object["key_id"],
            verify_key_base64=json_object["verify_key_base64"],
            signature_valid=json_object["signature_valid"],
            payload_digest=json_object["payload_digest"],
            observed_at=json_object["observed_at"],
        )


class ReleaseRecord(object):
    """Binds a release to its key, role config version and release time."""

    def __init__(
        self,
        release_id,  # type: str
        role,  # type: str
        released_at,  # type: str
        role_version,  # type: Optional[str]
        payload_digest,  # type: str
        observations,  # type: List[SignatureObservation]
    ):
        self.release_id = release_id
        self.role = role
        self.released_at = _format_instant(_parse_instant(released_at))
        self.role_version = role_version
        self.payload_digest = payload_digest
        self.observations = list(observations)

    def to_json(self):
        # type: () -> JsonDict
        return {
            "release_id": self.release_id,
            "role": self.role,
            "released_at": self.released_at,
            "role_version": self.role_version,
            "payload_digest": self.payload_digest,
            "observations": [obs.to_json() for obs in self.observations],
        }

    @classmethod
    def from_json(cls, json_object):
        # type: (JsonDict) -> ReleaseRecord
        return cls(
            release_id=json_object["release_id"],
            role=json_object["role"],
            released_at=json_object["released_at"],
            role_version=json_object["role_version"],
            payload_digest=json_object["payload_digest"],
            observations=[
                SignatureObservation.from_json(obs)
                for obs in json_object["observations"]
            ],
        )


class ResponsibilityDetermination(object):
    """The outcome of evaluating a release record against one role config."""

    def __init__(
        self,
        release_id,  # type: str
        as_of,  # type: Optional[str]
        config_version,  # type: str
        decision,  # type: str
        responsible,  # type: List[JsonDict]
        payload_digest,  # type: str
        observations,  # type: List[SignatureObservation]
    ):
        self.release_id = release_id
        self.as_of = as_of
        self.config_version = config_version
        self.decision = decision
        self.responsible = responsible
        self.payload_digest = payload_digest
        self.observations = list(observations)

    def to_json(self):
        # type: () -> JsonDict
        return {
            "release_id": self.release_id,
            "as_of": self.as_of,
            "config_version": self.config_version,
            "decision": self.decision,
            "responsible": [dict(entry) for entry in self.responsible],
            "payload_digest": self.payload_digest,
            "observations": [
                dict(obs.to_json(), observation_digest=obs.observation_digest)
                for obs in self.observations
            ],
        }


class ReleaseLedger(object):
    """Append-only store of role configurations and release records."""

    def __init__(self):
        # type: () -> None
        self._configs = []  # type: List[RoleConfig]
        self._records = {}  # type: Dict[str, ReleaseRecord]

    def add_role_config(self, config):
        # type: (RoleConfig) -> None
        """Register a new role configuration revision."""
        if any(existing.version == config.version for existing in self._configs):
            raise ReleaseLedgerError(
                "Duplicate role config version %s" % (config.version,)
            )
        self._configs.append(config)
        self._configs.sort(key=lambda c: _parse_instant(c.effective_from))

    def _config_as_of(self, as_of):
        # type: (Optional[str]) -> RoleConfig
        """Latest config effective at ``as_of``; the latest config if None."""
        if not self._configs:
            raise ReleaseLedgerError("No role configurations registered")
        if as_of is None:
            return self._configs[-1]
        instant = _parse_instant(as_of)
        chosen = None
        for config in self._configs:
            if _parse_instant(config.effective_from) <= instant:
                chosen = config
        if chosen is None:
            raise ReleaseLedgerError(
                "No role configuration effective at %s" % (as_of,)
            )
        return chosen

    def record_release(
        self,
        release_id,  # type: str
        role,  # type: str
        signed_json,  # type: JsonDict
        entities,  # type: Dict[str, Iterable[VerifyKey]]
        released_at,  # type: str
    ):
        # type: (...) -> ReleaseRecord
        """Verify the signatures on a release and store the observations.

        The verification outcome is recorded as an immutable fact; later
        determinations never re-verify, they only re-evaluate responsibility.

        Args:
            release_id: Identifier of the release.
            role: The role the signatures are expected to act in.
            signed_json: The signed release object.
            entities: Mapping of entity name to the verify keys to check.
            released_at: ISO 8601 date/datetime of the release.

        Returns:
            The stored ReleaseRecord.
        """
        if release_id in self._records:
            raise ReleaseLedgerError("Duplicate release id %s" % (release_id,))

        payload_digest = release_payload_digest(signed_json)
        config = self._config_as_of(released_at)
        observed_at = _format_instant(datetime.now(timezone.utc))

        observations = []
        for entity, verify_keys in entities.items():
            for verify_key in verify_keys:
                key_id = "%s:%s" % (verify_key.alg, verify_key.version)
                try:
                    verify_signed_json(signed_json, entity, verify_key)
                    valid = True
                except SignatureVerifyException:
                    valid = False
                observations.append(
                    SignatureObservation(
                        entity=entity,
                        key_id=key_id,
                        verify_key_base64=encode_verify_key_base64(verify_key),
                        signature_valid=valid,
                        payload_digest=payload_digest,
                        observed_at=observed_at,
                    )
                )

        record = ReleaseRecord(
            release_id=release_id,
            role=role,
            released_at=released_at,
            role_version=config.version,
            payload_digest=payload_digest,
            observations=observations,
        )
        self._records[release_id] = record
        return record

    def get_record(self, release_id):
        # type: (str) -> ReleaseRecord
        try:
            return self._records[release_id]
        except KeyError:
            raise ReleaseLedgerError("Unknown release id %s" % (release_id,))

    def determine_responsibility(self, release_id, as_of=None):
        # type: (str, Optional[str]) -> ResponsibilityDetermination
        """Evaluate a release against the config effective at ``as_of``.

        Passing different dates (or None for the latest config) can yield
        different decisions, while the recorded signature facts are reused
        unchanged.
        """
        record = self.get_record(release_id)
        config = self._config_as_of(as_of)
        authorized = set(config.authorized_key_ids(record.role))

        responsible = []
        saw_valid_signature = False
        for obs in record.observations:
            if not obs.signature_valid:
                continue
            saw_valid_signature = True
            if obs.key_id in authorized:
                responsible.append(
                    {"entity": obs.entity, "key_id": obs.key_id, "role": record.role}
                )

        if not saw_valid_signature:
            decision = DECISION_INVALID_SIGNATURE
        elif responsible:
            decision = DECISION_AUTHORIZED
        else:
            decision = DECISION_UNOWNED

        return ResponsibilityDetermination(
            release_id=record.release_id,
            as_of=as_of,
            config_version=config.version,
            decision=decision,
            responsible=responsible,
            payload_digest=record.payload_digest,
            observations=record.observations,
        )

    def export_determinations(self, release_id, as_of_dates):
        # type: (str, Iterable[Optional[str]]) -> JsonDict
        """Export one determination per date as a JSON-serialisable report.

        Every determination carries the same payload digest and observation
        digests, so the differing decisions still map to the same signed data.
        """
        record = self.get_record(release_id)
        determinations = [
            self.determine_responsibility(release_id, as_of).to_json()
            for as_of in as_of_dates
        ]
        return {
            "release_id": record.release_id,
            "role": record.role,
            "released_at": record.released_at,
            "recorded_role_version": record.role_version,
            "payload_digest": record.payload_digest,
            "determinations": determinations,
        }

    def to_json(self):
        # type: () -> JsonDict
        return {
            "role_configs": [config.to_json() for config in self._configs],
            "records": [record.to_json() for record in self._records.values()],
        }

    @classmethod
    def from_json(cls, json_object):
        # type: (JsonDict) -> ReleaseLedger
        ledger = cls()
        for config_json in json_object["role_configs"]:
            ledger.add_role_config(RoleConfig.from_json(config_json))
        for record_json in json_object["records"]:
            record = ReleaseRecord.from_json(record_json)
            ledger._records[record.release_id] = record
        return ledger
