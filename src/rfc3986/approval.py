"""Versioned, offline equivalence proofs for approval workflows."""

from __future__ import annotations

import typing as t
from dataclasses import dataclass
from dataclasses import field

from . import compat
from . import exceptions
from . import misc
from . import normalizers
from .uri import URIReference

RFC3986_RULES: t.Final = (
    "scheme-case",
    "host-case",
    "percent-encoding-case",
    "decode-unreserved-percent-encoding",
    "dot-segments",
    "ipv6-zone-id",
)
DISPLAY_ONLY_RULES: t.Final = (
    "drop-fragment",
    "sort-query",
    "add-trailing-slash",
)
IDENTITY_POLICY_V1: t.Final = "rfc3986-identity-v1"
IDENTITY_POLICY_V2: t.Final = "rfc3986-identity-v2"
DEFAULT_IDENTITY_POLICY: t.Final = IDENTITY_POLICY_V2

_POLICY_RULES: t.Final[dict[str, tuple[str, ...]]] = {
    IDENTITY_POLICY_V1: RFC3986_RULES,
    IDENTITY_POLICY_V2: RFC3986_RULES + ("default-port",),
}
_DEFAULT_PORTS: t.Final[dict[str, frozenset[str]]] = {
    "http": frozenset({"80"}),
    "https": frozenset({"443"}),
    "ftp": frozenset({"21"}),
}


def identity_rules(
    policy_version: str = DEFAULT_IDENTITY_POLICY,
) -> tuple[str, ...]:
    """Return the immutable identity rules for a policy version."""
    try:
        return _POLICY_RULES[policy_version]
    except KeyError:
        raise exceptions.ApprovalProofError(
            f"Unknown approval identity policy {policy_version!r}."
        ) from None


def is_identity_rule(
    rule: str,
    policy_version: str = DEFAULT_IDENTITY_POLICY,
) -> bool:
    """Return whether a rule may define approval object identity."""
    return rule in identity_rules(policy_version)


def is_display_only_rule(rule: str) -> bool:
    """Return whether a rule is safe for presentation but not for identity."""
    return rule in DISPLAY_ONLY_RULES


def _as_reference(
    value: t.Union[str, bytes, URIReference],
    encoding: str,
) -> URIReference:
    if isinstance(value, URIReference):
        return value
    return URIReference.from_string(compat.to_str(value, encoding), encoding)


def _is_relative(reference: URIReference) -> bool:
    return reference.scheme is None


def _without_default_port(reference: URIReference) -> URIReference:
    scheme = reference.scheme or ""
    port = reference.port
    if port not in _DEFAULT_PORTS.get(scheme, frozenset()):
        return reference

    authority = normalizers.normalize_authority(
        (reference.userinfo, reference.host, None)
    )
    return reference.copy_with(authority=authority)


def canonical_identity(
    uri: t.Union[str, bytes, URIReference],
    base_uri: t.Union[str, bytes, URIReference, None] = None,
    policy_version: str = DEFAULT_IDENTITY_POLICY,
    encoding: str = "utf-8",
) -> str:
    """Return the canonical identity string for an approved object."""
    return EquivalenceProof.prove(
        uri=uri,
        base_uri=base_uri,
        policy_version=policy_version,
        encoding=encoding,
    ).canonical_uri


@dataclass(frozen=True)
class EquivalenceProof:
    """Offline evidence that two references identify one approval object."""

    source_uri: str
    canonical_uri: str
    policy_version: str
    rules: tuple[str, ...]
    base_uri: str | None = None

    @classmethod
    def prove(
        cls,
        uri: t.Union[str, bytes, URIReference],
        base_uri: t.Union[str, bytes, URIReference, None] = None,
        policy_version: str = DEFAULT_IDENTITY_POLICY,
        encoding: str = "utf-8",
    ) -> "EquivalenceProof":
        """Create a proof using only identity-preserving rules."""
        rules = identity_rules(policy_version)
        reference = _as_reference(uri, encoding)
        source_uri = reference.unsplit()

        if _is_relative(reference):
            if base_uri is None:
                raise exceptions.MissingBaseURIError(source_uri)
            base_reference = _as_reference(base_uri, encoding)
            if base_reference.scheme is None:
                raise exceptions.MissingBaseURIError(source_uri)
            resolved = reference.resolve_with(base_reference)
            base_identity = base_reference.normalize().unsplit()
        else:
            resolved = reference
            base_identity = None

        normalized = resolved.normalize()
        if "decode-unreserved-percent-encoding" in rules:
            normalized = _decode_unreserved(normalized)
        if "default-port" in rules:
            normalized = _without_default_port(normalized)

        return cls(
            source_uri=source_uri,
            canonical_uri=normalized.unsplit(),
            policy_version=policy_version,
            rules=rules,
            base_uri=base_identity,
        )

    def verify(
        self,
        policy_version: str | None = None,
    ) -> bool:
        """Recompute the proof and verify it under an allowed policy."""
        if self.rules != identity_rules(self.policy_version):
            return False
        if policy_version is not None and not self._allowed_by(policy_version):
            return False

        try:
            proof = EquivalenceProof.prove(
                self.source_uri,
                self.base_uri,
                self.policy_version,
            )
        except exceptions.ApprovalError:
            return False
        return proof == self

    def equivalent_to(self, other: "EquivalenceProof") -> bool:
        """Return whether both proofs resolve to one canonical identity."""
        return self.canonical_uri == other.canonical_uri

    def _allowed_by(self, current_policy: str) -> bool:
        if self.policy_version == current_policy:
            return True
        current = set(identity_rules(current_policy))
        previous = set(identity_rules(self.policy_version))
        return previous.issubset(current)


@dataclass(frozen=True)
class ApprovalRecord:
    """An approval stored with the proof presented at authorization time."""

    proof: EquivalenceProof
    record_id: str | None = None
    metadata: dict[str, str] = field(default_factory=dict)

    @property
    def canonical_uri(self) -> str:
        """Return the canonical identity approved by this record."""
        return self.proof.canonical_uri


class ApprovalRegistry:
    """Store approvals and verify versioned equivalence proofs offline."""

    def __init__(
        self,
        policy_version: str = DEFAULT_IDENTITY_POLICY,
    ) -> None:
        """Initialize an empty registry pinned to a policy version."""
        self.policy_version = policy_version
        self._records: dict[str, list[ApprovalRecord]] = {}

    def approve(
        self,
        uri: t.Union[str, bytes, URIReference],
        base_uri: t.Union[str, bytes, URIReference, None] = None,
        record_id: str | None = None,
        metadata: dict[str, str] | None = None,
        encoding: str = "utf-8",
    ) -> ApprovalRecord:
        """Create and store an explicit approval."""
        proof = EquivalenceProof.prove(
            uri=uri,
            base_uri=base_uri,
            policy_version=self.policy_version,
            encoding=encoding,
        )
        record = ApprovalRecord(
            proof=proof,
            record_id=record_id,
            metadata=dict(metadata or {}),
        )
        self._records.setdefault(proof.canonical_uri, []).append(record)
        return record

    def approvals_for(self, canonical_uri: str) -> tuple[ApprovalRecord, ...]:
        """Return all records stored for one canonical identity."""
        return tuple(self._records.get(canonical_uri, ()))

    def find_matching_bases(
        self,
        uri: t.Union[str, bytes, URIReference],
        encoding: str = "utf-8",
    ) -> tuple[str, ...]:
        """Return bases that can resolve this relative reference."""
        reference = _as_reference(uri, encoding)
        if not _is_relative(reference):
            return ()

        targets: set[str] = set()
        for records in self._records.values():
            for record in records:
                base = record.proof.base_uri
                if base is None:
                    continue
                candidate = EquivalenceProof.prove(
                    reference, base, self.policy_version, encoding
                )
                if candidate.canonical_uri == record.proof.canonical_uri:
                    targets.add(base)
        return tuple(sorted(targets))

    def is_approved(
        self,
        uri: t.Union[str, bytes, URIReference],
        base_uri: t.Union[str, bytes, URIReference, None] = None,
        encoding: str = "utf-8",
    ) -> bool:
        """Return whether an explicit, verifiable approval exists."""
        try:
            proof, records = self._lookup(uri, base_uri, encoding)
        except exceptions.ApprovalError:
            return False
        return any(self._record_matches(record, proof) for record in records)

    def require_approval(
        self,
        uri: t.Union[str, bytes, URIReference],
        base_uri: t.Union[str, bytes, URIReference, None] = None,
        encoding: str = "utf-8",
    ) -> ApprovalRecord:
        """Return a matching record or raise to request separate approval."""
        proof, records = self._lookup(uri, base_uri, encoding)
        for record in records:
            if self._record_matches(record, proof):
                return record
        raise exceptions.ApprovalProofError(
            "No verifiable approval matches the supplied reference."
        )

    def _lookup(
        self,
        uri: t.Union[str, bytes, URIReference],
        base_uri: t.Union[str, bytes, URIReference, None],
        encoding: str,
    ) -> tuple[EquivalenceProof, list[ApprovalRecord]]:
        reference = _as_reference(uri, encoding)
        if _is_relative(reference) and base_uri is None:
            matches = self.find_matching_bases(reference, encoding)
            if len(matches) > 1:
                raise exceptions.AmbiguousBaseURIError(
                    reference.unsplit(), matches
                )
            raise exceptions.MissingBaseURIError(reference.unsplit())

        proof = EquivalenceProof.prove(
            uri=reference,
            base_uri=base_uri,
            policy_version=self.policy_version,
            encoding=encoding,
        )
        records = self._records.get(proof.canonical_uri)
        if not records:
            records = self._legacy_records_for(proof)
            if not records:
                raise exceptions.ApprovalProofError(
                    f"No approval exists for {proof.canonical_uri!r}."
                )
        return proof, records

    def _record_matches(
        self,
        record: ApprovalRecord,
        proof: EquivalenceProof,
    ) -> bool:
        old_proof = record.proof
        if not old_proof.verify():
            return False
        if old_proof.equivalent_to(proof):
            return True
        compatible = self._rules_are_compatible(
            old_proof.policy_version, self.policy_version
        )
        return (
            compatible
            and old_proof.verify(self.policy_version)
            and self._recomputes_to_current_identity(old_proof, proof)
        )

    def _recomputes_to_current_identity(
        self,
        old_proof: EquivalenceProof,
        current_proof: EquivalenceProof,
    ) -> bool:
        recomputed = EquivalenceProof.prove(
            old_proof.source_uri,
            old_proof.base_uri,
            self.policy_version,
        )
        return recomputed.canonical_uri == current_proof.canonical_uri

    def _legacy_records_for(
        self,
        proof: EquivalenceProof,
    ) -> list[ApprovalRecord]:
        records: list[ApprovalRecord] = []
        for older_records in self._records.values():
            for record in older_records:
                if self._record_matches(record, proof):
                    records.append(record)
        return records

    def _rules_are_compatible(
        self,
        old_policy: str,
        current_policy: str,
    ) -> bool:
        old_rules = set(identity_rules(old_policy))
        current_rules = set(identity_rules(current_policy))
        return old_rules.issubset(current_rules)


def display_normalize(
    uri: t.Union[str, bytes, URIReference],
    rules: t.Iterable[str] = DISPLAY_ONLY_RULES,
    encoding: str = "utf-8",
) -> str:
    """Apply presentation rules without claiming URI identity equivalence."""
    reference = _as_reference(uri, encoding).normalize()
    selected = tuple(rules)
    unknown = sorted(
        set(selected).difference(
            DISPLAY_ONLY_RULES,
        )
    )
    if unknown:
        raise exceptions.ApprovalProofError(
            f"Unknown display-only normalization rules: {tuple(unknown)!r}."
        )

    if "drop-fragment" in selected:
        reference = reference.copy_with(fragment=None)
    if "sort-query" in selected and reference.query is not None:
        query = "&".join(sorted(reference.query.split("&")))
        reference = reference.copy_with(query=query)
    if "add-trailing-slash" in selected:
        path = reference.path or ""
        if path and not path.endswith("/"):
            reference = reference.copy_with(path=path + "/")
    return reference.unsplit()


def _decode_unreserved(reference: URIReference) -> URIReference:
    decoded_path = normalizers.encode_component(
        _percent_decode(reference.path or ""), reference.encoding
    )
    decoded_query = (
        None
        if reference.query is None
        else normalizers.encode_component(
            _percent_decode(reference.query), reference.encoding
        )
    )
    decoded_fragment = (
        None
        if reference.fragment is None
        else normalizers.encode_component(
            _percent_decode(reference.fragment), reference.encoding
        )
    )
    return reference.copy_with(
        path=decoded_path,
        query=decoded_query,
        fragment=decoded_fragment,
    )


def _percent_decode(value: str) -> str:
    return normalizers.PERCENT_MATCHER.sub(
        lambda match: _decode_unreserved_match(match.group(0)),
        value,
    )


def _decode_unreserved_match(encoded: str) -> str:
    decoded = chr(int(encoded[1:], 16))
    if decoded in misc.UNRESERVED_CHARS:
        return decoded
    return encoded
