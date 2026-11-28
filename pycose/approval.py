"""Role based approval chains for signed COSE batches.

The functions in this module answer a deliberately narrow question: given one
or more otherwise valid COSE_Sign / COSE_Sign1 messages, a public registry of
roles, and the moment at which the batch was received, which approval chain was
actually in force?

Three properties matter for the emergency hand-over case:

* The original signature material is always retained, including signatures
  that could not be tied to a registered role.
* A delegation only counts while its half-open ``[starts_at, ends_at)`` window
  contains the receipt time.  Adjacent windows therefore do not both apply at
  the boundary, while genuinely overlapping windows remain visible.
* If more than one role verifies, or if one role can be reached through more
  than one still-valid delegation, the review does not pick a winner.  It
  reports ``NEEDS_COORDINATION`` together with every role that has to be
  reconciled.  ``selected`` may still name the single time-valid path in that
  situation, but it is evidence for the approver, not a resolution of the
  ambiguity.

Missing qualification material (a role credential or the proof attached to a
delegation) never erases a signature fact.  It is reported separately and on
the affected chain so an approver can decide whether to chase the missing
evidence.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from typing import Dict, Iterable, List, Optional, Sequence, Tuple, Union

from pycose.exceptions import CoseException
from pycose.headers import Algorithm, KID
from pycose.keys.cosekey import CoseKey
from pycose.messages.cosemessage import CoseMessage
from pycose.messages.sign1message import Sign1Message
from pycose.messages.signmessage import SignMessage


__all__ = [
    'ApprovalChain',
    'ApprovalPath',
    'ApprovalReview',
    'Delegation',
    'MissingEvidence',
    'ReviewStatus',
    'Role',
    'RoleRegistry',
    'SignatureFact',
    'resolve_approval_chain',
    'review_approval',
]


class ReviewStatus(str, Enum):
    """Outcome of an approval review."""

    APPROVED = 'approved'
    NEEDS_COORDINATION = 'needs_coordination'
    REJECTED = 'rejected'


def _require_aware(moment: datetime, name: str) -> datetime:
    if not isinstance(moment, datetime):
        raise TypeError(f"{name} must be a datetime")
    if moment.tzinfo is None or moment.utcoffset() is None:
        raise ValueError(f"{name} must be timezone-aware")
    return moment


@dataclass(frozen=True)
class Role:
    """An entry in the public role registry.

    ``key`` is the key used for basic COSE signature verification.  ``kid`` is
    kept independent of the key so a registry can still name a post whose key
    or qualification credential has not been supplied yet.  ``credential`` is
    opaque evidence (for example a certificate) and is never interpreted here.
    """

    name: str
    key: Optional[CoseKey] = None
    credential: Optional[bytes] = None
    kid: Optional[bytes] = None

    def __post_init__(self):
        if not isinstance(self.name, str) or not self.name:
            raise ValueError("role name must be a non-empty string")
        if self.credential is not None and not isinstance(self.credential, bytes):
            raise TypeError("role credential must be bytes")

        kid = self.kid
        if kid is None and self.key is not None:
            kid = self.key.kid or None
        if kid is not None and not isinstance(kid, bytes):
            raise TypeError("role kid must be bytes")
        object.__setattr__(self, 'kid', kid)


@dataclass(frozen=True)
class Delegation:
    """A time bounded hand-over from one post to a backup post.

    The window is half-open.  ``scope`` restricts the hand-over to a named
    batch scope; ``None`` means the delegation is not scope limited.  ``proof``
    is the optional qualification evidence attached to the hand-over.
    """

    principal: str
    delegate: str
    starts_at: datetime
    ends_at: datetime
    scope: Optional[str] = None
    proof: Optional[bytes] = None

    def __post_init__(self):
        if not isinstance(self.principal, str) or not self.principal:
            raise ValueError("delegation principal must be a non-empty string")
        if not isinstance(self.delegate, str) or not self.delegate:
            raise ValueError("delegation delegate must be a non-empty string")
        _require_aware(self.starts_at, 'starts_at')
        _require_aware(self.ends_at, 'ends_at')
        if self.starts_at >= self.ends_at:
            raise ValueError("delegation window must end after it starts")
        if self.scope is not None and not isinstance(self.scope, str):
            raise TypeError("delegation scope must be a string or None")
        if self.proof is not None and not isinstance(self.proof, bytes):
            raise TypeError("delegation proof must be bytes")

    def covers(self, moment: datetime, scope: Optional[str] = None) -> bool:
        if not (self.starts_at <= moment < self.ends_at):
            return False
        if self.scope is None:
            return True
        return scope is not None and self.scope == scope


@dataclass(frozen=True)
class MissingEvidence:
    """Qualification material that was referenced but not available."""

    role: str
    kind: str
    detail: str


@dataclass(frozen=True)
class ApprovalPath:
    """An ordered chain of posts, from the accountable root to the signer."""

    roles: Tuple[str, ...]
    delegations: Tuple[Delegation, ...] = ()

    def __post_init__(self):
        if not self.roles:
            raise ValueError("an approval path needs at least one role")
        if len(self.roles) != len(self.delegations) + 1:
            raise ValueError("an approval path needs one delegation between each role")

    @property
    def root(self) -> str:
        return self.roles[0]

    @property
    def signer(self) -> str:
        return self.roles[-1]

    def __str__(self) -> str:
        return ' -> '.join(self.roles)


@dataclass(frozen=True)
class SignatureFact:
    """The untouched signature material observed in an input batch."""

    message_index: int
    signer_index: int
    kid: Optional[bytes]
    signature: bytes
    protected: bytes
    algorithm: Optional[str]
    candidate_roles: Tuple[str, ...] = ()
    verified_roles: Tuple[str, ...] = ()
    errors: Tuple[str, ...] = ()
    raw_message: Optional[bytes] = None

    @property
    def verified(self) -> bool:
        return bool(self.verified_roles)

    @property
    def error(self) -> Optional[str]:
        return self.errors[0] if self.errors else None


@dataclass(frozen=True)
class ApprovalChain:
    """A signature fact plus the time-valid path that authorises it."""

    path: ApprovalPath
    signer: str
    message_index: int
    signer_index: int
    missing_evidence: Tuple[MissingEvidence, ...] = ()

    @property
    def roles(self) -> Tuple[str, ...]:
        return self.path.roles

    @property
    def root(self) -> str:
        return self.path.root

    @property
    def complete(self) -> bool:
        return not self.missing_evidence

    def __str__(self) -> str:
        return str(self.path)


@dataclass(frozen=True)
class ApprovalReview:
    """Result of resolving approval chains for a batch of COSE messages.

    ``selected`` is populated only when exactly one approval path is time
    valid.  If the status is ``NEEDS_COORDINATION`` because another signature
    also verified, ``selected`` is the sole authorised path rather than a
    resolution of the ambiguity.  Callers that need a final decision must
    check ``status``, not ``selected`` alone.
    """

    status: ReviewStatus
    received_at: datetime
    signature_facts: Tuple[SignatureFact, ...]
    chains: Tuple[ApprovalChain, ...]
    selected: Optional[ApprovalChain]
    verified_roles: Tuple[str, ...]
    roles_to_coordinate: Tuple[str, ...]
    missing_evidence: Tuple[MissingEvidence, ...]

    @property
    def approved(self) -> bool:
        return self.status is ReviewStatus.APPROVED

    @property
    def needs_coordination(self) -> bool:
        return self.status is ReviewStatus.NEEDS_COORDINATION

    @property
    def rejected(self) -> bool:
        return self.status is ReviewStatus.REJECTED

    def __str__(self) -> str:
        if self.selected is not None:
            return f'<ApprovalReview: {self.status.value} via {self.selected}>'
        return f'<ApprovalReview: {self.status.value}>'


class RoleRegistry:
    """Public registry of posts and the hand-overs between them."""

    def __init__(self, roles: Iterable[Role] = (), delegations: Iterable[Delegation] = ()):
        self._roles: Dict[str, Role] = {}
        for role in roles:
            if not isinstance(role, Role):
                raise TypeError("roles must contain Role instances")
            if role.name in self._roles:
                raise ValueError(f"duplicate role: {role.name}")
            self._roles[role.name] = role

        self._delegations: Tuple[Delegation, ...] = tuple(delegations)
        for delegation in self._delegations:
            if not isinstance(delegation, Delegation):
                raise TypeError("delegations must contain Delegation instances")
            for name in (delegation.principal, delegation.delegate):
                if name not in self._roles:
                    raise ValueError(f"delegation references unknown role: {name}")

    @property
    def roles(self) -> Tuple[Role, ...]:
        return tuple(self._roles.values())

    @property
    def delegations(self) -> Tuple[Delegation, ...]:
        return self._delegations

    def role(self, name: str) -> Role:
        try:
            return self._roles[name]
        except KeyError:
            raise KeyError(f"unknown role: {name}") from None

    def roles_for_kid(self, kid: Optional[bytes]) -> Tuple[Role, ...]:
        if kid:
            return tuple(role for role in self._roles.values() if role.kid == kid)
        return tuple(role for role in self._roles.values() if role.key is not None)

    def active_delegations(self, delegate: str,
                           moment: datetime,
                           scope: Optional[str] = None) -> Tuple[Delegation, ...]:
        return tuple(delegation for delegation in self._delegations
                     if delegation.delegate == delegate and delegation.covers(moment, scope))

    def chains_for(self, role_name: str,
                   moment: datetime,
                   scope: Optional[str] = None) -> Tuple[ApprovalPath, ...]:
        """Return every approval path that is alive at ``moment``.

        A post that is never delegated to is its own root.  A backup post with
        no live incoming delegation has no path at all.  Cycles and paths that
        do not reach a root are discarded; they cannot authorise a batch.
        """

        _require_aware(moment, 'moment')
        if scope is not None and not isinstance(scope, str):
            raise TypeError("scope must be a string or None")
        self.role(role_name)
        return self._chains_for(role_name, moment, scope, frozenset())

    def _chains_for(self, role_name: str,
                    moment: datetime,
                    scope: Optional[str],
                    visiting: frozenset) -> Tuple[ApprovalPath, ...]:
        if role_name in visiting:
            return ()

        visiting = visiting | {role_name}
        incoming = self.active_delegations(role_name, moment, scope)
        if not incoming:
            # A post that is used as a delegate anywhere is a backup post; it
            # must not quietly authorise itself when its window has lapsed or
            # does not match the requested scope.  Only posts that are never
            # delegated to can act as the accountable root of a chain.
            if any(delegation.delegate == role_name for delegation in self._delegations):
                return ()
            return (ApprovalPath(roles=(role_name,)),)

        paths: List[ApprovalPath] = []
        for delegation in incoming:
            for parent in self._chains_for(delegation.principal, moment, scope, visiting):
                paths.append(ApprovalPath(
                    roles=parent.roles + (role_name,),
                    delegations=parent.delegations + (delegation,)))
        return tuple(paths)


def _prepare_messages(messages: Union[bytes, CoseMessage, Sequence[Union[bytes, CoseMessage]]]
                      ) -> List[Tuple[CoseMessage, Optional[bytes]]]:
    if isinstance(messages, (bytes, CoseMessage)):
        messages = [messages]

    prepared: List[Tuple[CoseMessage, Optional[bytes]]] = []
    for message in messages:
        if isinstance(message, bytes):
            prepared.append((CoseMessage.decode(message), message))
        elif isinstance(message, CoseMessage):
            prepared.append((message, None))
        else:
            raise TypeError("messages must contain COSE messages or encoded bytes")

    for message, _ in prepared:
        if not isinstance(message, (Sign1Message, SignMessage)):
            raise TypeError("approval review only accepts COSE_Sign and COSE_Sign1 messages")
    return prepared


def _payload_for(detached_payload: Optional[Union[bytes, Sequence[Optional[bytes]]]],
                 index: int) -> Optional[bytes]:
    if detached_payload is None or isinstance(detached_payload, bytes):
        return detached_payload
    return detached_payload[index]


def _signature_targets(message: CoseMessage, payload: Optional[bytes]):
    if isinstance(message, Sign1Message):
        yield 0, message, payload
        return

    for index, signer in enumerate(message.signers):
        yield index, signer, payload


def _verify_with_key(target, key: CoseKey, payload: Optional[bytes]) -> bool:
    original = target.key
    try:
        target.key = key
        return target.verify_signature(detached_payload=payload)
    finally:
        target.key = original


def _delegation_key(delegation: Delegation) -> tuple:
    return (delegation.principal, delegation.delegate, delegation.starts_at,
            delegation.ends_at, delegation.scope)


def _path_key(path: ApprovalPath) -> tuple:
    return (path.roles, tuple(_delegation_key(delegation) for delegation in path.delegations))


def _chain_missing_evidence(registry: RoleRegistry, path: ApprovalPath) -> Tuple[MissingEvidence, ...]:
    missing: List[MissingEvidence] = []
    for role_name in path.roles:
        role = registry.role(role_name)
        if role.credential is None:
            missing.append(MissingEvidence(
                role=role_name,
                kind='credential',
                detail='no qualification credential registered for role'))
    for delegation in path.delegations:
        if delegation.proof is None:
            missing.append(MissingEvidence(
                role=delegation.delegate,
                kind='delegation_proof',
                detail=f'no proof attached to delegation {delegation.principal} -> {delegation.delegate}'))
    return tuple(dict.fromkeys(missing))


def _algorithm_name(target) -> Optional[str]:
    try:
        algorithm = target.get_attr(Algorithm)
    except CoseException:
        return None
    if algorithm is None:
        return None
    return getattr(algorithm, 'fullname', None) or str(algorithm)


def review_approval(messages,
                    registry: RoleRegistry,
                    received_at: datetime,
                    scope: Optional[str] = None,
                    detached_payload: Optional[Union[bytes, Sequence[Optional[bytes]]]] = None,
                    ) -> ApprovalReview:
    """Resolve the approval chains that were valid when a batch was received.

    :param messages: One or more COSE_Sign / COSE_Sign1 messages, or their
        encoded bytes.  A single message may also be passed directly.
    :param registry: Public role registry used for key lookup and hand-overs.
    :param received_at: Timezone-aware receipt time used to evaluate every
        delegation window.
    :param scope: Optional batch scope.  Delegations with no scope apply to all
        scopes; scoped delegations only apply when the scope matches.
    :param detached_payload: Detached payload for the message(s), or a sequence
        aligned with the messages.
    :returns: An :class:`ApprovalReview` retaining every signature fact.
    """

    received_at = _require_aware(received_at, 'received_at')
    if not isinstance(registry, RoleRegistry):
        raise TypeError("registry must be a RoleRegistry")
    if scope is not None and not isinstance(scope, str):
        raise TypeError("scope must be a string or None")

    prepared = _prepare_messages(messages)
    facts: List[SignatureFact] = []
    chains: List[ApprovalChain] = []
    verified_role_names = set()
    missing: List[MissingEvidence] = []

    for message_index, (message, raw_message) in enumerate(prepared):
        payload = _payload_for(detached_payload, message_index)
        for signer_index, target, target_payload in _signature_targets(message, payload):
            errors: List[str] = []
            kid: Optional[bytes] = None
            header_error = False
            try:
                kid = target.get_attr(KID)
            except CoseException as exc:
                header_error = True
                errors.append(f'header error: {exc}')

            candidates = () if header_error else registry.roles_for_kid(kid)
            if not header_error:
                if kid and not candidates:
                    errors.append(f'no registered role for kid {kid!r}')
                elif not kid and not candidates:
                    errors.append('registry has no role with a verification key')

            verified: List[str] = []
            for role in candidates:
                if role.key is None:
                    errors.append(f'{role.name}: no verification key registered')
                    missing.append(MissingEvidence(
                        role=role.name,
                        kind='key',
                        detail='role was selected by kid but has no verification key'))
                    continue
                try:
                    if _verify_with_key(target, role.key, target_payload):
                        verified.append(role.name)
                    else:
                        errors.append(f'{role.name}: signature verification returned False')
                except Exception as exc:  # keep every failure tied to this fact
                    errors.append(f'{role.name}: {type(exc).__name__}: {exc}')

            fact = SignatureFact(
                message_index=message_index,
                signer_index=signer_index,
                kid=kid,
                signature=target.signature,
                protected=target.phdr_encoded,
                algorithm=_algorithm_name(target),
                candidate_roles=tuple(role.name for role in candidates),
                verified_roles=tuple(verified),
                errors=tuple(errors),
                raw_message=raw_message,
            )
            facts.append(fact)
            if not verified:
                continue

            for role_name in verified:
                verified_role_names.add(role_name)
                for path in registry.chains_for(role_name, received_at, scope):
                    chain = ApprovalChain(
                        path=path,
                        signer=role_name,
                        message_index=message_index,
                        signer_index=signer_index,
                        missing_evidence=_chain_missing_evidence(registry, path),
                    )
                    chains.append(chain)
                    missing.extend(chain.missing_evidence)

    unique_paths: Dict[tuple, ApprovalChain] = {}
    for chain in chains:
        unique_paths.setdefault(_path_key(chain.path), chain)

    known_roles = tuple(sorted(verified_role_names))
    has_failed_fact = any(not fact.verified for fact in facts)
    if not unique_paths:
        status = ReviewStatus.REJECTED
        selected = None
        coordinate = set(known_roles)
        for fact in facts:
            coordinate.update(fact.candidate_roles)
        roles_to_coordinate = tuple(sorted(coordinate))
    elif len(unique_paths) == 1 and len(known_roles) == 1 and not has_failed_fact:
        status = ReviewStatus.APPROVED
        selected = next(iter(unique_paths.values()))
        roles_to_coordinate = ()
    else:
        status = ReviewStatus.NEEDS_COORDINATION
        selected = next(iter(unique_paths.values())) if len(unique_paths) == 1 else None
        coordinate = set(known_roles)
        for fact in facts:
            coordinate.update(fact.candidate_roles)
        for chain in unique_paths.values():
            coordinate.update(chain.path.roles)
        roles_to_coordinate = tuple(sorted(coordinate))

    return ApprovalReview(
        status=status,
        received_at=received_at,
        signature_facts=tuple(facts),
        chains=tuple(chains),
        selected=selected,
        verified_roles=known_roles,
        roles_to_coordinate=roles_to_coordinate,
        missing_evidence=tuple(dict.fromkeys(missing)),
    )


def resolve_approval_chain(messages,
                           registry: RoleRegistry,
                           received_at: datetime,
                           scope: Optional[str] = None,
                           detached_payload: Optional[Union[bytes, Sequence[Optional[bytes]]]] = None,
                           ) -> ApprovalReview:
    """Alias for :func:`review_approval`."""

    return review_approval(messages, registry, received_at, scope, detached_payload)
