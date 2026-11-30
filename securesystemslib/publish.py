"""Post-verification publication checks with independent channel delegation.

A DSSE envelope may carry a valid signature and still be unfit for a given
destination: the receiver might not be authorized for the envelope's
``payloadType``, might have unsubscribed from the channel, or might be
temporarily unavailable.  This module keeps signature verification (provided by
:class:`~securesystemslib.dsse.Envelope`) separate from the authorization and
routing decisions applied *after* verification succeeded.

Each channel owns an independent :class:`ChannelDelegation`, i.e. an
authorization granted on one channel never carries over to another channel.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from securesystemslib import exceptions
from securesystemslib.dsse import Envelope
from securesystemslib.signer import Key


class ReceiverKind(Enum):
    """Kind of receiver a publication is addressed to."""

    INTERNAL = "internal"
    EXTERNAL = "external"


class ReceiverStatus(Enum):
    """Operational status of a receiver."""

    AVAILABLE = "available"
    UNAVAILABLE = "unavailable"


class PublishStatus(Enum):
    """Outcome of a single publication attempt."""

    PUBLISHED = "published"
    DEFERRED = "deferred"
    REJECTED = "rejected"


@dataclass(frozen=True)
class Receiver:
    """A publication destination.

    External receivers may be addressed through a non-identifying code name
    (``alias``).  The alias is only valid for the payload types listed in
    ``alias_payload_types``: a code name alone never grants access.

    Attributes:
        receiver_id: Unique, stable identifier of the receiver.
        kind: Whether the receiver is internal or external.
        alias: Optional code name under which the receiver may be addressed.
        alias_payload_types: Payload types for which the alias may be used.
    """

    receiver_id: str
    kind: ReceiverKind
    alias: str | None = None
    alias_payload_types: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        if not self.receiver_id:
            raise ValueError("receiver_id must not be empty")
        # Accept any iterable while keeping the attribute immutable.
        object.__setattr__(
            self, "alias_payload_types", frozenset(self.alias_payload_types)
        )


@dataclass(frozen=True)
class ChannelDelegation:
    """Independent delegation binding for one channel.

    The binding is scoped to a single channel and records, per receiver, which
    payload types that receiver is authorized to receive on this channel.
    Bindings of different channels are never shared.

    Attributes:
        channel: Name of the channel the binding belongs to.
        authorized_payload_types: Mapping of receiver id to the set of payload
            types that receiver is authorized for on this channel.
    """

    channel: str
    authorized_payload_types: dict[str, frozenset[str]] = field(
        default_factory=dict
    )

    def __post_init__(self) -> None:
        if not self.channel:
            raise ValueError("channel must not be empty")
        self.authorized_payload_types.update(
            {
                receiver_id: frozenset(payload_types)
                for receiver_id, payload_types in self.authorized_payload_types.items()
            }
        )

    def is_authorized(self, receiver_id: str, payload_type: str) -> bool:
        """Return whether ``receiver_id`` may receive ``payload_type``."""

        return payload_type in self.authorized_payload_types.get(receiver_id, set())


@dataclass(frozen=True)
class PublishTarget:
    """One addressed publication: a receiver on a channel."""

    channel: str
    receiver_id: str
    use_alias: bool = False


@dataclass(frozen=True)
class Publication:
    """Result of a single publication attempt.

    Attributes:
        target: The addressed channel and receiver.
        status: Whether the envelope was published, deferred or rejected.
        payload_type: Payload type of the published envelope.
        error: Error that caused a rejection or deferral, if any.
    """

    target: PublishTarget
    status: PublishStatus
    payload_type: str
    error: Exception | None = None

    @property
    def published(self) -> bool:
        """Return whether the publication succeeded immediately."""

        return self.status is PublishStatus.PUBLISHED


@dataclass
class PublishReport:
    """Aggregated outcome of publishing one envelope to several targets."""

    publications: list[Publication]

    @property
    def published(self) -> list[Publication]:
        """Publications that succeeded immediately."""

        return [p for p in self.publications if p.status is PublishStatus.PUBLISHED]

    @property
    def deferred(self) -> list[Publication]:
        """Publications waiting for a temporarily unavailable receiver."""

        return [p for p in self.publications if p.status is PublishStatus.DEFERRED]

    @property
    def rejected(self) -> list[Publication]:
        """Publications that failed a hard post-verification check."""

        return [p for p in self.publications if p.status is PublishStatus.REJECTED]

    def find_rejection(
        self, channel: str, receiver_id: str, payload_type: str | None = None
    ) -> Publication | None:
        """Locate a rejected publication for a specific external receiver.

        Arguments:
            channel: Channel the publication was addressed to.
            receiver_id: Receiver the publication was addressed to.
            payload_type: Optional payload type to additionally match.

        Returns:
            The matching rejected :class:`Publication`, or ``None``.
        """

        for publication in self.publications:
            if publication.status is not PublishStatus.REJECTED:
                continue
            if publication.target.channel != channel:
                continue
            if publication.target.receiver_id != receiver_id:
                continue
            if payload_type is not None and publication.payload_type != payload_type:
                continue
            return publication
        return None


class Publisher:
    """Apply post-verification publication checks and route envelopes.

    Signature verification is performed first with the keys and threshold
    supplied by the caller.  Only envelopes that verify are evaluated against
    the independent channel delegation, explicit unsubscriptions and receiver
    availability.

    A receiver that is temporarily unavailable does not fail the publication:
    it is recorded as :attr:`PublishStatus.DEFERRED` together with the target
    so it can be retried once the receiver recovers.
    """

    def __init__(self) -> None:
        self._receivers: dict[str, Receiver] = {}
        self._delegations: dict[str, ChannelDelegation] = {}
        self._unsubscribed: set[tuple[str, str]] = set()
        self._status: dict[str, ReceiverStatus] = {}

    def register_receiver(self, receiver: Receiver) -> None:
        """Register a receiver that publications may be addressed to."""

        self._receivers[receiver.receiver_id] = receiver
        self._status.setdefault(receiver.receiver_id, ReceiverStatus.AVAILABLE)

    def add_delegation(self, delegation: ChannelDelegation) -> None:
        """Bind an independent channel delegation to its channel.

        Raises:
            ValueError: If a delegation for the channel already exists.
        """

        if delegation.channel in self._delegations:
            raise ValueError(
                f"delegation for channel {delegation.channel!r} already exists"
            )
        self._delegations[delegation.channel] = delegation

    def unsubscribe(self, channel: str, receiver_id: str) -> None:
        """Record an explicit unsubscribe of a receiver from a channel."""

        self._unsubscribed.add((channel, receiver_id))

    def set_receiver_status(
        self, receiver_id: str, status: ReceiverStatus
    ) -> None:
        """Update the operational status of a receiver."""

        self._status[receiver_id] = status

    def _get_receiver(self, receiver_id: str) -> Receiver:
        receiver = self._receivers.get(receiver_id)
        if receiver is None:
            raise ValueError(f"unknown receiver {receiver_id!r}")
        return receiver

    def _check_authorization(
        self, target: PublishTarget, receiver: Receiver, payload_type: str
    ) -> None:
        delegation = self._delegations.get(target.channel)
        if delegation is None:
            raise exceptions.PublishAuthorizationError(
                target.channel,
                target.receiver_id,
                payload_type,
                "no delegation binding exists for this channel",
            )

        if not delegation.is_authorized(target.receiver_id, payload_type):
            raise exceptions.PublishAuthorizationError(
                target.channel,
                target.receiver_id,
                payload_type,
                "receiver lacks delegation authorization for this payloadType",
            )

        if target.use_alias:
            if receiver.alias is None:
                raise exceptions.PublishAuthorizationError(
                    target.channel,
                    target.receiver_id,
                    payload_type,
                    "receiver has no registered alias",
                )
            if payload_type not in receiver.alias_payload_types:
                raise exceptions.PublishAuthorizationError(
                    target.channel,
                    target.receiver_id,
                    payload_type,
                    "alias use is not permitted for this payloadType",
                )

    def publish(
        self,
        envelope: Envelope,
        target: PublishTarget,
        keys: list[Key],
        threshold: int,
    ) -> Publication:
        """Verify an envelope and publish it to one target.

        Hard check failures (verification, missing authorization,
        unsubscribe) raise a :class:`~securesystemslib.exceptions.PublishError`.
        A temporarily unavailable receiver returns a deferred publication
        instead of raising.

        Raises:
            PublishVerificationError: The envelope signatures do not verify.
            PublishAuthorizationError: The receiver lacks authorization.
            ReceiverUnsubscribedError: The receiver unsubscribed.
        """

        receiver = self._get_receiver(target.receiver_id)
        payload_type = envelope.payload_type

        try:
            envelope.verify(keys, threshold)
        except (exceptions.VerificationError, ValueError) as error:
            raise exceptions.PublishVerificationError(
                target.channel, target.receiver_id, payload_type, str(error)
            ) from error

        if (target.channel, target.receiver_id) in self._unsubscribed:
            raise exceptions.ReceiverUnsubscribedError(
                target.channel, target.receiver_id
            )

        self._check_authorization(target, receiver, payload_type)

        if self._status.get(receiver.receiver_id) is ReceiverStatus.UNAVAILABLE:
            return Publication(
                target,
                PublishStatus.DEFERRED,
                payload_type,
                ConnectionError(
                    f"receiver {target.receiver_id!r} is temporarily unavailable"
                ),
            )

        return Publication(target, PublishStatus.PUBLISHED, payload_type)

    def publish_all(
        self,
        envelope: Envelope,
        targets: list[PublishTarget],
        keys: list[Key],
        threshold: int,
    ) -> PublishReport:
        """Verify an envelope once and publish it to several targets.

        The same envelope (and therefore the same payload) may be published to
        multiple targets, including targets on different channels.  Every hard
        failure is captured as a rejected :class:`Publication` instead of
        aborting the remaining targets, so an unauthorized external publication
        can be located even when other targets succeed.
        """

        publications = []
        for target in targets:
            try:
                publications.append(
                    self.publish(envelope, target, keys, threshold)
                )
            except exceptions.PublishError as error:
                publications.append(
                    Publication(
                        target,
                        PublishStatus.REJECTED,
                        envelope.payload_type,
                        error,
                    )
                )
        return PublishReport(publications)

    def retry_deferred(
        self,
        envelope: Envelope,
        publication: Publication,
        keys: list[Key],
        threshold: int,
    ) -> Publication:
        """Retry a previously deferred publication.

        Raises:
            ValueError: If ``publication`` was not deferred.
        """

        if publication.status is not PublishStatus.DEFERRED:
            raise ValueError("only deferred publications can be retried")
        return self.publish(envelope, publication.target, keys, threshold)
