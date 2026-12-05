# Copyright © 2026 The vt-py authors. All Rights Reserved.
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Local, policy-controlled view over cached and live VT query artifacts.

Analysts can be moved between subscription plans, for example from a
personal subscription to a team subscription. Query artifacts produced under
the old plan may remain in the local cache while the reading eligibility for
internal labels changes at the moment of the transfer. This module keeps the
cache provenance, the object identity, the label visibility and the transfer
clock together so that ordinary labels remain visible under every
subscription, internal labels that are no longer eligible are stripped from
reused offline caches, and refreshing an old address with a new identity can
be fully explained through the audit log.

The view never mutates the artifacts stored in the cache; it returns sanitized
copies and records every eligibility decision in an :class:`AuditLog`.
"""

import copy
import enum
import time
import typing

from .utils import make_sync

__all__ = [
    "ArtifactCache",
    "AuditEvent",
    "AuditLog",
    "CacheMissError",
    "CallableLiveSurrogate",
    "ControlledQueryView",
    "EligibilityDecision",
    "EligibilityPolicy",
    "Identity",
    "Label",
    "LabelVisibility",
    "LiveSurrogate",
    "LiveSurrogateUnavailableError",
    "ObjectIdentity",
    "ObjectMismatchError",
    "QueryArtifact",
    "QuerySource",
    "Subscription",
    "ViewResult",
]


class Subscription(enum.Enum):
  """Subscription plan attached to an analyst identity."""

  PERSONAL = "personal"
  TEAM = "team"


class LabelVisibility(enum.Enum):
  """Visibility level of a label."""

  NORMAL = "normal"
  INTERNAL = "internal"


class QuerySource(enum.Enum):
  """Where the content served by the controlled view came from."""

  LIVE = "live"
  CACHE = "cache"
  REFRESH = "refresh"


class ObjectMismatchError(Exception):
  """Raised when a refreshed address resolves to a different object."""


class CacheMissError(Exception):
  """Raised when an address has no usable cached artifact."""


class LiveSurrogateUnavailableError(Exception):
  """Raised when neither the surrogate nor the cache can answer a query."""


class Label:
  """A label attached to a query artifact.

  :param name: Label name, unique within an artifact.
  :param visibility: Visibility level, either
    :attr:`LabelVisibility.NORMAL` or
    :attr:`LabelVisibility.INTERNAL`.
  :param value: Optional payload associated with the label.
  """

  def __init__(
      self,
      name: str,
      visibility: LabelVisibility = LabelVisibility.NORMAL,
      value: typing.Any = None,
  ):
    self._name = name
    self._visibility = visibility
    self._value = value

  @property
  def name(self) -> str:
    return self._name

  @property
  def visibility(self) -> LabelVisibility:
    return self._visibility

  @property
  def value(self) -> typing.Any:
    return self._value

  @property
  def is_internal(self) -> bool:
    return self._visibility == LabelVisibility.INTERNAL

  def to_dict(self) -> typing.Dict:
    """Returns a serializable representation of the label."""
    return {
        "name": self._name,
        "visibility": self._visibility.value,
        "value": copy.deepcopy(self._value),
    }

  @classmethod
  def from_dict(cls, label_dict: typing.Dict) -> "Label":
    """Builds a label from its dictionary representation."""
    visibility = label_dict.get(
        "visibility", LabelVisibility.NORMAL.value)
    return cls(
        label_dict["name"],
        LabelVisibility(visibility),
        copy.deepcopy(label_dict.get("value")),
    )

  def __eq__(self, other: typing.Any) -> bool:
    if not isinstance(other, Label):
      return NotImplemented
    return (
        self._name == other._name
        and self._visibility == other._visibility
        and self._value == other._value
    )

  def __repr__(self) -> str:
    return (
        f"<vt.controlled.Label {self._name} "
        f"({self._visibility.value})>"
    )


class ObjectIdentity:
  """Stable identity of the object referenced by a query address.

  The address (URL, path or cache key) can be reused after a transfer; the
  object identity is what determines whether a cached entry still describes
  the same object as a freshly fetched one.
  """

  def __init__(self, object_type: str, object_id: str):
    self._type = object_type
    self._id = object_id

  @property
  def type(self) -> str:
    return self._type

  @property
  def id(self) -> str:
    return self._id

  def matches(self, other: "ObjectIdentity") -> bool:
    """Returns True if both identities describe the same object."""
    return self._type == other.type and self._id == other.id

  def to_dict(self) -> typing.Dict:
    return {"type": self._type, "id": self._id}

  @classmethod
  def from_dict(cls, identity_dict: typing.Dict) -> "ObjectIdentity":
    return cls(identity_dict["type"], identity_dict["id"])

  def __eq__(self, other: typing.Any) -> bool:
    if not isinstance(other, ObjectIdentity):
      return NotImplemented
    return self.matches(other)

  def __repr__(self) -> str:
    return f"<vt.controlled.ObjectIdentity {self._type}/{self._id}>"


class Identity:
  """An analyst identity and the clock of its latest subscription transfer.

  :param identity_id: Stable identifier for the analyst or API key.
  :param subscription: Current :class:`Subscription` plan.
  :param transferred_at: UNIX timestamp at which the current subscription
    became effective. Cached artifacts fetched before this instant are
    considered pre-transfer artifacts.
  """

  def __init__(
      self,
      identity_id: str,
      subscription: Subscription,
      transferred_at: float,
  ):
    self._id = identity_id
    self._subscription = subscription
    self._transferred_at = transferred_at

  @property
  def id(self) -> str:
    return self._id

  @property
  def subscription(self) -> Subscription:
    return self._subscription

  @property
  def transferred_at(self) -> float:
    return self._transferred_at

  def owns(self, owner_id: typing.Optional[str]) -> bool:
    """Returns True if an artifact was cached for this identity."""
    return owner_id is not None and owner_id == self._id

  def is_pre_transfer(self, fetched_at: typing.Optional[float]) -> bool:
    """Returns True if an artifact predates the current subscription."""
    return fetched_at is None or fetched_at < self._transferred_at

  def __repr__(self) -> str:
    return (
        "<vt.controlled.Identity "
        f"{self._id} ({self._subscription.value})>"
    )


class QueryArtifact:
  """A cached query result with its provenance metadata.

  :param address: Query address used as the cache key.
  :param object_identity: Identity of the object the address resolves to.
  :param labels: Labels carried by the artifact.
  :param owner_id: Identity that populated this cache entry.
  :param fetched_at: UNIX timestamp at which the artifact was fetched.
  :param payload: Optional opaque application payload.
  """

  def __init__(
      self,
      address: str,
      object_identity: ObjectIdentity,
      labels: typing.Optional[typing.List[Label]] = None,
      owner_id: typing.Optional[str] = None,
      fetched_at: typing.Optional[float] = None,
      payload: typing.Any = None,
  ):
    self._address = address
    self._object_identity = object_identity
    self._labels = list(labels or [])
    self._owner_id = owner_id
    self._fetched_at = fetched_at
    self._payload = payload

  @property
  def address(self) -> str:
    return self._address

  @property
  def object_identity(self) -> ObjectIdentity:
    return self._object_identity

  @property
  def labels(self) -> typing.List[Label]:
    return list(self._labels)

  @property
  def owner_id(self) -> typing.Optional[str]:
    return self._owner_id

  @property
  def fetched_at(self) -> typing.Optional[float]:
    return self._fetched_at

  @property
  def payload(self) -> typing.Any:
    return self._payload

  def with_labels(self, labels: typing.List[Label]) -> "QueryArtifact":
    """Returns a copy of the artifact carrying only the given labels."""
    return QueryArtifact(
        self._address,
        self._object_identity,
        list(labels),
        self._owner_id,
        self._fetched_at,
        copy.deepcopy(self._payload),
    )

  def to_dict(self) -> typing.Dict:
    """Returns a serializable representation of the artifact."""
    return {
        "address": self._address,
        "object_identity": self._object_identity.to_dict(),
        "labels": [label.to_dict() for label in self._labels],
        "owner_id": self._owner_id,
        "fetched_at": self._fetched_at,
        "payload": copy.deepcopy(self._payload),
    }

  @classmethod
  def from_dict(cls, artifact_dict: typing.Dict) -> "QueryArtifact":
    """Builds an artifact from its dictionary representation."""
    return cls(
        artifact_dict["address"],
        ObjectIdentity.from_dict(artifact_dict["object_identity"]),
        [
            Label.from_dict(label_dict)
            for label_dict in artifact_dict.get("labels", [])
        ],
        artifact_dict.get("owner_id"),
        artifact_dict.get("fetched_at"),
        copy.deepcopy(artifact_dict.get("payload")),
    )

  def __repr__(self) -> str:
    return f"<vt.controlled.QueryArtifact {self._address}>"


class ArtifactCache:
  """In-memory cache of query artifacts keyed by query address.

  The cache stores artifacts exactly as they were fetched. All eligibility
  filtering happens in :class:`ControlledQueryView`, so reusing the cache for
  a different identity can never expose labels that identity cannot read.
  """

  def __init__(self):
    self._entries: typing.Dict[str, QueryArtifact] = {}

  def get(self, address: str) -> typing.Optional[QueryArtifact]:
    """Returns the cached artifact for an address, or None."""
    return self._entries.get(address)

  def put(self, artifact: QueryArtifact) -> None:
    """Stores an artifact, replacing any previous entry for its address."""
    self._entries[artifact.address] = artifact

  def contains(self, address: str) -> bool:
    """Returns True if an address currently has a cached artifact."""
    return address in self._entries

  def remove(self, address: str) -> None:
    """Removes the cached artifact for an address, if present."""
    self._entries.pop(address, None)

  def clear(self) -> None:
    """Removes every cached artifact."""
    self._entries.clear()

  def __len__(self) -> int:
    return len(self._entries)

  def __contains__(self, address: str) -> bool:
    return self.contains(address)


class EligibilityDecision:
  """Result of applying an :class:`EligibilityPolicy` to an artifact.

  A decision is always object-level eligible when an artifact can be served,
  but some of its labels may have been hidden. The hidden labels and the human
  readable reasons are kept for the audit log instead of being silently
  dropped.
  """

  def __init__(
      self,
      visible_labels: typing.List[Label],
      hidden_labels: typing.List[Label],
      reasons: typing.List[str],
      mode: QuerySource,
  ):
    self._visible_labels = list(visible_labels)
    self._hidden_labels = list(hidden_labels)
    self._reasons = list(reasons)
    self._mode = mode

  @property
  def visible_labels(self) -> typing.List[Label]:
    return list(self._visible_labels)

  @property
  def hidden_labels(self) -> typing.List[Label]:
    return list(self._hidden_labels)

  @property
  def hidden_label_names(self) -> typing.List[str]:
    return [label.name for label in self._hidden_labels]

  @property
  def reasons(self) -> typing.List[str]:
    return list(self._reasons)

  @property
  def mode(self) -> QuerySource:
    return self._mode

  @property
  def eligible(self) -> bool:
    """Whether the artifact itself can be served to the identity."""
    return True


class EligibilityPolicy:
  """Decides which labels an identity can read.

  Ordinary labels are visible under every subscription. Internal labels are
  only readable by the subscriptions listed in ``internal_subscriptions``.
  Offline cached artifacts additionally pass a transfer-clock check: an
  internal label cached before the current identity's subscription became
  effective, or cached under a different identity, is hidden even when the
  current subscription would otherwise allow internal labels.

  :param internal_subscriptions: Subscriptions allowed to read internal
    labels from live surrogate results.
  """

  def __init__(
      self,
      internal_subscriptions: typing.Optional[
          typing.Iterable[Subscription]
      ] = None,
  ):
    if internal_subscriptions is None:
      internal_subscriptions = (Subscription.PERSONAL, Subscription.TEAM)
    self._internal_subscriptions = frozenset(internal_subscriptions)

  @property
  def internal_subscriptions(self) -> typing.FrozenSet[Subscription]:
    return self._internal_subscriptions

  def _subscription_allows_internal(self, identity: Identity) -> bool:
    return identity.subscription in self._internal_subscriptions

  def check_live(
      self, identity: Identity, artifact: QueryArtifact
  ) -> EligibilityDecision:
    """Checks a freshly fetched live surrogate artifact.

    Live content is produced for the current identity, so only the current
    subscription plan governs label visibility; cache provenance and the
    transfer clock do not apply.
    """
    visible_labels = []
    hidden_labels = []
    reasons = []
    for label in artifact.labels:
      if not label.is_internal:
        visible_labels.append(label)
      elif self._subscription_allows_internal(identity):
        visible_labels.append(label)
      else:
        hidden_labels.append(label)
        reasons.append(
            f"internal label '{label.name}' is not available to "
            f"{identity.subscription.value} subscription {identity.id}"
        )
    return EligibilityDecision(
        visible_labels, hidden_labels, reasons, QuerySource.LIVE)

  def check_cached(
      self, identity: Identity, artifact: QueryArtifact
  ) -> EligibilityDecision:
    """Checks an offline cached artifact against the transfer clock.

    Internal labels are hidden when any of the following holds: the current
    subscription cannot read internal labels, the artifact was cached by a
    different identity, or it predates the identity's latest subscription
    transfer. Ordinary labels survive every cache reuse.
    """
    visible_labels = []
    hidden_labels = []
    reasons = []
    for label in artifact.labels:
      if not label.is_internal:
        visible_labels.append(label)
        continue
      label_hidden = False
      if not self._subscription_allows_internal(identity):
        label_hidden = True
        reasons.append(
            f"internal label '{label.name}' is not available to "
            f"{identity.subscription.value} subscription {identity.id}"
        )
      if not identity.owns(artifact.owner_id):
        label_hidden = True
        reasons.append(
            f"internal label '{label.name}' was cached for identity "
            f"{artifact.owner_id}, not for {identity.id}"
        )
      if identity.is_pre_transfer(artifact.fetched_at):
        label_hidden = True
        reasons.append(
            f"internal label '{label.name}' comes from a pre-transfer "
            "cache entry and must be re-fetched under the new identity"
        )
      if label_hidden:
        hidden_labels.append(label)
      else:
        visible_labels.append(label)
    return EligibilityDecision(
        visible_labels, hidden_labels, reasons, QuerySource.CACHE)


class AuditEvent:
  """One entry in the :class:`AuditLog`.

  Every query, cache fallback and refresh performed through the controlled
  view produces an event. Refresh events additionally capture the previous
  cache provenance so that the audit side can explain where the new content
  came from and which internal labels were withheld and why.
  """

  def __init__(
      self,
      action: QuerySource,
      identity_id: str,
      address: str,
      object_identity: typing.Optional[ObjectIdentity] = None,
      visible_labels: typing.Optional[typing.List[str]] = None,
      hidden_labels: typing.Optional[typing.List[str]] = None,
      reasons: typing.Optional[typing.List[str]] = None,
      previous_source: typing.Optional[str] = None,
      previous_owner_id: typing.Optional[str] = None,
      previous_fetched_at: typing.Optional[float] = None,
      occurred_at: typing.Optional[float] = None,
      detail: typing.Optional[str] = None,
  ):
    self._action = action
    self._identity_id = identity_id
    self._address = address
    self._object_identity = object_identity
    self._visible_labels = list(visible_labels or [])
    self._hidden_labels = list(hidden_labels or [])
    self._reasons = list(reasons or [])
    self._previous_source = previous_source
    self._previous_owner_id = previous_owner_id
    self._previous_fetched_at = previous_fetched_at
    self._occurred_at = occurred_at
    self._detail = detail

  @property
  def action(self) -> QuerySource:
    return self._action

  @property
  def identity_id(self) -> str:
    return self._identity_id

  @property
  def address(self) -> str:
    return self._address

  @property
  def object_identity(self) -> typing.Optional[ObjectIdentity]:
    return self._object_identity

  @property
  def visible_labels(self) -> typing.List[str]:
    return list(self._visible_labels)

  @property
  def hidden_labels(self) -> typing.List[str]:
    return list(self._hidden_labels)

  @property
  def reasons(self) -> typing.List[str]:
    return list(self._reasons)

  @property
  def previous_source(self) -> typing.Optional[str]:
    return self._previous_source

  @property
  def previous_owner_id(self) -> typing.Optional[str]:
    return self._previous_owner_id

  @property
  def previous_fetched_at(self) -> typing.Optional[float]:
    return self._previous_fetched_at

  @property
  def occurred_at(self) -> typing.Optional[float]:
    return self._occurred_at

  @property
  def detail(self) -> typing.Optional[str]:
    return self._detail

  def to_dict(self) -> typing.Dict:
    """Returns a serializable representation of the event."""
    return {
        "action": self._action.value,
        "identity_id": self._identity_id,
        "address": self._address,
        "object_identity": (
            self._object_identity.to_dict()
            if self._object_identity else None
        ),
        "visible_labels": list(self._visible_labels),
        "hidden_labels": list(self._hidden_labels),
        "reasons": list(self._reasons),
        "previous_source": self._previous_source,
        "previous_owner_id": self._previous_owner_id,
        "previous_fetched_at": self._previous_fetched_at,
        "occurred_at": self._occurred_at,
        "detail": self._detail,
    }

  def __repr__(self) -> str:
    return (
        "<vt.controlled.AuditEvent "
        f"{self._action.value} {self._address}>"
    )


class AuditLog:
  """Append-only log of the decisions made by a :class:`ControlledQueryView`."""

  def __init__(self):
    self._events: typing.List[AuditEvent] = []

  def record(self, event: AuditEvent) -> None:
    """Appends an event to the log."""
    self._events.append(event)

  @property
  def events(self) -> typing.List[AuditEvent]:
    """All recorded events, oldest first."""
    return list(self._events)

  def for_address(self, address: str) -> typing.List[AuditEvent]:
    """Returns the recorded events that touch a given address."""
    return [event for event in self._events if event.address == address]

  def for_identity(self, identity_id: str) -> typing.List[AuditEvent]:
    """Returns the recorded events performed by a given identity."""
    return [
        event for event in self._events
        if event.identity_id == identity_id
    ]

  def clear(self) -> None:
    """Removes every recorded event."""
    self._events.clear()

  def __len__(self) -> int:
    return len(self._events)


class LiveSurrogate:
  """Abstract real-time surrogate used to refresh query addresses.

  Concrete implementations talk to the live VT API (or a test double) and
  return a :class:`QueryArtifact` describing the current state of an address.
  The controlled view owns the clock, identity and provenance metadata stored
  alongside the returned content.
  """

  async def fetch_async(
      self, identity: Identity, address: str
  ) -> QueryArtifact:
    """Fetches the current artifact for an address.

    Subclasses must override this coroutine. The returned artifact's owner
    and fetch timestamp are ignored; the controlled view stamps every live
    result with the current identity and clock before caching it.
    """
    raise NotImplementedError(
        "LiveSurrogate subclasses must implement fetch_async")

  def fetch(self, identity: Identity, address: str) -> QueryArtifact:
    """Synchronous wrapper around :meth:`fetch_async`."""
    return make_sync(self.fetch_async(identity, address))


class CallableLiveSurrogate(LiveSurrogate):
  """Live surrogate backed by a user-provided callable.

  The callable receives the active :class:`Identity` and the query address.
  It may return either a :class:`QueryArtifact` or an awaitable resolving to
  one, which makes the class equally useful in synchronous tests and real
  asynchronous integrations.
  """

  def __init__(
      self,
      fetcher: typing.Callable[[Identity, str], typing.Any],
  ):
    self._fetcher = fetcher

  async def fetch_async(
      self, identity: Identity, address: str
  ) -> QueryArtifact:
    result = self._fetcher(identity, address)
    if hasattr(result, "__await__"):
      result = await result
    if not isinstance(result, QueryArtifact):
      raise TypeError(
          "live surrogate must return a QueryArtifact, got "
          f"{type(result).__name__}"
      )
    return result


class ViewResult:
  """Sanitized artifact returned by :class:`ControlledQueryView`.

  The result bundles the visible-only artifact with the eligibility decision
  and the source that produced it, so callers can tell live content, offline
  cache content and explicit refreshes apart without inspecting the cache.
  """

  def __init__(
      self,
      artifact: QueryArtifact,
      decision: EligibilityDecision,
      source: QuerySource,
  ):
    self._artifact = artifact
    self._decision = decision
    self._source = source

  @property
  def artifact(self) -> QueryArtifact:
    return self._artifact

  @property
  def decision(self) -> EligibilityDecision:
    return self._decision

  @property
  def source(self) -> QuerySource:
    return self._source

  @property
  def labels(self) -> typing.List[Label]:
    return self._decision.visible_labels

  @property
  def label_names(self) -> typing.List[str]:
    return [label.name for label in self._decision.visible_labels]

  @property
  def hidden_label_names(self) -> typing.List[str]:
    return self._decision.hidden_label_names

  @property
  def is_from_cache(self) -> bool:
    return self._source == QuerySource.CACHE

  @property
  def is_from_live(self) -> bool:
    return self._source in (QuerySource.LIVE, QuerySource.REFRESH)


class ControlledQueryView:
  """Local controlled view enforcing label visibility across a transfer.

  The view associates four concerns that must stay together when an analyst
  moves from one subscription to another:

  * the cache provenance (which identity fetched an artifact and when);
  * the object identity behind a possibly reused query address;
  * the label visibility granted by the current subscription;
  * the transfer clock that marks pre- and post-transfer cache entries.

  Live surrogate results and offline cached artifacts go through different
  eligibility checks: live content is evaluated against the current
  subscription only, while cached content also proves that its internal labels
  were fetched by the current identity after the latest transfer.

  :param identity: Current analyst identity, including its transfer clock.
  :param cache: Local artifact cache shared across identity changes.
  :param audit_log: Audit log receiving every query and refresh decision.
  :param policy: Eligibility policy used to filter labels.
  :param live_surrogate: Optional real-time source used for live queries and
    refreshes. When absent, only offline cache reads are possible.
  :param clock: Zero-argument callable returning the current UNIX timestamp.
  """

  def __init__(
      self,
      identity: Identity,
      cache: ArtifactCache,
      audit_log: typing.Optional[AuditLog] = None,
      policy: typing.Optional[EligibilityPolicy] = None,
      live_surrogate: typing.Optional[LiveSurrogate] = None,
      clock: typing.Callable[[], float] = time.time,
  ):
    self._identity = identity
    self._cache = cache
    self._policy = (
        policy if policy is not None else EligibilityPolicy())
    self._audit_log = (
        audit_log if audit_log is not None else AuditLog())
    self._live_surrogate = live_surrogate
    self._clock = clock

  @property
  def identity(self) -> Identity:
    return self._identity

  @property
  def cache(self) -> ArtifactCache:
    return self._cache

  @property
  def audit_log(self) -> AuditLog:
    return self._audit_log

  @property
  def live_surrogate(self) -> typing.Optional[LiveSurrogate]:
    return self._live_surrogate

  def _audit(
      self,
      action: QuerySource,
      address: str,
      decision: EligibilityDecision,
      object_identity: typing.Optional[ObjectIdentity],
      detail: typing.Optional[str] = None,
      previous: typing.Optional[QueryArtifact] = None,
  ) -> None:
    self._audit_log.record(
        AuditEvent(
            action=action,
            identity_id=self._identity.id,
            address=address,
            object_identity=object_identity,
            visible_labels=[label.name for label in decision.visible_labels],
            hidden_labels=decision.hidden_label_names,
            reasons=decision.reasons,
            previous_source=(
                QuerySource.CACHE.value if previous is not None else None
            ),
            previous_owner_id=(
                previous.owner_id if previous is not None else None
            ),
            previous_fetched_at=(
                previous.fetched_at if previous is not None else None
            ),
            occurred_at=self._clock(),
            detail=detail,
        )
    )

  def _sanitize(
      self,
      artifact: QueryArtifact,
      decision: EligibilityDecision,
      source: QuerySource,
  ) -> ViewResult:
    sanitized = artifact.with_labels(decision.visible_labels)
    return ViewResult(sanitized, decision, source)

  async def _serve_cached_async(
      self, address: str
  ) -> ViewResult:
    artifact = self._cache.get(address)
    if artifact is None:
      raise CacheMissError(
          f"no cached artifact for address '{address}'")
    decision = self._policy.check_cached(self._identity, artifact)
    self._audit(
        QuerySource.CACHE, address, decision,
        artifact.object_identity)
    return self._sanitize(artifact, decision, QuerySource.CACHE)

  def _stamp_live(self, artifact: QueryArtifact) -> QueryArtifact:
    return QueryArtifact(
        artifact.address,
        artifact.object_identity,
        artifact.labels,
        owner_id=self._identity.id,
        fetched_at=self._clock(),
        payload=copy.deepcopy(artifact.payload),
    )

  async def query_async(
      self, address: str, offline: bool = False
  ) -> ViewResult:
    """Queries an address through the controlled view.

    With a live surrogate the view fetches fresh content, stamps it with the
    current identity and clock, caches it and applies the live eligibility
    rules. If the surrogate fails, or ``offline`` is True, the view falls
    back to the offline cache and applies the stricter cache rules.

    :param address: Query address, also used as the cache key.
    :param offline: When True, skip the surrogate and read the cache only.
    :raises LiveSurrogateUnavailableError: No surrogate is configured and
      the address is not cached (or ``offline`` was requested on a miss).
    """
    if offline or self._live_surrogate is None:
      return await self._serve_cached_async(address)

    try:
      fetched = await self._live_surrogate.fetch_async(
          self._identity, address)
    except Exception as exc:  # pylint: disable=broad-except
      cached = self._cache.get(address)
      if cached is None:
        raise LiveSurrogateUnavailableError(
            "live surrogate failed and no cached artifact exists for "
            f"address '{address}': {exc}"
        ) from exc
      decision = self._policy.check_cached(self._identity, cached)
      self._audit(
          QuerySource.CACHE, address, decision,
          cached.object_identity,
          detail=f"live surrogate unavailable, served from cache: {exc}")
      return self._sanitize(cached, decision, QuerySource.CACHE)

    artifact = self._stamp_live(fetched)
    self._cache.put(artifact)
    decision = self._policy.check_live(self._identity, artifact)
    self._audit(
        QuerySource.LIVE, address, decision, artifact.object_identity)
    return self._sanitize(artifact, decision, QuerySource.LIVE)

  def query(self, address: str, offline: bool = False) -> ViewResult:
    """Synchronous wrapper around :meth:`query_async`."""
    return make_sync(self.query_async(address, offline=offline))

  async def get_cached_async(self, address: str) -> ViewResult:
    """Serves an address exclusively from the offline cache.

    Cache eligibility always applies, regardless of the subscription that
    originally populated the entry.

    :raises CacheMissError: The address has no cached artifact.
    """
    return await self._serve_cached_async(address)

  def get_cached(self, address: str) -> ViewResult:
    """Synchronous wrapper around :meth:`get_cached_async`."""
    return make_sync(self.get_cached_async(address))

  async def refresh_async(self, address: str) -> ViewResult:
    """Refreshes a previously cached address under the current identity.

    The old cache entry is used only to verify object identity: when the
    surrogate resolves the same address to a different object an
    :class:`ObjectMismatchError` is raised and the cache is left untouched.
    On success the new content replaces the old entry, is stamped with the
    current identity and clock, and the audit event records the previous
    entry's owner and fetch time so the refresh source stays explainable.

    :raises LiveSurrogateUnavailableError: No live surrogate is configured.
    :raises CacheMissError: There is no old entry to refresh for the address.
    :raises ObjectMismatchError: The refreshed object identity differs from
      the cached one.
    """
    if self._live_surrogate is None:
      raise LiveSurrogateUnavailableError(
          "a live surrogate is required to refresh an address")

    previous = self._cache.get(address)
    if previous is None:
      raise CacheMissError(
          f"cannot refresh address '{address}': no cached artifact")

    fetched = await self._live_surrogate.fetch_async(
        self._identity, address)
    if not previous.object_identity.matches(fetched.object_identity):
      raise ObjectMismatchError(
          f"address '{address}' now resolves to "
          f"{fetched.object_identity!r}, expected "
          f"{previous.object_identity!r}")

    artifact = self._stamp_live(fetched)
    self._cache.put(artifact)
    decision = self._policy.check_live(self._identity, artifact)
    self._audit(
        QuerySource.REFRESH, address, decision,
        artifact.object_identity, previous=previous)
    return self._sanitize(artifact, decision, QuerySource.REFRESH)

  def refresh(self, address: str) -> ViewResult:
    """Synchronous wrapper around :meth:`refresh_async`."""
    return make_sync(self.refresh_async(address))
