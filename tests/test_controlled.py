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

"""Tests for the local controlled query view."""

import pytest

from vt import ArtifactCache
from vt import AuditLog
from vt import CallableLiveSurrogate
from vt import CacheMissError
from vt import ControlledQueryView
from vt import EligibilityPolicy
from vt import Identity
from vt import Label
from vt import LabelVisibility
from vt import LiveSurrogate
from vt import LiveSurrogateUnavailableError
from vt import ObjectIdentity
from vt import ObjectMismatchError
from vt import QueryArtifact
from vt import QuerySource
from vt import Subscription


ADDRESS = "/files/abc/report"
OBJECT_ID = ObjectIdentity("file", "abc")
INTERNAL_LABEL = Label(
    "threat_intel", LabelVisibility.INTERNAL, {"confidence": 0.9})
NORMAL_LABEL = Label("public_tag", LabelVisibility.NORMAL, "clean")

# The personal analyst cached the report before the transfer; the team
# identity became effective at timestamp 100.
TRANSFER_AT = 100.0
OLD_FETCH_AT = 50.0
NEW_FETCH_AT = 150.0


class FakeClock:
  """Deterministic clock used instead of time.time in the view."""

  def __init__(self, now=NEW_FETCH_AT):
    self._now = now

  def __call__(self):
    return self._now


class FailingSurrogate(LiveSurrogate):
  """Live surrogate that always fails, exercising the cache fallback."""

  async def fetch_async(self, identity, address):
    raise RuntimeError("network down")


def personal_identity():
  return Identity("analyst-1", Subscription.PERSONAL, TRANSFER_AT)


def team_identity():
  return Identity("analyst-2", Subscription.TEAM, TRANSFER_AT)


def old_cached_artifact(owner_id="analyst-1"):
  return QueryArtifact(
      ADDRESS,
      OBJECT_ID,
      labels=[NORMAL_LABEL, INTERNAL_LABEL],
      owner_id=owner_id,
      fetched_at=OLD_FETCH_AT,
      payload={"raw": "report"},
  )


def fresh_artifact(labels=None, object_identity=None):
  return QueryArtifact(
      ADDRESS,
      object_identity or OBJECT_ID,
      labels=labels or [NORMAL_LABEL, INTERNAL_LABEL],
      owner_id="surrogate-ignores-this",
      fetched_at=0.0,
      payload={"raw": "fresh"},
  )


def view(identity, cache, policy=None, live_surrogate=None, clock=None):
  return ControlledQueryView(
      identity,
      cache,
      audit_log=AuditLog(),
      policy=policy,
      live_surrogate=live_surrogate,
      clock=clock or FakeClock(),
  )


def test_pre_transfer_internal_label_hidden_from_new_team_identity():
  cache = ArtifactCache()
  cache.put(old_cached_artifact())

  controlled = view(team_identity(), cache)
  result = controlled.get_cached(ADDRESS)

  assert result.is_from_cache
  assert result.label_names == ["public_tag"]
  assert result.hidden_label_names == ["threat_intel"]
  reasons = result.decision.reasons
  assert any("cached for identity analyst-1" in r for r in reasons)
  assert any("pre-transfer" in r for r in reasons)

  event = controlled.audit_log.events[0]
  assert event.action == QuerySource.CACHE
  assert event.identity_id == "analyst-2"
  assert event.visible_labels == ["public_tag"]
  assert event.hidden_labels == ["threat_intel"]
  assert event.object_identity == OBJECT_ID


def test_normal_label_remains_visible_under_both_subscriptions():
  cache = ArtifactCache()
  cache.put(old_cached_artifact())

  team_view = view(team_identity(), cache)
  result = team_view.get_cached(ADDRESS)
  assert "public_tag" in result.label_names

  personal_view = view(personal_identity(), cache)
  result = personal_view.get_cached(ADDRESS)
  assert "public_tag" in result.label_names


def test_cache_reuse_never_mutates_stored_artifact():
  cache = ArtifactCache()
  cache.put(old_cached_artifact())

  controlled = view(team_identity(), cache)
  controlled.get_cached(ADDRESS)

  stored = cache.get(ADDRESS)
  assert [label.name for label in stored.labels] == [
      "public_tag", "threat_intel"]
  assert stored.owner_id == "analyst-1"
  assert stored.fetched_at == OLD_FETCH_AT


def test_internal_label_visible_from_post_transfer_owned_cache():
  cache = ArtifactCache()
  cache.put(
      QueryArtifact(
          ADDRESS,
          OBJECT_ID,
          labels=[NORMAL_LABEL, INTERNAL_LABEL],
          owner_id="analyst-2",
          fetched_at=NEW_FETCH_AT,
      )
  )

  controlled = view(team_identity(), cache)
  result = controlled.get_cached(ADDRESS)

  assert result.label_names == ["public_tag", "threat_intel"]
  assert result.hidden_label_names == []


def test_transfer_clock_boundary_uses_strict_less_than():
  cache = ArtifactCache()
  cache.put(
      QueryArtifact(
          ADDRESS,
          OBJECT_ID,
          labels=[INTERNAL_LABEL],
          owner_id="analyst-2",
          fetched_at=TRANSFER_AT,
      )
  )

  controlled = view(team_identity(), cache)
  result = controlled.get_cached(ADDRESS)
  assert result.label_names == ["threat_intel"]


def test_foreign_owned_cache_hides_internal_label_even_after_transfer():
  cache = ArtifactCache()
  cache.put(old_cached_artifact(owner_id="analyst-1"))

  identity = Identity("analyst-2", Subscription.TEAM, NEW_FETCH_AT)
  controlled = view(identity, cache)
  result = controlled.get_cached(ADDRESS)

  assert result.hidden_label_names == ["threat_intel"]
  assert "cached for identity analyst-1" in result.decision.reasons[0]


def test_live_surrogate_uses_subscription_eligibility_only():
  cache = ArtifactCache()
  surrogate = CallableLiveSurrogate(
      lambda identity, address: fresh_artifact())
  controlled = view(
      team_identity(), cache, live_surrogate=surrogate)

  result = controlled.query(ADDRESS)

  assert result.is_from_live
  assert result.source == QuerySource.LIVE
  assert result.label_names == ["public_tag", "threat_intel"]

  stored = cache.get(ADDRESS)
  assert stored.owner_id == "analyst-2"
  assert stored.fetched_at == NEW_FETCH_AT
  event = controlled.audit_log.events[0]
  assert event.action == QuerySource.LIVE
  assert event.hidden_labels == []


def test_live_surrogate_hides_internal_label_for_restricted_policy():
  cache = ArtifactCache()
  policy = EligibilityPolicy(
      internal_subscriptions=[Subscription.PERSONAL])
  surrogate = CallableLiveSurrogate(
      lambda identity, address: fresh_artifact())
  controlled = view(
      team_identity(), cache, policy=policy, live_surrogate=surrogate)

  result = controlled.query(ADDRESS)

  assert result.label_names == ["public_tag"]
  assert result.hidden_label_names == ["threat_intel"]
  assert "team subscription" in result.decision.reasons[0]


def test_refresh_stamps_new_identity_and_records_provenance():
  cache = ArtifactCache()
  cache.put(old_cached_artifact())
  surrogate = CallableLiveSurrogate(
      lambda identity, address: fresh_artifact())
  controlled = view(
      team_identity(), cache, live_surrogate=surrogate)

  result = controlled.refresh(ADDRESS)

  assert result.source == QuerySource.REFRESH
  assert result.label_names == ["public_tag", "threat_intel"]
  stored = cache.get(ADDRESS)
  assert stored.owner_id == "analyst-2"
  assert stored.fetched_at == NEW_FETCH_AT

  event = controlled.audit_log.events[0]
  assert event.action == QuerySource.REFRESH
  assert event.previous_source == QuerySource.CACHE.value
  assert event.previous_owner_id == "analyst-1"
  assert event.previous_fetched_at == OLD_FETCH_AT


def test_refresh_rejects_reused_address_pointing_to_new_object():
  cache = ArtifactCache()
  cache.put(old_cached_artifact())
  replacement = fresh_artifact(
      object_identity=ObjectIdentity("file", "different"))
  surrogate = CallableLiveSurrogate(
      lambda identity, address: replacement)
  controlled = view(
      team_identity(), cache, live_surrogate=surrogate)

  with pytest.raises(ObjectMismatchError):
    controlled.refresh(ADDRESS)

  # The stale entry must remain untouched when the identity changes.
  stored = cache.get(ADDRESS)
  assert stored.object_identity == OBJECT_ID
  assert stored.owner_id == "analyst-1"
  assert stored.fetched_at == OLD_FETCH_AT
  assert controlled.audit_log.events == []


def test_refresh_requires_existing_cache_entry():
  surrogate = CallableLiveSurrogate(
      lambda identity, address: fresh_artifact())
  controlled = view(
      team_identity(), ArtifactCache(), live_surrogate=surrogate)

  with pytest.raises(CacheMissError):
    controlled.refresh(ADDRESS)


def test_refresh_without_surrogate_raises():
  cache = ArtifactCache()
  cache.put(old_cached_artifact())
  controlled = view(team_identity(), cache)

  with pytest.raises(LiveSurrogateUnavailableError):
    controlled.refresh(ADDRESS)


def test_query_falls_back_to_cache_with_strict_cache_eligibility():
  cache = ArtifactCache()
  cache.put(old_cached_artifact())
  controlled = view(
      team_identity(), cache, live_surrogate=FailingSurrogate())

  result = controlled.query(ADDRESS)

  assert result.is_from_cache
  assert result.label_names == ["public_tag"]
  assert result.hidden_label_names == ["threat_intel"]
  event = controlled.audit_log.events[0]
  assert event.action == QuerySource.CACHE
  assert "network down" in event.detail


def test_query_without_surrogate_serves_cache_offline():
  cache = ArtifactCache()
  cache.put(old_cached_artifact())
  controlled = view(team_identity(), cache)

  result = controlled.query(ADDRESS, offline=True)
  assert result.is_from_cache

  with pytest.raises(CacheMissError):
    controlled.get_cached("/files/missing/report")


def test_live_failure_without_cache_raises_unavailable():
  controlled = view(
      team_identity(), ArtifactCache(), live_surrogate=FailingSurrogate())
  with pytest.raises(LiveSurrogateUnavailableError):
    controlled.query(ADDRESS)


def test_audit_log_can_be_filtered_by_address_and_identity():
  cache = ArtifactCache()
  cache.put(old_cached_artifact())
  audit_log = AuditLog()
  controlled = ControlledQueryView(
      team_identity(), cache, audit_log=audit_log, clock=FakeClock())

  controlled.get_cached(ADDRESS)

  assert controlled.audit_log is audit_log
  assert len(audit_log) == 1
  assert controlled.audit_log.for_address(ADDRESS)[0].address == ADDRESS
  assert controlled.audit_log.for_identity("analyst-2")
  assert controlled.audit_log.for_identity("analyst-1") == []


def test_artifact_and_label_round_trip_through_dict():
  artifact = old_cached_artifact()
  restored = QueryArtifact.from_dict(artifact.to_dict())

  assert restored.address == artifact.address
  assert restored.object_identity == artifact.object_identity
  assert restored.labels == artifact.labels
  assert restored.owner_id == artifact.owner_id
  assert restored.fetched_at == artifact.fetched_at
  assert restored.payload == artifact.payload
  assert restored.to_dict() == artifact.to_dict()


@pytest.mark.asyncio
async def test_async_query_and_refresh_paths():
  cache = ArtifactCache()
  cache.put(old_cached_artifact())
  surrogate = CallableLiveSurrogate(
      lambda identity, address: fresh_artifact())
  controlled = view(
      team_identity(), cache, live_surrogate=surrogate)

  cached_result = await controlled.get_cached_async(ADDRESS)
  assert cached_result.is_from_cache
  assert cached_result.label_names == ["public_tag"]

  refreshed = await controlled.refresh_async(ADDRESS)
  assert refreshed.source == QuerySource.REFRESH
  assert refreshed.label_names == ["public_tag", "threat_intel"]

  live_result = await controlled.query_async(ADDRESS)
  assert live_result.source == QuerySource.LIVE
