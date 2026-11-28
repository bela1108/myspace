"""Event-sourced, offline merge for source risk labels and manual reviews.

The merge is deliberately append-only. Source corrections withdraw observations,
but they never delete the observations or the manual decisions that referenced
them. Every prefix of the event log can be materialized again, which makes prior
approval results auditable and reproducible.

Supported events:

* ``source_observation`` adds one observation, or a batch in ``observations``.
* ``manual_review`` records a decision and the evidence behind it.
* ``source_correction`` withdraws observations and optionally adds replacements.

Events are sorted by their positive integer ``sequence``. ``event_id`` defaults
to ``event-<sequence>``, but explicitly supplied IDs must be unique.
"""

import argparse
import copy
import json
import sys
import typing


__all__ = [
    "MergeError",
    "SCHEMA_VERSION",
    "load_events",
    "main",
    "merge_events",
    "replay_events",
    "state_at",
]


SCHEMA_VERSION = 1

_EVENT_TYPES = {
    "source_observation",
    "manual_review",
    "source_correction",
}

_EVENT_ENVELOPE_FIELDS = {
    "type",
    "event_id",
    "sequence",
    "occurred_at",
}


class MergeError(ValueError):
  """Raised when an event log cannot be merged deterministically."""


def _non_empty_string(value: typing.Any, field: str) -> str:
  if not isinstance(value, str) or not value.strip():
    raise MergeError("%s must be a non-empty string" % field)
  return value


def _has_content(value: typing.Any) -> bool:
  if value is None:
    return False
  if isinstance(value, str):
    return bool(value.strip())
  if isinstance(value, (list, dict, tuple, set)):
    return bool(value)
  return True


def _id_list(
    value: typing.Any, field: str, allow_empty: bool = False
) -> typing.List[str]:
  if isinstance(value, str):
    values = [value]
  elif isinstance(value, (list, tuple)):
    values = list(value)
  else:
    raise MergeError("%s must be a string or a list of strings" % field)

  result = []
  for item in values:
    result.append(_non_empty_string(item, "%s item" % field))
  result = list(dict.fromkeys(result))
  if not result and not allow_empty:
    raise MergeError("%s must not be empty" % field)
  return result


def _normalize_events(events: typing.Any) -> typing.List[typing.Dict]:
  if not isinstance(events, list):
    raise MergeError("event log must be a list")

  normalized = []
  for index, raw_event in enumerate(events):
    if not isinstance(raw_event, dict):
      raise MergeError("event at position %d must be an object" % index)

    event = copy.deepcopy(raw_event)
    sequence = event.get("sequence", index + 1)
    if isinstance(sequence, bool) or not isinstance(sequence, int):
      raise MergeError("sequence must be a positive integer")
    if sequence <= 0:
      raise MergeError("sequence must be a positive integer")

    event["sequence"] = sequence
    event_id = event.get("event_id", "event-%d" % sequence)
    event["event_id"] = _non_empty_string(event_id, "event_id")

    event_type = event.get("type")
    if event_type not in _EVENT_TYPES:
      raise MergeError(
          "unsupported event type %r in %s" % (event_type, event["event_id"])
      )
    normalized.append(event)

  sequences = [event["sequence"] for event in normalized]
  if len(sequences) != len(set(sequences)):
    raise MergeError("event sequences must be unique")

  event_ids = [event["event_id"] for event in normalized]
  if len(event_ids) != len(set(event_ids)):
    raise MergeError("event_ids must be unique")

  return sorted(normalized, key=lambda event: event["sequence"])


def _observation_payload(raw: typing.Any) -> typing.Dict:
  if not isinstance(raw, dict):
    raise MergeError("observation must be an object")
  payload = copy.deepcopy(raw)
  for field in _EVENT_ENVELOPE_FIELDS | {"observations", "replacement",
                                         "replacements"}:
    payload.pop(field, None)
  return payload


def _review_payload(raw: typing.Dict) -> typing.Dict:
  payload = copy.deepcopy(raw)
  control_fields = _EVENT_ENVELOPE_FIELDS | {
      "sample_id",
      "review_id",
      "decision",
      "reviewer",
      "evidence",
      "observation_ids",
      "covers",
      "supersedes_review_id",
      "re_review_of",
      "supersedes",
  }
  for field in control_fields:
    payload.pop(field, None)
  return payload


def _correction_payload(raw: typing.Dict) -> typing.Dict:
  payload = copy.deepcopy(raw)
  for field in _EVENT_ENVELOPE_FIELDS:
    payload.pop(field, None)
  return payload


def _new_state() -> typing.Dict:
  return {
      "observations": {},
      "reviews": {},
      "corrections": {},
      "samples": set(),
  }


def _add_observation(
    state: typing.Dict,
    raw: typing.Any,
    default_sample_id: typing.Optional[str],
    event: typing.Dict,
    replaces: typing.Optional[typing.List[str]] = None,
) -> None:
  payload = _observation_payload(raw)

  sample_id = payload.get("sample_id", default_sample_id)
  sample_id = _non_empty_string(sample_id, "sample_id")
  observation_id = _non_empty_string(
      payload.get("observation_id"), "observation_id"
  )
  risk = _non_empty_string(payload.get("risk"), "risk")

  if observation_id in state["observations"]:
    raise MergeError("duplicate observation_id %s" % observation_id)

  payload["sample_id"] = sample_id
  payload["observation_id"] = observation_id
  payload["risk"] = risk

  record = {
      "data": payload,
      "sample_id": sample_id,
      "observation_id": observation_id,
      "status": "active",
      "created_at_sequence": event["sequence"],
      "created_at_event_id": event["event_id"],
      "withdrawn_by": None,
      "withdrawal_reason": None,
      "replaces": list(replaces or []),
  }
  state["observations"][observation_id] = record
  state["samples"].add(sample_id)


def _apply_source_observation(state: typing.Dict, event: typing.Dict) -> None:
  observations = event.get("observations")
  if observations is None:
    _add_observation(state, event, event.get("sample_id"), event)
    return

  if not isinstance(observations, list) or not observations:
    raise MergeError("observations must be a non-empty list")
  for observation in observations:
    _add_observation(state, observation, event.get("sample_id"), event)


def _apply_manual_review(state: typing.Dict, event: typing.Dict) -> None:
  sample_id = _non_empty_string(event.get("sample_id"), "sample_id")
  review_id = _non_empty_string(event.get("review_id"), "review_id")
  decision = _non_empty_string(event.get("decision"), "decision")
  reviewer = event.get("reviewer")
  if reviewer is not None:
    reviewer = _non_empty_string(reviewer, "reviewer")
  if not _has_content(event.get("evidence")):
    raise MergeError("manual_review %s must include evidence" % review_id)
  if review_id in state["reviews"]:
    raise MergeError("duplicate review_id %s" % review_id)

  supersedes_value = event.get(
      "supersedes_review_id", event.get("re_review_of", event.get("supersedes"))
  )
  supersedes = []
  if supersedes_value is not None:
    supersedes = _id_list(supersedes_value, "supersedes_review_id", True)

  observation_value = event.get("observation_ids", event.get("covers"))
  if observation_value is None:
    covered = [
        observation_id
        for observation_id, record in state["observations"].items()
        if record["sample_id"] == sample_id and record["status"] == "active"
    ]
  else:
    covered = _id_list(observation_value, "observation_ids", True)

  if not covered and not supersedes:
    raise MergeError(
        "manual_review %s must cover an active observation" % review_id
    )

  for observation_id in covered:
    record = state["observations"].get(observation_id)
    if record is None:
      raise MergeError(
          "manual_review %s references unknown observation %s"
          % (review_id, observation_id)
      )
    if record["sample_id"] != sample_id:
      raise MergeError(
          "manual_review %s mixes observations from different samples"
          % review_id
      )
    if record["status"] != "active":
      raise MergeError(
          "manual_review %s cannot cover withdrawn observation %s"
          % (review_id, observation_id)
      )

  payload = _review_payload(event)
  payload["sample_id"] = sample_id
  payload["review_id"] = review_id
  payload["decision"] = decision
  payload["evidence"] = copy.deepcopy(event["evidence"])
  if reviewer is not None:
    payload["reviewer"] = reviewer

  record = {
      "data": payload,
      "sample_id": sample_id,
      "review_id": review_id,
      "decision": decision,
      "reviewer": reviewer,
      "evidence": copy.deepcopy(event["evidence"]),
      "covered_observation_ids": covered,
      "at_sequence": event["sequence"],
      "at_event_id": event["event_id"],
      "status": "current",
      "status_reason": "review is current",
      "invalidated_by_corrections": [],
      "invalidated_observation_ids": [],
      "supersedes": [],
      "superseded_by": None,
      "superseded_at_sequence": None,
  }

  for superseded_review_id in supersedes:
    previous = state["reviews"].get(superseded_review_id)
    if previous is None:
      raise MergeError(
          "manual_review %s supersedes unknown review %s"
          % (review_id, superseded_review_id)
      )
    if previous["sample_id"] != sample_id:
      raise MergeError(
          "manual_review %s supersedes a review from another sample"
          % review_id
      )
    if previous["superseded_by"] is not None:
      raise MergeError(
          "review %s was already superseded by %s"
          % (superseded_review_id, previous["superseded_by"])
      )
    previous["superseded_by"] = review_id
    previous["superseded_at_sequence"] = event["sequence"]
    previous["status"] = "superseded"
    previous["status_reason"] = "superseded by review %s" % review_id
    record["supersedes"].append(superseded_review_id)

  state["reviews"][review_id] = record
  state["samples"].add(sample_id)


def _apply_source_correction(state: typing.Dict, event: typing.Dict) -> None:
  correction_id = _non_empty_string(
      event.get("correction_id"), "correction_id"
  )
  if correction_id in state["corrections"]:
    raise MergeError("duplicate correction_id %s" % correction_id)

  withdraw_value = event.get(
      "withdraws", event.get("withdraw_observation_ids", event.get("retracts"))
  )
  withdraws = _id_list(withdraw_value, "withdraws")

  withdrawn_samples = set()
  for observation_id in withdraws:
    record = state["observations"].get(observation_id)
    if record is None:
      raise MergeError(
          "source_correction %s references unknown observation %s"
          % (correction_id, observation_id)
      )
    if record["status"] != "active":
      raise MergeError(
          "source_correction %s cannot withdraw inactive observation %s"
          % (correction_id, observation_id)
      )
    withdrawn_samples.add(record["sample_id"])

  sample_id = event.get("sample_id")
  if sample_id is None:
    if len(withdrawn_samples) != 1:
      raise MergeError(
          "source_correction %s must withdraw observations from one sample"
          % correction_id
      )
    sample_id = next(iter(withdrawn_samples))
  sample_id = _non_empty_string(sample_id, "sample_id")
  if withdrawn_samples != {sample_id}:
    raise MergeError(
        "source_correction %s mixes observations from different samples"
        % correction_id
    )

  payload = _correction_payload(event)
  payload["sample_id"] = sample_id
  payload["correction_id"] = correction_id
  payload["withdraws"] = withdraws
  state["corrections"][correction_id] = {
      "data": payload,
      "sample_id": sample_id,
      "correction_id": correction_id,
      "withdraws": withdraws,
      "at_sequence": event["sequence"],
      "at_event_id": event["event_id"],
  }
  state["samples"].add(sample_id)

  for observation_id in withdraws:
    record = state["observations"][observation_id]
    record["status"] = "withdrawn"
    record["withdrawn_by"] = correction_id
    record["withdrawal_reason"] = event.get("reason")

  for review in state["reviews"].values():
    affected = [
        observation_id
        for observation_id in review["covered_observation_ids"]
        if observation_id in withdraws
    ]
    if not affected:
      continue
    for observation_id in affected:
      if observation_id not in review["invalidated_observation_ids"]:
        review["invalidated_observation_ids"].append(observation_id)
    if correction_id not in review["invalidated_by_corrections"]:
      review["invalidated_by_corrections"].append(correction_id)
    if review["status"] != "superseded":
      review["status"] = "needs_re_review"
      review["status_reason"] = (
          "source correction withdrew a reviewed observation"
      )

  replacements = event.get("replacements")
  if replacements is None and "replacement" in event:
    replacements = [event["replacement"]]
  if replacements is not None:
    if not isinstance(replacements, list) or not replacements:
      raise MergeError("replacement must be an object or a non-empty list")
    for replacement in replacements:
      if not isinstance(replacement, dict):
        raise MergeError("replacement entries must be objects")
      replacement_sample = replacement.get("sample_id", sample_id)
      if replacement_sample != sample_id:
        raise MergeError(
            "source_correction %s replacement belongs to another sample"
            % correction_id
        )
      _add_observation(state, replacement, sample_id, event, withdraws)


def _apply_event(state: typing.Dict, event: typing.Dict) -> None:
  event_type = event["type"]
  if event_type == "source_observation":
    _apply_source_observation(state, event)
  elif event_type == "manual_review":
    _apply_manual_review(state, event)
  else:
    _apply_source_correction(state, event)


def _observation_view(record: typing.Dict) -> typing.Dict:
  view = copy.deepcopy(record["data"])
  view.update({
      "observation_id": record["observation_id"],
      "sample_id": record["sample_id"],
      "status": record["status"],
      "created_at_sequence": record["created_at_sequence"],
      "created_at_event_id": record["created_at_event_id"],
      "withdrawn_by": record["withdrawn_by"],
      "withdrawal_reason": record["withdrawal_reason"],
      "replaces": copy.deepcopy(record["replaces"]),
  })
  return view


def _review_view(record: typing.Dict) -> typing.Dict:
  view = copy.deepcopy(record["data"])
  view.update({
      "review_id": record["review_id"],
      "sample_id": record["sample_id"],
      "decision": record["decision"],
      "reviewer": record["reviewer"],
      "evidence": copy.deepcopy(record["evidence"]),
      "covered_observation_ids": copy.deepcopy(
          record["covered_observation_ids"]
      ),
      "at_sequence": record["at_sequence"],
      "at_event_id": record["at_event_id"],
      "status": record["status"],
      "status_reason": record["status_reason"],
      "re_review_required": record["status"] == "needs_re_review",
      "invalidated_by_corrections": copy.deepcopy(
          record["invalidated_by_corrections"]
      ),
      "invalidated_observation_ids": copy.deepcopy(
          record["invalidated_observation_ids"]
      ),
      "supersedes": copy.deepcopy(record["supersedes"]),
      "superseded_by": record["superseded_by"],
      "superseded_at_sequence": record["superseded_at_sequence"],
  })
  return view


def _correction_view(record: typing.Dict) -> typing.Dict:
  view = copy.deepcopy(record["data"])
  view.update({
      "correction_id": record["correction_id"],
      "sample_id": record["sample_id"],
      "withdraws": copy.deepcopy(record["withdraws"]),
      "at_sequence": record["at_sequence"],
      "at_event_id": record["at_event_id"],
  })
  return view


def _sample_reviews(
    state: typing.Dict, sample_id: str
) -> typing.List[typing.Dict]:
  return sorted(
      (
          review
          for review in state["reviews"].values()
          if review["sample_id"] == sample_id
      ),
      key=lambda review: (review["at_sequence"], review["review_id"]),
  )


def _sample_observations(
    state: typing.Dict, sample_id: str
) -> typing.List[typing.Dict]:
  return sorted(
      (
          observation
          for observation in state["observations"].values()
          if observation["sample_id"] == sample_id
      ),
      key=lambda observation: (
          observation["created_at_sequence"], observation["observation_id"]
      ),
  )


def _pending_entry(
    state: typing.Dict, sample_id: str
) -> typing.Optional[typing.Dict]:
  observations = _sample_observations(state, sample_id)
  reviews = _sample_reviews(state, sample_id)
  active = [
      observation
      for observation in observations
      if observation["status"] == "active"
  ]
  stale = [
      review
      for review in reviews
      if review["status"] == "needs_re_review"
  ]
  covered = set()
  for review in reviews:
    if review["status"] == "current":
      covered.update(review["covered_observation_ids"])
  unreviewed = [
      observation
      for observation in active
      if observation["observation_id"] not in covered
  ]

  if not stale and not unreviewed:
    return None

  reasons = []
  if stale:
    reasons.append("source_correction_invalidated_review")
  if unreviewed:
    reasons.append("unreviewed_source_observation")

  prompts = []
  if stale:
    prompts.append(
        "A source correction withdrew source data covered by a prior manual "
        "review. Re-review is required; the prior decision and evidence are "
        "retained in history."
    )
  if unreviewed:
    prompts.append(
        "Current source observation(s) have no current manual review."
    )

  return {
      "sample_id": sample_id,
      "reasons": reasons,
      "prompt": " ".join(prompts),
      "active_observation_ids": [
          observation["observation_id"] for observation in active
      ],
      "unreviewed_observation_ids": [
          observation["observation_id"] for observation in unreviewed
      ],
      "current_risks": sorted({
          observation["data"]["risk"] for observation in active
      }),
      "stale_review_ids": [review["review_id"] for review in stale],
      "stale_reviews": [_review_view(review) for review in stale],
  }


def _snapshot(
    state: typing.Dict, applied_events: typing.List[typing.Dict]
) -> typing.Dict:
  pending = []
  pending_ids = set()
  for sample_id in sorted(state["samples"]):
    entry = _pending_entry(state, sample_id)
    if entry is not None:
      pending.append(entry)
      pending_ids.add(sample_id)

  reviews = sorted(
      (_review_view(review) for review in state["reviews"].values()),
      key=lambda review: (review["at_sequence"], review["review_id"]),
  )

  corrections = sorted(
      (
          _correction_view(correction)
          for correction in state["corrections"].values()
      ),
      key=lambda correction: (
          correction["at_sequence"], correction["correction_id"]
      ),
  )

  samples = []
  for sample_id in sorted(state["samples"]):
    sample_observations = _sample_observations(state, sample_id)
    samples.append({
        "sample_id": sample_id,
        "pending": sample_id in pending_ids,
        "observations": [
            _observation_view(observation)
            for observation in sample_observations
        ],
        "review_ids": [
            review["review_id"]
            for review in _sample_reviews(state, sample_id)
        ],
        "correction_ids": [
            correction["correction_id"]
            for correction in sorted(
                (
                    correction
                    for correction in state["corrections"].values()
                    if correction["sample_id"] == sample_id
                ),
                key=lambda correction: (
                    correction["at_sequence"], correction["correction_id"]
                ),
            )
        ],
    })

  last_event = applied_events[-1] if applied_events else None
  return {
      "schema_version": SCHEMA_VERSION,
      "through_sequence": last_event["sequence"] if last_event else None,
      "through_event_id": last_event["event_id"] if last_event else None,
      "event_count": len(applied_events),
      "pending": pending,
      "reviews": reviews,
      "corrections": corrections,
      "samples": samples,
  }


def merge_events(events: typing.Any) -> typing.Dict:
  """Materialize the current state of an event log."""
  normalized = _normalize_events(events)
  state = _new_state()
  for event in normalized:
    _apply_event(state, event)
  return _snapshot(state, normalized)


def replay_events(
    events: typing.Any, through_sequence: typing.Optional[int] = None
) -> typing.Dict:
  """Return one deterministic snapshot after each event prefix.

  ``through_sequence`` limits replay to events whose sequence is less than or
  equal to the supplied value. A frame contains the complete reviews and
  observations visible at that boundary, so every earlier manual result can be
  reconstructed exactly.
  """
  normalized = _normalize_events(events)
  if through_sequence is not None:
    if isinstance(through_sequence, bool) or not isinstance(
        through_sequence, int
    ):
      raise MergeError("through_sequence must be an integer")
    normalized = [
        event
        for event in normalized
        if event["sequence"] <= through_sequence
    ]

  state = _new_state()
  frames = []
  for index, event in enumerate(normalized, 1):
    _apply_event(state, event)
    frames.append(_snapshot(state, normalized[:index]))

  final = frames[-1] if frames else _snapshot(state, [])
  return {
      "schema_version": SCHEMA_VERSION,
      "frame_count": len(frames),
      "frames": frames,
      "final": final,
  }


def state_at(events: typing.Any, sequence: int) -> typing.Dict:
  """Replay the event log only through ``sequence`` and return its state."""
  return replay_events(events, through_sequence=sequence)["final"]


def load_events(path: str) -> typing.List[typing.Dict]:
  """Load an event log from JSON."""
  if path == "-":
    payload = json.load(sys.stdin)
  else:
    with open(path, encoding="utf-8") as file:
      payload = json.load(file)

  if isinstance(payload, list):
    return payload
  if isinstance(payload, dict) and isinstance(payload.get("events"), list):
    return payload["events"]
  raise MergeError("event JSON must be a list or an object with an events list")


def _write_json(payload: typing.Any, path: str) -> None:
  if path == "-":
    json.dump(payload, sys.stdout, ensure_ascii=False, indent=2)
    sys.stdout.write("\n")
    return
  with open(path, "w", encoding="utf-8") as file:
    json.dump(payload, file, ensure_ascii=False, indent=2)
    file.write("\n")


def main(argv: typing.Optional[typing.List[str]] = None) -> int:
  parser = argparse.ArgumentParser(
      description="Merge risk observations and replay manual review decisions."
  )
  parser.add_argument("events", help="JSON event log, or - for stdin")
  parser.add_argument(
      "--pending-out", metavar="PATH", help="write the current merge snapshot"
  )
  parser.add_argument(
      "--replay-out", metavar="PATH", help="write snapshots for every prefix"
  )
  args = parser.parse_args(argv)

  try:
    events = load_events(args.events)
    current = merge_events(events)
    replay = replay_events(events)
    if args.pending_out:
      _write_json(current, args.pending_out)
    if args.replay_out:
      _write_json(replay, args.replay_out)
    if not args.pending_out and not args.replay_out:
      _write_json({"pending": current, "replay": replay}, "-")
  except (
      MergeError,
      OSError,
      json.JSONDecodeError,
      UnicodeDecodeError,
  ) as error:
    parser.exit(1, "error: %s\n" % error)
  return 0


if __name__ == "__main__":
  raise SystemExit(main())
