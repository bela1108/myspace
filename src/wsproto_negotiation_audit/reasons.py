"""Stable, machine-readable reason codes used in negotiation archives."""

from __future__ import annotations

from enum import Enum


class Reason(str, Enum):
    """
    Why a capability ended in its recorded state.

    The codes split into two groups:

    * ``OFFERED_*`` codes describe a *legitimate* path that does not enable an
      extension without anyone submitting an unacceptable parameter.
    * ``REJECTED_*`` codes are *selection failures* and always carry a human
      readable rejection explanation describing the deliberately submitted
      value that the business policy does not approve.
    """

    # Legitimate, policy-conforming outcomes (no rejection explanation).
    NOT_OFFERED = "not_offered"
    ACCEPTED = "accepted"
    NOT_REQUESTED_BY_PEER = "not_requested_by_peer"

    # Selection failures.  Each one is paired with a rejection explanation.
    REJECTED_UNKNOWN_EXTENSION = "rejected_unknown_extension"
    REJECTED_UNKNOWN_PARAMETER = "rejected_unknown_parameter"
    REJECTED_MALFORMED_VALUE = "rejected_malformed_value"
    REJECTED_VALUE_OUT_OF_RANGE = "rejected_value_out_of_range"
    REJECTED_DUPLICATE_PARAMETER = "rejected_duplicate_parameter"

    @property
    def is_failure(self) -> bool:
        """Return ``True`` when the code represents a selection failure."""
        return self.value.startswith("rejected_")
