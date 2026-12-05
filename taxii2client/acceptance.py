"""Business admission decisions for TAXII add-object statuses."""
from __future__ import unicode_literals

import requests.exceptions
import six

from .exceptions import DuplicateAuthorizationError


QUEUED = "queued"
COMMITTED = "committed"
PARTIAL_SUCCESS = "partial_success"
ROLLED_BACK = "rolled_back"

TRANSIENT_NETWORK_ERROR = "transient_network_error"
DUPLICATE_AUTHORIZATION = "duplicate_authorization"

_DUPLICATE_STATUS_CODES = frozenset((409,))
_AUTHORIZATION_STATUS_CODES = frozenset((401, 403))
_TRANSIENT_STATUS_CODES = frozenset((408, 425, 429, 500, 502, 503, 504))


def classify_add_error(error):
    """Classify an add-object failure without performing a retry.

    Ordinary transport interruptions are recoverable by the caller.  HTTP
    conflicts are not treated as transport recovery because the server may
    already have accepted the request or its authorization token.
    """
    response = getattr(error, "response", None)
    status_code = getattr(response, "status_code", None)

    if status_code in _DUPLICATE_STATUS_CODES:
        return DUPLICATE_AUTHORIZATION

    if status_code in _AUTHORIZATION_STATUS_CODES:
        return None

    if isinstance(error, (requests.exceptions.Timeout,
                          requests.exceptions.ConnectionError)):
        return TRANSIENT_NETWORK_ERROR

    if status_code in _TRANSIENT_STATUS_CODES:
        return TRANSIENT_NETWORK_ERROR

    return None


def reject_duplicate_authorization(error):
    """Convert a duplicate conflict response; preserve every other error."""
    if classify_add_error(error) == DUPLICATE_AUTHORIZATION:
        six.raise_from(DuplicateAuthorizationError(str(error)), error)
    raise error


class AdmissionReport(object):
    """The business-level boundary around a validated TAXII Status resource.

    The report intentionally does not perform I/O.  It derives which objects
    are safe for downstream intelligence matching from status data that was
    read through the normal TAXII client path.
    """

    def __init__(self, status):
        self.status = status
        self.state = self._determine_state(status)

    @staticmethod
    def _object_id(entry):
        if isinstance(entry, dict):
            return entry.get("id")
        return entry

    @staticmethod
    def _determine_state(status):
        if status.status != "complete":
            return QUEUED

        if status.failure_count:
            if status.success_count:
                return PARTIAL_SUCCESS
            return ROLLED_BACK

        return COMMITTED

    @property
    def is_queued(self):
        return self.state == QUEUED

    @property
    def is_committed(self):
        return self.state == COMMITTED

    @property
    def is_partial_success(self):
        return self.state == PARTIAL_SUCCESS

    @property
    def is_rolled_back(self):
        return self.state == ROLLED_BACK

    @property
    def accepted_objects(self):
        """Objects inside the trusted commit boundary."""
        if self.state == ROLLED_BACK:
            return []
        return list(self.status.successes)

    @property
    def accepted_object_ids(self):
        return [self._object_id(entry) for entry in self.accepted_objects]

    @property
    def waiting_objects(self):
        if self.state != QUEUED:
            return []
        return list(self.status.pendings)

    @property
    def waiting_object_ids(self):
        return [self._object_id(entry) for entry in self.waiting_objects]

    @property
    def waiting_reasons(self):
        """Pending entries retained for status-check inspection."""
        reasons = []
        for entry in self.waiting_objects:
            if isinstance(entry, dict):
                reason = {
                    "id": entry.get("id"),
                    "message": entry.get(
                        "message",
                        "Awaiting next-stage admission decision"
                    ),
                }
            else:
                reason = {
                    "id": entry,
                    "message": "Awaiting next-stage admission decision",
                }
            reasons.append(reason)
        return reasons

    @property
    def rejected_objects(self):
        if self.state == QUEUED:
            return []
        if self.status.failure_count:
            return list(self.status.failures)
        return []

    @property
    def rejected_object_ids(self):
        return [self._object_id(entry) for entry in self.rejected_objects]

    @property
    def trusted_commit_count(self):
        return len(self.accepted_objects)

    def get_accepted_objects(self):
        return self.accepted_objects

    def get_accepted_object_ids(self):
        return self.accepted_object_ids

    def get_waiting_reasons(self):
        return self.waiting_reasons


def admit_status(status):
    """Build an AdmissionReport from a TAXII Status resource."""
    return AdmissionReport(status)
