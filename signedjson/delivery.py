# -*- coding: utf-8 -*-

"""Offline approval tickets for material delivery requests.

The functions in this module are a domain-specific layer on top of
``sign_json`` and ``verify_signed_json``.  The signed payload contains the
delivery request id as a protected field.  A cryptographically valid ticket
for another request therefore remains verifiable, but must not approve the
request being merged.
"""

import hashlib
import json
import uuid
from collections.abc import Mapping as MappingABC
from dataclasses import dataclass, replace
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

from canonicaljson import encode_canonical_json

from signedjson.sign import SignatureVerifyException, sign_json, verify_signed_json
from signedjson.types import SigningKey, VerifyKey

JsonDict = Dict[str, Any]
TicketInput = Union[JsonDict, str, bytes]

TICKET_TYPE = "material-delivery-approval"
MERGE_TYPE = "material-delivery-merge"
TICKET_VERSION = 2
LEGACY_TICKET_VERSION = 1


class TicketError(ValueError):
    """Base error for malformed requests and offline ticket payloads."""


@dataclass(frozen=True)
class DeliveryRequest:
    """The trusted description of one material delivery request.

    ``request_id`` is deliberately independent of the material id.  The same
    material can have more than one delivery request, and their approval
    tickets must never be interchangeable.
    """

    request_id: str
    material_id: str
    material_digest: str
    required_roles: Tuple[str, ...]
    delegations: Dict[str, str]

    def as_dict(self):
        # type: () -> JsonDict
        """Return a serialisable description of the request."""
        return {
            "request_id": self.request_id,
            "material_id": self.material_id,
            "material_digest": self.material_digest,
            "required_roles": list(self.required_roles),
            "delegations": dict(self.delegations),
        }


@dataclass(frozen=True)
class TicketAssessment:
    """The result of checking one ticket against a delivery request.

    ``signature_valid`` and ``request_bound`` are separate on purpose.  A
    valid ticket copied from another request has ``signature_valid=True`` and
    ``request_bound=False``, and is not accepted.
    """

    ticket: Optional[JsonDict]
    ticket_id: Optional[str]
    request_id: Optional[str]
    approval_role: Optional[str]
    delegated_to: Optional[str]
    signature_valid: bool
    structure_valid: bool
    request_bound: bool
    material_bound: bool
    role_bound: bool
    delegation_valid: bool
    accepted: bool
    reason: str

    @property
    def request_match(self):
        # type: () -> bool
        """Alias for ``request_bound``."""
        return self.request_bound


@dataclass(frozen=True)
class TicketRecoveryResult:
    """The outcome of merging all recovered tickets for a request."""

    request_id: str
    approved: bool
    accepted_tickets: Tuple[JsonDict, ...]
    assessments: Tuple[TicketAssessment, ...]
    duplicates: Tuple[JsonDict, ...]
    redundant_tickets: Tuple[JsonDict, ...]
    conflicting_ticket_ids: Tuple[str, ...]
    approved_roles: Tuple[str, ...]
    missing_roles: Tuple[str, ...]

    @property
    def duplicate_tickets(self):
        # type: () -> Tuple[JsonDict, ...]
        """Alias for ``duplicates``."""
        return self.duplicates


def _non_empty_string(value, field_name):
    # type: (Any, str) -> str
    if not isinstance(value, str) or not value:
        raise TicketError("%s must be a non-empty string" % (field_name,))
    return value


def create_delivery_request(
    material_id,  # type: str
    material_digest,  # type: str
    required_roles,  # type: Sequence[str]
    request_id=None,  # type: Optional[str]
    delegations=None,  # type: Optional[Mapping[str, str]]
):
    # type: (...) -> DeliveryRequest
    """Create an independent delivery request for a material.

    If ``request_id`` is omitted a fresh random id is generated.  Two calls
    with the same material therefore still produce two distinct requests.

    ``delegations`` maps a required role to an approval post which may
    substitute for it.  A delegated ticket still names the required role in
    its protected payload and adds the substitution in ``delegated_to``.
    """
    material_id = _non_empty_string(material_id, "material_id")
    material_digest = _non_empty_string(material_digest, "material_digest")

    if request_id is None:
        request_id = "request-" + uuid.uuid4().hex
    request_id = _non_empty_string(request_id, "request_id")

    if isinstance(required_roles, str):
        raise TicketError("required_roles must be a sequence of role names")
    roles = tuple(required_roles)
    if not roles:
        raise TicketError("required_roles must not be empty")
    if len(set(roles)) != len(roles):
        raise TicketError("required_roles must not contain duplicates")
    for role in roles:
        _non_empty_string(role, "required role")

    normalized_delegations: Dict[str, str] = {}
    if delegations is not None:
        if not isinstance(delegations, MappingABC):
            raise TicketError("delegations must be a mapping")
        for role, delegate in delegations.items():
            _non_empty_string(role, "delegated role")
            _non_empty_string(delegate, "delegated post")
            if role not in roles:
                raise TicketError(
                    "delegated role %r is not one of required_roles" % (role,)
                )
            normalized_delegations[role] = delegate

    return DeliveryRequest(
        request_id=request_id,
        material_id=material_id,
        material_digest=material_digest,
        required_roles=roles,
        delegations=normalized_delegations,
    )


def issue_ticket(
    request,  # type: DeliveryRequest
    role,  # type: str
    issuer_name,  # type: str
    signing_key,  # type: SigningKey
    delegated_to=None,  # type: Optional[str]
    ticket_id=None,  # type: Optional[str]
    issued_at=None,  # type: Optional[Union[str, int]]
):
    # type: (...) -> JsonDict
    """Issue one offline approval ticket for a required role.

    The request id, material identity, role and optional delegation are all
    inside the signed JSON.  They cannot be changed without invalidating the
    issuer's signature.
    """
    _non_empty_string(issuer_name, "issuer_name")
    _non_empty_string(role, "role")
    if role not in request.required_roles:
        raise TicketError("role %r is not required by this request" % (role,))

    expected_delegate = request.delegations.get(role)
    if delegated_to is not None:
        _non_empty_string(delegated_to, "delegated_to")
        if expected_delegate != delegated_to:
            raise TicketError(
                "role %r may only be delegated to %r"
                % (role, expected_delegate)
            )

    if ticket_id is None:
        ticket_id = "ticket-" + uuid.uuid4().hex
    ticket_id = _non_empty_string(ticket_id, "ticket_id")

    payload: JsonDict = {
        "type": TICKET_TYPE,
        "version": TICKET_VERSION,
        "ticket_id": ticket_id,
        "request_id": request.request_id,
        "material_id": request.material_id,
        "material_digest": request.material_digest,
        "role": role,
    }
    if delegated_to is not None:
        payload["delegated_to"] = delegated_to
    if issued_at is not None:
        payload["issued_at"] = issued_at

    return sign_json(payload, issuer_name, signing_key)


issue_approval_ticket = issue_ticket


def import_ticket(payload):
    # type: (TicketInput) -> JsonDict
    """Read a ticket received through an offline channel.

    This checks only the transport/signature container.  Call
    :func:`verify_ticket` for cryptographic verification, and
    :func:`assess_ticket` before treating it as approval for a request.
    """
    if isinstance(payload, dict):
        ticket = payload
    elif isinstance(payload, bytes):
        try:
            payload = payload.decode("utf-8")
        except UnicodeDecodeError as e:
            raise TicketError("ticket is not valid UTF-8: %s" % (e,))
        try:
            ticket = json.loads(payload)
        except ValueError as e:
            raise TicketError("ticket is not valid JSON: %s" % (e,))
    elif isinstance(payload, str):
        try:
            ticket = json.loads(payload)
        except ValueError as e:
            raise TicketError("ticket is not valid JSON: %s" % (e,))
    else:
        raise TicketError("ticket must be a dict, str or bytes")

    if not isinstance(ticket, dict):
        raise TicketError("ticket JSON must be an object")
    if not isinstance(ticket.get("signatures"), dict):
        raise TicketError("ticket must contain a signatures object")
    return ticket


def export_ticket(ticket):
    # type: (JsonDict) -> str
    """Serialise a signed ticket for offline distribution.

    Canonical JSON makes repeated recovery deterministic while preserving the
    signature bytes.  No signing or mutation is performed here.
    """
    ticket = import_ticket(ticket)
    try:
        return encode_canonical_json(ticket).decode("utf-8")
    except Exception as e:
        raise TicketError("ticket cannot be encoded as JSON: %s" % (e,))


def write_ticket(stream, ticket):
    # type: (Any, JsonDict) -> None
    """Write one ticket to an offline transport stream."""
    stream.write(export_ticket(ticket))


def read_ticket(stream):
    # type: (Any) -> JsonDict
    """Read one ticket from an offline transport stream."""
    return import_ticket(stream.read())


def verify_ticket(ticket, issuer_name, verify_key):
    # type: (JsonDict, str, VerifyKey) -> None
    """Verify a ticket's issuer signature only.

    This intentionally says nothing about the request a ticket belongs to.
    Use :func:`assess_ticket` or :func:`recover_tickets` for that check.
    """
    verify_signed_json(import_ticket(ticket), issuer_name, verify_key)


def _string_field(ticket, name):
    # type: (JsonDict, str) -> Optional[str]
    value = ticket.get(name)
    if isinstance(value, str) and value:
        return value
    return None


def _failed_assessment(reason):
    # type: (str) -> TicketAssessment
    return TicketAssessment(
        ticket=None,
        ticket_id=None,
        request_id=None,
        approval_role=None,
        delegated_to=None,
        signature_valid=False,
        structure_valid=False,
        request_bound=False,
        material_bound=False,
        role_bound=False,
        delegation_valid=False,
        accepted=False,
        reason=reason,
    )


def assess_ticket(request, ticket, issuer_name, verify_key):
    # type: (DeliveryRequest, JsonDict, str, VerifyKey) -> TicketAssessment
    """Check a ticket for both signature validity and request ownership.

    A ticket copied from another request can have ``signature_valid=True``
    while ``request_bound`` and ``accepted`` are false.  This separation is
    the final-merge guard against cross-request ticket substitution.
    """
    ticket_id = _string_field(ticket, "ticket_id")
    request_id = _string_field(ticket, "request_id")
    approval_role = _string_field(ticket, "role")
    delegated_to = _string_field(ticket, "delegated_to")

    signature_valid = False
    signature_error = None
    try:
        verify_signed_json(ticket, issuer_name, verify_key)
        signature_valid = True
    except SignatureVerifyException as e:
        signature_error = str(e)
    except Exception as e:
        signature_error = "%s: %s" % (type(e).__name__, e)

    ticket_type = ticket.get("type", TICKET_TYPE)
    version = ticket.get("version", LEGACY_TICKET_VERSION)
    delegated_to_valid = (
        "delegated_to" not in ticket or delegated_to is not None
    )
    structure_valid = (
        ticket_type == TICKET_TYPE
        and isinstance(version, int)
        and not isinstance(version, bool)
        and LEGACY_TICKET_VERSION <= version <= TICKET_VERSION
        and (version != TICKET_VERSION or ticket_id is not None)
        and delegated_to_valid
    )

    request_bound = request_id == request.request_id
    material_bound = (
        _string_field(ticket, "material_id") == request.material_id
        and _string_field(ticket, "material_digest") == request.material_digest
    )
    role_bound = approval_role in request.required_roles

    expected_delegate = (
        request.delegations.get(approval_role)
        if approval_role is not None
        else None
    )
    delegation_valid = role_bound and delegated_to_valid and (
        delegated_to is None or delegated_to == expected_delegate
    )

    accepted = all(
        (
            signature_valid,
            structure_valid,
            request_bound,
            material_bound,
            role_bound,
            delegation_valid,
        )
    )

    if not signature_valid:
        reason = "signature could not be verified: %s" % (signature_error,)
    elif not structure_valid:
        reason = "unsupported or invalid ticket structure"
    elif not request_bound:
        reason = "ticket belongs to request %r, not %r" % (
            request_id,
            request.request_id,
        )
    elif not material_bound:
        reason = "ticket material identity does not match this request"
    elif not role_bound:
        reason = "ticket role %r is not required by this request" % (
            approval_role,
        )
    elif not delegation_valid:
        reason = "ticket delegation is not allowed by this request"
    else:
        reason = "accepted"

    return TicketAssessment(
        ticket=ticket,
        ticket_id=ticket_id,
        request_id=request_id,
        approval_role=approval_role,
        delegated_to=delegated_to,
        signature_valid=signature_valid,
        structure_valid=structure_valid,
        request_bound=request_bound,
        material_bound=material_bound,
        role_bound=role_bound,
        delegation_valid=delegation_valid,
        accepted=accepted,
        reason=reason,
    )


def _ticket_fingerprint(ticket):
    # type: (JsonDict) -> bytes
    try:
        return encode_canonical_json(ticket)
    except Exception as e:
        raise TicketError("ticket cannot be encoded as JSON: %s" % (e,))


def _protected_ticket_fingerprint(ticket):
    # type: (JsonDict) -> bytes
    protected = dict(ticket)
    protected.pop("signatures", None)
    protected.pop("unsigned", None)
    return _ticket_fingerprint(protected)


def recover_tickets(
    request,  # type: DeliveryRequest
    tickets,  # type: Iterable[TicketInput]
    issuer_name,  # type: str
    verify_key,  # type: VerifyKey
):
    # type: (...) -> TicketRecoveryResult
    """Merge offline tickets and report exactly what is still missing.

    Repeated copies of the same ticket are counted once.  Distinct tickets
    for the same role are also counted once.  Two different payloads sharing
    a ``ticket_id`` are treated as a conflict and accepted by neither.  A
    ticket for another request is retained in ``assessments`` so callers can
    see that its signature was valid, but it never satisfies a role here.
    """
    entries = []
    for payload in tickets:
        try:
            ticket = import_ticket(payload)
            fingerprint = _ticket_fingerprint(ticket)
            assessment = assess_ticket(request, ticket, issuer_name, verify_key)
            entries.append((ticket, assessment, fingerprint))
        except TicketError as e:
            entries.append((None, _failed_assessment(str(e)), None))

    ticket_id_fingerprints: Dict[str, set] = {}
    for ticket, assessment, fingerprint in entries:
        if (
            ticket is None
            or assessment.ticket_id is None
            or not assessment.signature_valid
        ):
            continue
        ticket_id_fingerprints.setdefault(assessment.ticket_id, set()).add(
            _protected_ticket_fingerprint(ticket)
        )

    conflicting_ticket_ids = tuple(
        ticket_id
        for ticket_id, fingerprints in ticket_id_fingerprints.items()
        if len(fingerprints) > 1
    )

    filtered_entries = []
    for ticket, assessment, fingerprint in entries:
        if (
            ticket is not None
            and assessment.accepted
            and assessment.ticket_id in conflicting_ticket_ids
        ):
            assessment = replace(
                assessment,
                accepted=False,
                reason="conflicting payloads share ticket_id %r"
                % (assessment.ticket_id,),
            )
        filtered_entries.append((ticket, assessment, fingerprint))

    unique_entries = []
    duplicates: List[JsonDict] = []
    seen_fingerprints = set()
    for ticket, assessment, fingerprint in filtered_entries:
        if ticket is None or not assessment.accepted:
            continue
        if fingerprint in seen_fingerprints:
            duplicates.append(ticket)
            continue
        seen_fingerprints.add(fingerprint)
        unique_entries.append((ticket, assessment))

    accepted_by_role: Dict[str, Tuple[JsonDict, TicketAssessment]] = {}
    redundant_tickets: List[JsonDict] = []
    for ticket, assessment in unique_entries:
        role = assessment.approval_role
        if role is None:
            continue
        if role in accepted_by_role:
            redundant_tickets.append(ticket)
            continue
        accepted_by_role[role] = (ticket, assessment)

    accepted_tickets = tuple(
        accepted_by_role[role][0]
        for role in request.required_roles
        if role in accepted_by_role
    )
    approved_roles = tuple(
        role for role in request.required_roles if role in accepted_by_role
    )
    missing_roles = tuple(
        role for role in request.required_roles if role not in accepted_by_role
    )

    final_assessments = tuple(assessment for _, assessment, _ in filtered_entries)
    return TicketRecoveryResult(
        request_id=request.request_id,
        approved=not missing_roles,
        accepted_tickets=accepted_tickets,
        assessments=final_assessments,
        duplicates=tuple(duplicates),
        redundant_tickets=tuple(redundant_tickets),
        conflicting_ticket_ids=conflicting_ticket_ids,
        approved_roles=approved_roles,
        missing_roles=missing_roles,
    )


merge_tickets = recover_tickets


def _ticket_id_for_merge(ticket):
    # type: (JsonDict) -> str
    ticket_id = ticket.get("ticket_id")
    if isinstance(ticket_id, str) and ticket_id:
        return ticket_id
    digest = hashlib.sha256(_ticket_fingerprint(ticket)).hexdigest()
    return "sha256:" + digest


def sign_approval_merge(
    result,  # type: TicketRecoveryResult
    request,  # type: DeliveryRequest
    signer_name,  # type: str
    signing_key,  # type: SigningKey
):
    # type: (...) -> JsonDict
    """Create the signed record used at final merge time.

    The record always contains the request id and approval outcome.  It is
    safe to sign a negative outcome: the result still records ``approved:
    false`` and the missing roles for audit.
    """
    if result.request_id != request.request_id:
        raise TicketError("merge result does not belong to this request")

    merge_record: JsonDict = {
        "type": MERGE_TYPE,
        "version": TICKET_VERSION,
        "request_id": request.request_id,
        "material_id": request.material_id,
        "material_digest": request.material_digest,
        "approved": result.approved,
        "approved_roles": list(result.approved_roles),
        "missing_roles": list(result.missing_roles),
        "ticket_ids": [
            _ticket_id_for_merge(ticket) for ticket in result.accepted_tickets
        ],
    }
    return sign_json(merge_record, signer_name, signing_key)


sign_merge_result = sign_approval_merge
