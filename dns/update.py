# Copyright (C) Dnspython Contributors, see LICENSE for text of ISC license

# Copyright (C) 2003-2007, 2009-2011 Nominum, Inc.
#
# Permission to use, copy, modify, and distribute this software and its
# documentation for any purpose with or without fee is hereby granted,
# provided that the above copyright notice and this permission notice
# appear in all copies.
#
# THE SOFTWARE IS PROVIDED "AS IS" AND NOMINUM DISCLAIMS ALL WARRANTIES
# WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
# MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL NOMINUM BE LIABLE FOR
# ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
# WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
# ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT
# OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.

"""DNS Dynamic Update Support"""

import dataclasses
from collections.abc import Callable

from typing import Any

import dns.enum
import dns.exception
import dns.message
import dns.name
import dns.opcode
import dns.rdata
import dns.rdataclass
import dns.rdataset
import dns.rdatatype
import dns.rrset
import dns.transaction
import dns.tsig


class UpdateSection(dns.enum.IntEnum):
    """Update sections"""

    ZONE = 0
    PREREQ = 1
    UPDATE = 2
    ADDITIONAL = 3

    @classmethod
    def _maximum(cls):
        return 3


class UpdateMessage(dns.message.Message):  # lgtm[py/missing-equals]
    # ignore the mypy error here as we mean to use a different enum
    _section_enum = UpdateSection  # pyright: ignore

    def __init__(
        self,
        zone: dns.name.Name | str | None = None,
        rdclass: dns.rdataclass.RdataClass = dns.rdataclass.IN,
        keyring: Any | None = None,
        keyname: dns.name.Name | None = None,
        keyalgorithm: dns.name.Name | str = dns.tsig.default_algorithm,
        id: int | None = None,
    ):
        """Initialize a new DNS Update object.

        See the documentation of the Message class for a complete
        description of the keyring dictionary.

        :param zone: The zone which is being updated. ``None`` should only be
            used by dnspython's message constructors, as a zone is required for
            the convenience methods like ``add()``, ``replace()``, etc.
        :type zone: :py:class:`dns.name.Name`, str, or ``None``
        :param rdclass: The class of the zone.
        :type rdclass: int or str

        The *keyring*, *keyname*, and *keyalgorithm* parameters are passed to
        ``use_tsig()``; see its documentation for details.
        """
        super().__init__(id=id)
        self.flags |= dns.opcode.to_flags(dns.opcode.UPDATE)
        if isinstance(zone, str):
            zone = dns.name.from_text(zone)
        self.origin = zone
        rdclass = dns.rdataclass.RdataClass.make(rdclass)
        self.zone_rdclass = rdclass
        if self.origin:
            self.find_rrset(
                self.zone,
                self.origin,
                rdclass,
                dns.rdatatype.SOA,
                create=True,
                force_unique=True,
            )
        if keyring is not None:
            self.use_tsig(keyring, keyname, algorithm=keyalgorithm)

    @property
    def zone(self) -> list[dns.rrset.RRset]:
        """The zone section."""
        return self.sections[0]

    @zone.setter
    def zone(self, v):
        self.sections[0] = v

    @property
    def prerequisite(self) -> list[dns.rrset.RRset]:
        """The prerequisite section."""
        return self.sections[1]

    @prerequisite.setter
    def prerequisite(self, v):
        self.sections[1] = v

    @property
    def update(self) -> list[dns.rrset.RRset]:
        """The update section."""
        return self.sections[2]

    @update.setter
    def update(self, v):
        self.sections[2] = v

    def _add_rr(self, name, ttl, rd, deleting=None, section=None):
        """Add a single RR to the update section."""

        if section is None:
            section = self.update
        covers = rd.covers()
        rrset = self.find_rrset(
            section, name, self.zone_rdclass, rd.rdtype, covers, deleting, True, True
        )
        rrset.add(rd, ttl)

    def _add(self, replace, section, name, *args):
        """Add records.

        *replace* is the replacement mode.  If ``False``,
        RRs are added to an existing RRset; if ``True``, the RRset
        is replaced with the specified contents.  The second
        argument is the section to add to.  The third argument
        is always a name.  The other arguments can be:

                - rdataset...

                - ttl, rdata...

                - ttl, rdtype, string...
        """

        if isinstance(name, str):
            name = dns.name.from_text(name, None)
        if isinstance(args[0], dns.rdataset.Rdataset):
            for rds in args:
                if replace:
                    self.delete(name, rds.rdtype)
                for rd in rds:
                    self._add_rr(name, rds.ttl, rd, section=section)
        else:
            args = list(args)
            ttl = int(args.pop(0))
            if isinstance(args[0], dns.rdata.Rdata):
                if replace:
                    self.delete(name, args[0].rdtype)
                for rd in args:
                    self._add_rr(name, ttl, rd, section=section)
            else:
                rdtype = dns.rdatatype.RdataType.make(args.pop(0))
                if replace:
                    self.delete(name, rdtype)
                for s in args:
                    rd = dns.rdata.from_text(self.zone_rdclass, rdtype, s, self.origin)
                    self._add_rr(name, ttl, rd, section=section)

    def add(self, name: dns.name.Name | str, *args: Any) -> None:
        """Add records.

        The first argument is always a name.  The other
        arguments can be:

                - rdataset...

                - ttl, rdata...

                - ttl, rdtype, string...
        """

        self._add(False, self.update, name, *args)

    def delete(self, name: dns.name.Name | str, *args: Any) -> None:
        """Delete records.

        The first argument is always a name.  The other
        arguments can be:

                - *empty*

                - rdataset...

                - rdata...

                - rdtype, [string...]
        """

        if isinstance(name, str):
            name = dns.name.from_text(name, None)
        if len(args) == 0:
            self.find_rrset(
                self.update,
                name,
                dns.rdataclass.ANY,
                dns.rdatatype.ANY,
                dns.rdatatype.NONE,
                dns.rdataclass.ANY,
                True,
                True,
            )
        elif isinstance(args[0], dns.rdataset.Rdataset):
            for rds in args:
                for rd in rds:
                    self._add_rr(name, 0, rd, dns.rdataclass.NONE)
        else:
            largs = list(args)
            if isinstance(largs[0], dns.rdata.Rdata):
                for rd in largs:
                    self._add_rr(name, 0, rd, dns.rdataclass.NONE)
            else:
                rdtype = dns.rdatatype.RdataType.make(largs.pop(0))
                if len(largs) == 0:
                    self.find_rrset(
                        self.update,
                        name,
                        self.zone_rdclass,
                        rdtype,
                        dns.rdatatype.NONE,
                        dns.rdataclass.ANY,
                        True,
                        True,
                    )
                else:
                    for s in largs:
                        rd = dns.rdata.from_text(
                            self.zone_rdclass,
                            rdtype,
                            s,  # pyright: ignore[arg-type]
                            self.origin,
                        )
                        self._add_rr(name, 0, rd, dns.rdataclass.NONE)

    def replace(self, name: dns.name.Name | str, *args: Any) -> None:
        """Replace records.

        The first argument is always a name.  The other
        arguments can be:

                - rdataset...

                - ttl, rdata...

                - ttl, rdtype, string...

        Note that if you want to replace the entire node, you should do
        a delete of the name followed by one or more calls to add.
        """

        self._add(True, self.update, name, *args)

    def present(self, name: dns.name.Name | str, *args: Any) -> None:
        """Require that an owner name (and optionally an rdata type,
        or specific rdataset) exists as a prerequisite to the
        execution of the update.

        The first argument is always a name.
        The other arguments can be:

                - rdataset...

                - rdata...

                - rdtype, string...
        """

        if isinstance(name, str):
            name = dns.name.from_text(name, None)
        if len(args) == 0:
            self.find_rrset(
                self.prerequisite,
                name,
                dns.rdataclass.ANY,
                dns.rdatatype.ANY,
                dns.rdatatype.NONE,
                None,
                True,
                True,
            )
        elif (
            isinstance(args[0], dns.rdataset.Rdataset)
            or isinstance(args[0], dns.rdata.Rdata)
            or len(args) > 1
        ):
            if not isinstance(args[0], dns.rdataset.Rdataset):
                # Add a 0 TTL
                largs = list(args)
                largs.insert(0, 0)  # pyright: ignore[arg-type]
                self._add(False, self.prerequisite, name, *largs)
            else:
                self._add(False, self.prerequisite, name, *args)
        else:
            rdtype = dns.rdatatype.RdataType.make(args[0])
            self.find_rrset(
                self.prerequisite,
                name,
                dns.rdataclass.ANY,
                rdtype,
                dns.rdatatype.NONE,
                None,
                True,
                True,
            )

    def absent(
        self,
        name: dns.name.Name | str,
        rdtype: dns.rdatatype.RdataType | str | None = None,
    ) -> None:
        """Require that an owner name (and optionally an rdata type) does
        not exist as a prerequisite to the execution of the update."""

        if isinstance(name, str):
            name = dns.name.from_text(name, None)
        if rdtype is None:
            self.find_rrset(
                self.prerequisite,
                name,
                dns.rdataclass.NONE,
                dns.rdatatype.ANY,
                dns.rdatatype.NONE,
                None,
                True,
                True,
            )
        else:
            rdtype = dns.rdatatype.RdataType.make(rdtype)
            self.find_rrset(
                self.prerequisite,
                name,
                dns.rdataclass.NONE,
                rdtype,
                dns.rdatatype.NONE,
                None,
                True,
                True,
            )

    def plan(
        self,
        zone: Any,
        *,
        role: Any = "maintainer",
        allow_content_changes: bool = False,
        authorizer: Callable[["UpdatePlan"], bool] | None = None,
    ) -> "UpdatePlan":
        """Preflight this update against *zone* without changing it.

        See :py:func:`plan_update` for details.
        """
        return plan_update(
            zone,
            self,
            role=role,
            allow_content_changes=allow_content_changes,
            authorizer=authorizer,
        )

    def check(
        self,
        zone: Any,
        *,
        role: Any = "maintainer",
        allow_content_changes: bool = False,
        authorizer: Callable[["UpdatePlan"], bool] | None = None,
    ) -> "UpdatePlan":
        """An alias for :py:meth:`plan`."""
        return self.plan(
            zone,
            role=role,
            allow_content_changes=allow_content_changes,
            authorizer=authorizer,
        )

    def apply(
        self,
        zone: Any,
        *,
        role: Any = "maintainer",
        allow_content_changes: bool = False,
        authorizer: Callable[["UpdatePlan"], bool] | None = None,
    ) -> "UpdatePlan":
        """Check and atomically apply this update to *zone*.

        See :py:func:`apply_update` for details.
        """
        return apply_update(
            zone,
            self,
            role=role,
            allow_content_changes=allow_content_changes,
            authorizer=authorizer,
        )

    def _get_one_rr_per_rrset(self, value):
        # Updates are always one_rr_per_rrset
        return True

    def _parse_rr_header(self, section, name, rdclass, rdtype):  # pyright: ignore
        deleting = None
        empty = False
        if section == UpdateSection.ZONE:
            if (
                dns.rdataclass.is_metaclass(rdclass)
                or rdtype != dns.rdatatype.SOA
                or self.zone
            ):
                raise dns.exception.FormError
        else:
            if not self.zone:
                raise dns.exception.FormError
            if rdclass in (dns.rdataclass.ANY, dns.rdataclass.NONE):
                deleting = rdclass
                rdclass = self.zone[0].rdclass
                empty = (
                    deleting == dns.rdataclass.ANY or section == UpdateSection.PREREQ
                )
        return (rdclass, rdtype, deleting, empty)


class UpdateError(dns.exception.DNSException):
    """Base class for errors encountered while applying a dynamic update."""


class UpdateZoneMismatch(UpdateError):
    """The update's zone, class, or owner names do not match the target zone."""


class UpdateMalformed(UpdateError):
    """The update message contains a section which cannot be applied."""


class UpdatePrerequisiteFailed(UpdateError):
    """A prerequisite in the update message was not satisfied."""

    def __init__(self, rrset: dns.rrset.RRset, message: str | None = None):
        self.rrset = rrset
        if message is None:
            message = f"prerequisite not satisfied: {rrset}"
        super().__init__(message)


class UpdateNotAuthorized(UpdateError):
    """The supplied role is not sufficient for the update's net effect."""

    def __init__(self, plan: "UpdatePlan", message: str | None = None):
        self.plan = plan
        if message is None:
            message = (
                f"update requires the {plan.required_role.name} role, "
                f"but the supplied role is {plan.role.name}"
            )
        super().__init__(message)


class UpdateRole(dns.enum.IntEnum):
    """Roles which may apply an update.

    A maintainer may decrease TTLs, but may not change the rdata of an RRset
    (including adding or removing an RRset).  An owner may make any change.
    """

    MAINTAINER = 0
    OWNER = 1
    ZONE_OWNER = 1
    AUTHORITY = 1

    @classmethod
    def _maximum(cls):
        return 1


@dataclasses.dataclass(frozen=True)
class RRsetChange:
    """The net change to one RRset made by an update.

    The change is computed by comparing the zone before and after applying the
    update, so a delete followed by an add of the same rdata is a TTL-only
    change, and a delete of absent rdata is not a change at all.
    """

    name: dns.name.Name
    rdclass: dns.rdataclass.RdataClass
    rdtype: dns.rdatatype.RdataType
    covers: dns.rdatatype.RdataType
    old_ttl: int | None
    new_ttl: int | None
    added: frozenset[dns.rdata.Rdata]
    removed: frozenset[dns.rdata.Rdata]

    @property
    def content_changed(self) -> bool:
        """Did the RRset's rdata change?"""
        return bool(self.added or self.removed)

    @property
    def ttl_changed(self) -> bool:
        """Did the RRset's TTL change without its rdata changing?"""
        return (
            not self.content_changed
            and self.old_ttl is not None
            and self.new_ttl is not None
            and self.old_ttl != self.new_ttl
        )

    @property
    def ttl_only(self) -> bool:
        """Is this change limited to the RRset's TTL?"""
        return self.ttl_changed

    @property
    def ttl_decreased(self) -> bool:
        """Was the TTL lowered?"""
        return (
            self.ttl_changed
            and self.old_ttl is not None
            and self.new_ttl is not None
            and self.new_ttl < self.old_ttl
        )

    @property
    def ttl_increased(self) -> bool:
        """Was the TTL raised?"""
        return (
            self.ttl_changed
            and self.old_ttl is not None
            and self.new_ttl is not None
            and self.new_ttl > self.old_ttl
        )

    @property
    def required_role(self) -> UpdateRole:
        """The least role which may make this change."""
        if self.content_changed or self.ttl_increased:
            return UpdateRole.OWNER
        else:
            return UpdateRole.MAINTAINER

    @property
    def requires_owner(self) -> bool:
        """Does this change require the owner role?"""
        return self.required_role == UpdateRole.OWNER


@dataclasses.dataclass(frozen=True)
class UpdatePlan:
    """An offline preflight result for a dynamic update.

    A plan is produced by :py:func:`plan_update` (or
    :py:meth:`UpdateMessage.plan`) and contains the net RRset changes which
    the update would make against the zone at the time the plan was made.
    Making a plan never changes the zone.  Use :py:meth:`apply` to apply the
    same update, with authorization checked again against the then-current
    zone.
    """

    zone: Any = dataclasses.field(repr=False)
    update: "UpdateMessage" = dataclasses.field(repr=False)
    changes: tuple[RRsetChange, ...]
    role: UpdateRole = UpdateRole.MAINTAINER
    committed: bool = False

    @property
    def changed(self) -> bool:
        """Would the update change the zone?"""
        return len(self.changes) != 0

    @property
    def required_role(self) -> UpdateRole:
        """The least role which may apply all of the update's changes."""
        role = UpdateRole.MAINTAINER
        for change in self.changes:
            if change.required_role > role:
                role = change.required_role
        return role

    @property
    def approved(self) -> bool:
        """Is the plan's role sufficient for its changes?"""
        return self.role >= self.required_role

    @property
    def authorized(self) -> bool:
        """An alias for :py:attr:`approved`."""
        return self.approved

    @property
    def content_changed(self) -> bool:
        """Does the update change any rdata?"""
        return any(change.content_changed for change in self.changes)

    @property
    def ttl_only(self) -> bool:
        """Is the update a non-empty set of TTL-only changes?"""
        return bool(self.changes) and all(change.ttl_only for change in self.changes)

    def apply(
        self,
        *,
        role: UpdateRole | str | None = None,
        allow_content_changes: bool = False,
        authorizer: Callable[["UpdatePlan"], bool] | None = None,
    ) -> "UpdatePlan":
        """Apply the planned update to the zone.

        If *role* is ``None``, the role used to make the plan is reused.
        """
        if role is None:
            role = self.role
        return apply_update(
            self.zone,
            self.update,
            role=role,
            allow_content_changes=allow_content_changes,
            authorizer=authorizer,
        )

    def publish(
        self,
        *,
        role: UpdateRole | str | None = None,
        allow_content_changes: bool = False,
        authorizer: Callable[["UpdatePlan"], bool] | None = None,
    ) -> "UpdatePlan":
        """An alias for :py:meth:`apply`."""
        return self.apply(
            role=role,
            allow_content_changes=allow_content_changes,
            authorizer=authorizer,
        )


class UpdateQueue:
    """A maintenance queue of preflighted updates.

    Submitting an update plans it but does not change the zone.  Publishing
    applies each queued update in its own transaction.  If applying an update
    fails or is no longer authorized, that update remains queued and the
    zone keeps the state it had before that update.
    """

    def __init__(
        self,
        zone: Any,
        *,
        role: UpdateRole | str = UpdateRole.MAINTAINER,
        allow_content_changes: bool = False,
        authorizer: Callable[[UpdatePlan], bool] | None = None,
    ):
        self.zone = zone
        self.role = _make_role(role)
        self.allow_content_changes = allow_content_changes
        self.authorizer = authorizer
        self._plans: list[UpdatePlan] = []

    @property
    def pending(self) -> tuple[UpdatePlan, ...]:
        """The queued plans, in publication order."""
        return tuple(self._plans)

    def submit(self, update: UpdateMessage) -> UpdatePlan:
        """Preflight and enqueue an update."""
        plan = plan_update(
            self.zone,
            update,
            role=self.role,
            allow_content_changes=self.allow_content_changes,
            authorizer=self.authorizer,
        )
        self._plans.append(plan)
        return plan

    def enqueue(self, update: UpdateMessage) -> UpdatePlan:
        """An alias for :py:meth:`submit`."""
        return self.submit(update)

    def discard(self, plan: UpdatePlan) -> None:
        """Remove a plan from the queue without applying it."""
        self._plans.remove(plan)

    def clear(self) -> None:
        """Discard all queued plans."""
        self._plans.clear()

    def publish(self) -> tuple[UpdatePlan, ...]:
        """Apply all queued updates, stopping at the first failure."""
        applied: list[UpdatePlan] = []
        while self._plans:
            plan = self._plans[0]
            applied_plan = apply_update(
                self.zone,
                plan.update,
                role=self.role,
                allow_content_changes=self.allow_content_changes,
                authorizer=self.authorizer,
            )
            self._plans.pop(0)
            applied.append(applied_plan)
        return tuple(applied)


def _make_role(role: UpdateRole | str | int) -> UpdateRole:
    if isinstance(role, UpdateRole):
        return role
    return UpdateRole.make(role)


def _manager(zone: Any) -> dns.transaction.TransactionManager:
    if hasattr(zone, "writer") and hasattr(zone, "origin_information"):
        return zone
    manager = getattr(zone, "manager", None)
    if manager is not None and hasattr(manager, "writer"):
        return manager
    raise TypeError("zone must be a transaction manager or a transaction")


def _validate_target(
    manager: dns.transaction.TransactionManager, update: UpdateMessage
) -> tuple[dns.name.Name, bool, dns.name.Name, dns.rdataclass.RdataClass]:
    absolute_origin, relativize, effective_origin = manager.origin_information()
    if absolute_origin is None:
        raise UpdateZoneMismatch("the target zone has no origin")
    rdclass = manager.get_class()

    if len(update.zone) == 0:
        origin = update.origin
    elif len(update.zone) == 1:
        zone_rrset = update.zone[0]
        if zone_rrset.rdtype != dns.rdatatype.SOA:
            raise UpdateZoneMismatch("the zone section must contain an SOA")
        if zone_rrset.rdclass != rdclass:
            raise UpdateZoneMismatch("the update's class does not match the zone")
        origin = zone_rrset.name
        if not origin.is_absolute():
            if update.origin is not None:
                origin = origin.derelativize(update.origin)
            else:
                origin = origin.derelativize(absolute_origin)
    else:
        raise UpdateZoneMismatch("the zone section must contain one RRset")

    if origin is None:
        raise UpdateZoneMismatch("the update does not specify a zone")
    if not origin.is_absolute():
        origin = origin.derelativize(absolute_origin)
    if origin != absolute_origin:
        raise UpdateZoneMismatch(
            f"update is for {origin}, but the target zone is {absolute_origin}"
        )
    if effective_origin is None:
        effective_origin = absolute_origin if not relativize else dns.name.empty
    return absolute_origin, relativize, effective_origin, rdclass


def _normalizer(
    absolute_origin: dns.name.Name,
    relativize: bool,
    update_origin: dns.name.Name,
) -> Callable[[dns.name.Name], dns.name.Name]:
    def normalize(name: dns.name.Name) -> dns.name.Name:
        if not isinstance(name, dns.name.Name):
            raise TypeError("update owner names must be dns.name.Name objects")
        if name.is_absolute():
            absolute_name = name
        else:
            absolute_name = name.derelativize(update_origin)
        if not absolute_name.is_subdomain(absolute_origin):
            raise UpdateZoneMismatch(
                f"{absolute_name} is not a subdomain of {absolute_origin}"
            )
        if relativize:
            return absolute_name.relativize(absolute_origin)
        else:
            return absolute_name

    return normalize


def _deleting(rrset: dns.rrset.RRset) -> dns.rdataclass.RdataClass | None:
    if rrset.deleting is not None:
        return rrset.deleting
    if dns.rdataclass.is_metaclass(rrset.rdclass):
        return rrset.rdclass
    return None


def _check_prerequisites(
    txn: dns.transaction.Transaction,
    update: UpdateMessage,
    normalize: Callable[[dns.name.Name], dns.name.Name],
) -> None:
    value_dependent: dict[
        tuple[dns.name.Name, dns.rdatatype.RdataType, dns.rdatatype.RdataType],
        tuple[dns.rrset.RRset, set[dns.rdata.Rdata]],
    ] = {}
    for rrset in update.prerequisite:
        name = normalize(rrset.name)
        deleting = _deleting(rrset)
        if deleting == dns.rdataclass.ANY:
            if rrset.rdtype == dns.rdatatype.ANY:
                if not txn.name_exists(name):
                    raise UpdatePrerequisiteFailed(rrset)
            elif txn.get(name, rrset.rdtype, rrset.covers) is None:
                raise UpdatePrerequisiteFailed(rrset)
        elif deleting == dns.rdataclass.NONE:
            if rrset.rdtype == dns.rdatatype.ANY:
                if txn.name_exists(name):
                    raise UpdatePrerequisiteFailed(rrset)
            elif txn.get(name, rrset.rdtype, rrset.covers) is not None:
                raise UpdatePrerequisiteFailed(rrset)
        else:
            # An update is a one-RR-per-RRset message, so value-dependent
            # prerequisites for the same RRset may have been split across
            # several RRsets.  Group them back together before comparing.
            key = (name, rrset.rdtype, rrset.covers)
            first, rdatas = value_dependent.setdefault(key, (rrset, set()))
            rdatas.update(rrset)

    for (name, rdtype, covers), (first, rdatas) in value_dependent.items():
        existing = txn.get(name, rdtype, covers)
        if existing is None or frozenset(existing) != frozenset(rdatas):
            raise UpdatePrerequisiteFailed(first)


def _apply_rrsets(
    txn: dns.transaction.Transaction,
    update: UpdateMessage,
    normalize: Callable[[dns.name.Name], dns.name.Name],
    rdclass: dns.rdataclass.RdataClass,
) -> None:
    for rrset in update.update:
        name = normalize(rrset.name)
        deleting = _deleting(rrset)
        if deleting == dns.rdataclass.ANY:
            if len(rrset) != 0:
                raise UpdateMalformed("a delete-RRset record must not have rdata")
            if rrset.rdtype == dns.rdatatype.ANY:
                txn.delete(name)
            else:
                txn.delete(name, rrset.rdtype, rrset.covers)
        elif deleting == dns.rdataclass.NONE:
            if len(rrset) == 0:
                raise UpdateMalformed("a delete-RR record must have rdata")
            rdataset = dns.rdataset.from_rdata_list(0, list(rrset))
            txn.delete(name, rdataset)
        else:
            if rrset.rdclass != rdclass:
                raise UpdateMalformed("the update's class does not match the zone")
            if rrset.rdtype == dns.rdatatype.ANY:
                raise UpdateMalformed("an add record must have a concrete type")
            txn.add(name, rrset.to_rdataset())


Snapshot = tuple[int, frozenset[dns.rdata.Rdata]]
SnapshotKey = tuple[
    dns.name.Name,
    dns.rdataclass.RdataClass,
    dns.rdatatype.RdataType,
    dns.rdatatype.RdataType,
]


def _snapshot(
    txn: dns.transaction.Transaction, names: set[dns.name.Name]
) -> dict[SnapshotKey, Snapshot]:
    snapshot: dict[SnapshotKey, Snapshot] = {}
    for name in names:
        node = txn.get_node(name)
        if node is None:
            continue
        for rdataset in node.rdatasets:
            key = (name, rdataset.rdclass, rdataset.rdtype, rdataset.covers)
            snapshot[key] = (rdataset.ttl, frozenset(rdataset))
    return snapshot


def _key_order(key: SnapshotKey) -> tuple[str, int, int, int]:
    return (key[0].to_text(), int(key[1]), int(key[2]), int(key[3]))


def _compute_changes(
    before: dict[SnapshotKey, Snapshot], after: dict[SnapshotKey, Snapshot]
) -> tuple[RRsetChange, ...]:
    changes = []
    for key in sorted(set(before) | set(after), key=_key_order):
        old = before.get(key)
        new = after.get(key)
        if old is None and new is None:  # pragma: no cover
            continue
        old_ttl = old[0] if old is not None else None
        new_ttl = new[0] if new is not None else None
        old_rdata = old[1] if old is not None else frozenset()
        new_rdata = new[1] if new is not None else frozenset()
        added = new_rdata - old_rdata
        removed = old_rdata - new_rdata
        if not added and not removed and old_ttl == new_ttl:
            continue
        changes.append(
            RRsetChange(
                name=key[0],
                rdclass=key[1],
                rdtype=key[2],
                covers=key[3],
                old_ttl=old_ttl,
                new_ttl=new_ttl,
                added=frozenset(added),
                removed=frozenset(removed),
            )
        )
    return tuple(changes)


def _run_update(
    txn: dns.transaction.Transaction, update: UpdateMessage
) -> tuple[RRsetChange, ...]:
    manager = txn.manager
    absolute_origin, relativize, _, rdclass = _validate_target(manager, update)
    update_origin = update.origin
    if update_origin is None:
        update_origin = absolute_origin
    elif not update_origin.is_absolute():
        update_origin = update_origin.derelativize(absolute_origin)
    normalize = _normalizer(absolute_origin, relativize, update_origin)
    _check_prerequisites(txn, update, normalize)

    names = {normalize(rrset.name) for rrset in update.update}
    before = _snapshot(txn, names)
    _apply_rrsets(txn, update, normalize, rdclass)
    after = _snapshot(txn, names)
    return _compute_changes(before, after)


def _authorize(
    plan: UpdatePlan, authorizer: Callable[[UpdatePlan], bool] | None
) -> None:
    if plan.approved:
        return
    if authorizer is not None and authorizer(plan):
        return
    raise UpdateNotAuthorized(plan)


def apply_to_transaction(
    txn: dns.transaction.Transaction, update: UpdateMessage
) -> tuple[RRsetChange, ...]:
    """Apply *update* to an existing writable transaction.

    This function checks the update's prerequisites and applies its update
    section, but does not commit or roll back *txn*.  The caller controls the
    transaction's fate.  It is primarily useful when updates are part of a
    larger transaction.

    :returns: The net RRset changes made by the update, in a deterministic
        order.
    """
    return _run_update(txn, update)


def plan_update(
    zone: Any,
    update: UpdateMessage,
    *,
    role: UpdateRole | str = UpdateRole.MAINTAINER,
    allow_content_changes: bool = False,
    authorizer: Callable[[UpdatePlan], bool] | None = None,
) -> UpdatePlan:
    """Offline-preflight an update without changing the zone.

    The update is applied to a writable transaction so its prerequisites and
    net effect can be evaluated, and then the transaction is rolled back.  If
    the supplied role is not sufficient for any content change (or for a TTL
    increase), :py:exc:`UpdateNotAuthorized` is raised and the transaction is
    rolled back.  Permission is based on the net effect of the update, not on
    the syntax used to express it; deleting an RRset and re-adding the same
    rdata with a new TTL is a TTL-only change.

    :raises UpdatePrerequisiteFailed: If a prerequisite is not satisfied.
    :raises UpdateNotAuthorized: If the role is insufficient.
    :raises UpdateZoneMismatch: If the update targets another zone or class.
    """
    manager = _manager(zone)
    effective_role = _make_role(role)
    if allow_content_changes:
        effective_role = UpdateRole.OWNER
    plan: UpdatePlan
    with manager.writer() as txn:
        changes = _run_update(txn, update)
        plan = UpdatePlan(
            zone=manager,
            update=update,
            changes=changes,
            role=effective_role,
        )
        _authorize(plan, authorizer)
        txn.rollback()
    return plan


def apply_update(
    zone: Any,
    update: UpdateMessage,
    *,
    role: UpdateRole | str = UpdateRole.MAINTAINER,
    allow_content_changes: bool = False,
    authorizer: Callable[[UpdatePlan], bool] | None = None,
) -> UpdatePlan:
    """Check and atomically apply an update to a zone.

    The update is applied in a single writable transaction.  If it is not
    authorized, or if any part of it fails, the transaction is rolled back and
    the zone keeps its original state in its entirety.

    :returns: An :py:class:`UpdatePlan` with ``committed`` set to ``True``.
    """
    manager = _manager(zone)
    effective_role = _make_role(role)
    if allow_content_changes:
        effective_role = UpdateRole.OWNER
    plan: UpdatePlan
    with manager.writer() as txn:
        changes = _run_update(txn, update)
        plan = UpdatePlan(
            zone=manager,
            update=update,
            changes=changes,
            role=effective_role,
        )
        _authorize(plan, authorizer)
    return dataclasses.replace(plan, committed=True)


check_update = plan_update
preflight = plan_update
publish_update = apply_update
check = plan_update
apply = apply_update
publish = apply_update

MAINTAINER = UpdateRole.MAINTAINER
OWNER = UpdateRole.OWNER
ZONE_OWNER = UpdateRole.ZONE_OWNER


# backwards compatibility
Update = UpdateMessage

### BEGIN generated UpdateSection constants

ZONE = UpdateSection.ZONE
PREREQ = UpdateSection.PREREQ
UPDATE = UpdateSection.UPDATE
ADDITIONAL = UpdateSection.ADDITIONAL

### END generated UpdateSection constants
