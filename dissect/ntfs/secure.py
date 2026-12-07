from __future__ import annotations

import io
from dataclasses import dataclass
from enum import Enum
from functools import lru_cache
from typing import TYPE_CHECKING, BinaryIO
from uuid import UUID

from dissect.util.sid import read_sid

from dissect.ntfs.c_ntfs import ACE_OBJECT_FLAGS, ACE_TYPE, c_ntfs

if TYPE_CHECKING:
    from collections.abc import Iterator
    from datetime import datetime

    from dissect.ntfs.mft import MftRecord


class SecurityPrincipalRole(Enum):
    """Identify where a SID occurs in a security descriptor."""

    OWNER = "owner"
    GROUP = "group"
    SACL_ACE = "sacl_ace"
    SACL_COMPOUND_SERVER = "sacl_compound_server"
    DACL_ACE = "dacl_ace"
    DACL_COMPOUND_SERVER = "dacl_compound_server"


class IdentityResolutionStatus(Enum):
    """Describe whether an external account list can uniquely name a SID."""

    RESOLVED = "resolved"
    UNMAPPED = "unmapped"
    CONFLICTING = "conflicting"


@dataclass(frozen=True, slots=True)
class SecurityPrincipalReference:
    """A SID as it appears at a specific location in a security descriptor."""

    sid: str
    role: SecurityPrincipalRole
    acl_index: int | None = None


@dataclass(frozen=True, slots=True)
class AccountNameRecord:
    """A name registration for a SID in an external account list."""

    sid: str
    name: str
    registered_at: datetime
    source: str | None = None

    def __post_init__(self) -> None:
        if not self.sid:
            raise ValueError("Account name record requires a SID")
        if not self.name:
            raise ValueError("Account name record requires a name")
        if self.registered_at.tzinfo is None:
            raise ValueError("Account name registration time must be timezone-aware")


@dataclass(frozen=True, slots=True)
class PrincipalIdentity:
    """The evidence-side SID reference and any external name registration."""

    reference: SecurityPrincipalReference
    status: IdentityResolutionStatus
    account_records: tuple[AccountNameRecord, ...]

    @property
    def sid(self) -> str:
        """Return the original SID from the security descriptor."""
        return self.reference.sid

    @property
    def role(self) -> SecurityPrincipalRole:
        """Return the role of the SID in the security descriptor."""
        return self.reference.role

    @property
    def is_name_conflict(self) -> bool:
        """Return whether external account records contain conflicting names for this SID."""
        return self.status == IdentityResolutionStatus.CONFLICTING

    @property
    def account_name(self) -> str | None:
        """Return the registered name only when the external mapping is unique."""
        if self.status is not IdentityResolutionStatus.RESOLVED:
            return None
        return self.account_records[0].name

    @property
    def registered_at(self) -> datetime | None:
        """Return the external registration time only when the mapping is unique."""
        if self.status is not IdentityResolutionStatus.RESOLVED:
            return None
        return self.account_records[0].registered_at

    @property
    def conclusion(self) -> str:
        """Return a safe report conclusion for this security principal."""
        role = self.role.value
        if self.status is IdentityResolutionStatus.RESOLVED:
            return f"{role}: {self.account_name} ({self.sid})"
        if self.status is IdentityResolutionStatus.CONFLICTING:
            return f"{role}: {self.sid} (conflicting external account names)"
        return f"{role}: {self.sid} (no external account name mapping)"


class AccountRegistry:
    """Store external SID-to-name registrations without changing descriptor evidence."""

    def __init__(self, records: list[AccountNameRecord] | tuple[AccountNameRecord, ...] | None = None):
        self._records: dict[str, list[AccountNameRecord]] = {}
        for record in records or ():
            self.add(record)

    def add(self, record: AccountNameRecord) -> None:
        """Add an external account name record.

        Args:
            record: The external SID name registration to add.
        """
        self._records.setdefault(record.sid.casefold(), []).append(record)

    def records_for(self, sid: str) -> tuple[AccountNameRecord, ...]:
        """Return all external registrations for a SID, including conflicting names."""
        return tuple(self._records.get(sid.casefold(), ()))


def resolve_principal(
    reference: SecurityPrincipalReference, registry: AccountRegistry | None = None
) -> PrincipalIdentity:
    """Resolve a descriptor SID against an external account registry.

    Args:
        reference: The SID and its role in the parsed security descriptor.
        registry: Optional external SID-to-name registrations.

    Returns:
        A principal identity that preserves the original SID and does not name conflicting or unmapped SIDs.
    """
    records = registry.records_for(reference.sid) if registry else ()
    unique_names = {record.name for record in records}
    if not records:
        status = IdentityResolutionStatus.UNMAPPED
    elif len(unique_names) == 1:
        status = IdentityResolutionStatus.RESOLVED
    else:
        status = IdentityResolutionStatus.CONFLICTING

    return PrincipalIdentity(reference=reference, status=status, account_records=records)


@dataclass(frozen=True, slots=True)
class SecurityIdentityReport:
    """Report-ready security principals separated from external account evidence."""

    principals: tuple[PrincipalIdentity, ...]

    @property
    def conclusions(self) -> tuple[str, ...]:
        """Return safe report conclusions for every SID reference."""
        return tuple(principal.conclusion for principal in self.principals)

    @property
    def sid_references(self) -> tuple[SecurityPrincipalReference, ...]:
        """Return the original SID references from the security descriptor."""
        return tuple(principal.reference for principal in self.principals)


def build_security_identity_report(
    descriptor: SecurityDescriptor, registry: AccountRegistry | None = None
) -> SecurityIdentityReport:
    """Build a report from parsed descriptor SIDs and optional external account records."""
    return SecurityIdentityReport(
        principals=tuple(resolve_principal(reference, registry) for reference in descriptor.principal_references())
    )


class Secure:
    """Lookup security descriptors from the ``$Secure`` file, or optionally just a file-like object of the ``$SDS``.

    Only one the ``record`` or ``sds`` arguments needs to be provided.

    Args:
        record: The MFT record of the ``$Secure`` file, used when opening from a full NTFS volume.
        sds: A file-like object of the ``$SDS`` stream, used when opening from separate system files.
    """

    def __init__(self, record: MftRecord = None, sds: BinaryIO | None = None):
        self.record = record
        self.sds = None
        self.sii = None

        if record:
            self.sds = record.open("$SDS")
            self.sii = record.index("$SII")
        elif sds:
            self.sds = sds

        if not self.sds:
            raise ValueError("Either record or SDS stream is required")

        # Hack for file-like objects that don't have a .size attribute
        if not hasattr(self.sds, "size"):
            self.sds.size = self.sds.seek(0, io.SEEK_END)

        self.lookup = lru_cache(4096)(self.lookup)

    def _iter_entries(self, offset: int = 0) -> Iterator[c_ntfs._SECURITY_DESCRIPTOR_HEADER]:
        """Iterate over all SDS entries, optionally starting from a specific offset.

        Args:
            offset: Optional offset to start iterating from.
        """
        fh = self.sds
        while True:
            fh.seek(offset)

            try:
                entry = c_ntfs._SECURITY_DESCRIPTOR_HEADER(fh)
            except EOFError:
                break

            if entry.Length == 0 or entry.Offset > self.sds.size or entry.Length > 0x10000:
                # The SDS is supposedly duplicated at 0x40000 increments (256k)? Try to parse again from there
                offset += 0x40000 - (offset % 0x40000)
                continue

            yield entry

            offset += entry.Length
            # Align to 16 bytes with some bit magic
            offset += -(offset) & 0xF

    def lookup(self, security_id: int) -> SecurityDescriptor:
        """Lookup a security descriptor by the security ID.

        An index is used if available (``$SII``), otherwise we iterate all entries until we find the correct one.

        Args:
            security_id: The security ID to lookup.

        Raises:
            KeyError: If the security ID can't be found.
        """
        if self.sii:
            # If we have an index, we can land directly at the right offset
            sii_entry = c_ntfs._SECURITY_DESCRIPTOR_HEADER(self.sii.search(security_id).data)
            offset = sii_entry.Offset
        else:
            # Otherwise we need to "bruteforce" our way to the correct offset
            offset = 0

        for entry in self._iter_entries(offset):
            if entry.SecurityId == security_id:
                # Jackpot
                return SecurityDescriptor(self.sds)

        raise KeyError(f"Couldn't find security ID: {security_id}")

    def descriptors(self) -> Iterator[SecurityDescriptor]:
        """Return all security descriptors."""
        for _ in self._iter_entries():
            yield SecurityDescriptor(self.sds)


class SecurityDescriptor:
    """Parse a security descriptor from a file-like object.

    Args:
        fh: The file-like object to parse a security descriptor from.
    """

    def __init__(self, fh: BinaryIO):
        offset = fh.tell()
        self.header = c_ntfs._SECURITY_DESCRIPTOR_RELATIVE(fh)

        self.owner = None
        self.group = None
        self.sacl = None
        self.dacl = None

        if self.header.Owner:
            fh.seek(offset + self.header.Owner)
            self.owner = read_sid(fh)

        if self.header.Group:
            fh.seek(offset + self.header.Group)
            self.group = read_sid(fh)

        if self.header.Sacl:
            fh.seek(offset + self.header.Sacl)
            self.sacl = ACL(fh)

        if self.header.Dacl:
            fh.seek(offset + self.header.Dacl)
            self.dacl = ACL(fh)

    def principal_references(self) -> tuple[SecurityPrincipalReference, ...]:
        """Return every SID reference and the descriptor field that contains it."""
        references: list[SecurityPrincipalReference] = []

        if self.owner:
            references.append(SecurityPrincipalReference(self.owner, SecurityPrincipalRole.OWNER))
        if self.group:
            references.append(SecurityPrincipalReference(self.group, SecurityPrincipalRole.GROUP))

        for index, ace in enumerate(self.sacl.ace if self.sacl else ()):
            references.extend(ace.principal_references(SecurityPrincipalRole.SACL_ACE, index))
        for index, ace in enumerate(self.dacl.ace if self.dacl else ()):
            references.extend(ace.principal_references(SecurityPrincipalRole.DACL_ACE, index))

        return tuple(references)

    def identity_report(self, registry: AccountRegistry | None = None) -> SecurityIdentityReport:
        """Build a report that separates descriptor SIDs from external account names."""
        return build_security_identity_report(self, registry)


class ACL:
    """Parse an ACL from a file-like object.

    Args:
        fh: The file-like object to parse an ACL from.
    """

    def __init__(self, fh: BinaryIO):
        self.header = c_ntfs._ACL(fh)
        self.ace = [ACE(fh) for _ in range(self.header.AceCount)]


class ACE:
    """Parse an ACE from a file-like object.

    Args:
        fh: The file-like object to parse an ACE from.
    """

    def __init__(self, fh: BinaryIO):
        self.header = c_ntfs._ACE_HEADER(fh)
        self.data = fh.read(self.header.AceSize - len(c_ntfs._ACE_HEADER))

        self.mask = None
        self.flags = None
        self.object_type = None
        self.inherited_object_type = None
        self.sid = None
        self.compound_type = None
        self.server_sid = None

        buf = io.BytesIO(self.data)
        if self.is_standard_ace:
            self.mask = c_ntfs.DWORD(buf)
            self.sid = read_sid(buf)
        elif self.is_compound_ace:
            self.mask = c_ntfs.DWORD(buf)
            self.compound_type = c_ntfs.COMPOUND_ACE_TYPE(buf)
            c_ntfs.USHORT(buf)
            self.server_sid = read_sid(buf)
            self.sid = read_sid(buf)
        elif self.is_object_ace:
            self.mask = c_ntfs.DWORD(buf)
            self.flags = c_ntfs.DWORD(buf)
            if self.flags & ACE_OBJECT_FLAGS.ACE_OBJECT_TYPE_PRESENT:
                self.object_type = UUID(bytes_le=buf.read(16))
            if self.flags & ACE_OBJECT_FLAGS.ACE_INHERITED_OBJECT_TYPE_PRESENT:
                self.inherited_object_type = UUID(bytes_le=buf.read(16))
            self.sid = read_sid(buf)

        self.application_data = buf.read() or None

    def __repr__(self) -> str:
        if self.is_standard_ace:
            return f"<{self.header.AceType.name} mask=0x{self.mask:x} sid={self.sid}>"
        if self.is_compound_ace:
            return (
                f"<{self.header.AceType.name} mask=0x{self.mask:x} type={self.compound_type.name}"
                f" server_sid={self.server_sid} client_sid={self.sid}>"
            )
        if self.is_object_ace:
            return (
                f"<{self.header.AceType.name} mask=0x{self.mask:x} flags={self.flags} object_type={self.object_type}"
                f" inherited_object_type={self.inherited_object_type} sid={self.sid}>"
            )
        return f"<ACE type={self.header.AceType} flags={self.header.AceFlags} size={self.header.AceSize}>"

    @property
    def type(self) -> ACE_TYPE:
        """Return the ACE type."""
        return self.header.AceType

    @property
    def is_standard_ace(self) -> bool:
        """Return whether this ACE is a standard ACE."""
        return self.header.AceType in (
            ACE_TYPE.ACCESS_ALLOWED,
            ACE_TYPE.ACCESS_DENIED,
            ACE_TYPE.SYSTEM_AUDIT,
            ACE_TYPE.SYSTEM_ALARM,
            ACE_TYPE.ACCESS_ALLOWED_CALLBACK,
            ACE_TYPE.ACCESS_DENIED_CALLBACK,
            ACE_TYPE.SYSTEM_AUDIT_CALLBACK,
            ACE_TYPE.SYSTEM_ALARM_CALLBACK,
            ACE_TYPE.SYSTEM_MANDATORY_LABEL,
            ACE_TYPE.SYSTEM_RESOURCE_ATTRIBUTE,
            ACE_TYPE.SYSTEM_SCOPED_POLICY_ID,
            ACE_TYPE.SYSTEM_PROCESS_TRUST_LABEL,
            ACE_TYPE.SYSTEM_ACCESS_FILTER,
        )

    @property
    def is_compound_ace(self) -> bool:
        """Return whether this ACE is a compound ACE."""
        return self.header.AceType == ACE_TYPE.ACCESS_ALLOWED_COMPOUND

    @property
    def is_object_ace(self) -> bool:
        """Return whether this ACE is an object ACE."""
        return self.header.AceType in (
            ACE_TYPE.ACCESS_ALLOWED_OBJECT,
            ACE_TYPE.ACCESS_DENIED_OBJECT,
            ACE_TYPE.SYSTEM_AUDIT_OBJECT,
            ACE_TYPE.SYSTEM_ALARM_OBJECT,
            ACE_TYPE.ACCESS_ALLOWED_CALLBACK_OBJECT,
            ACE_TYPE.ACCESS_DENIED_CALLBACK_OBJECT,
            ACE_TYPE.SYSTEM_AUDIT_CALLBACK_OBJECT,
            ACE_TYPE.SYSTEM_ALARM_CALLBACK_OBJECT,
        )

    def principal_references(
        self, role: SecurityPrincipalRole, acl_index: int
    ) -> tuple[SecurityPrincipalReference, ...]:
        """Return the SID references contained by this ACE and their descriptor roles."""
        references = []
        if self.server_sid:
            server_role = (
                SecurityPrincipalRole.SACL_COMPOUND_SERVER
                if role == SecurityPrincipalRole.SACL_ACE
                else SecurityPrincipalRole.DACL_COMPOUND_SERVER
            )
            references.append(SecurityPrincipalReference(self.server_sid, server_role, acl_index))
        if self.sid:
            references.append(SecurityPrincipalReference(self.sid, role, acl_index))
        return tuple(references)
