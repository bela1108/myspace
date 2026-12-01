"""
Read-only parsing and source indexing for organization-private pcapng
block specifications.

The investigation scenario handled by this module is the following:

* Several organizations hand over pcapng captures containing *private*
  blocks.
* An organization may independently emit **registration blocks** that
  describe the meaning of a numeric private code; such a specification
  only applies to the records that follow it inside the same section.
* Only specifications coming from *explicitly authorized* organizations
  are decoded and used to annotate records.
* Private blocks that are unknown (or come from a non-authorized / not
  yet registered organization) are never modified: the original
  :class:`~pcapng.blocks.UnknownBlock` objects stay untouched and their
  raw bytes are preserved in the index.
* When a new Section Header Block is seen the active specifications are
  re-evaluated: the registry is section scoped and a registration in one
  section never leaks into the next one.
* Two organizations may use the same numeric code.  The lookup key is
  therefore ``(organization, code)``: a specification registered by one
  organization is only ever attached to records that carry that same
  organization identity, so codes shared across organizations are never
  borrowed from each other.

The analysis entry point is :func:`index_stream` (and the
:class:`PrivateBlockIndexer` for streaming / custom driving).  The module
also ships a small, self-describing TLV wire convention (see
:data:`PRIVATE_PAYLOAD_MAGIC`) used by the bundled helpers and tests;
the decoder additionally understands JSON payloads and the standard
pcapng Custom Block (Private Enterprise Number) framing.

Everything in this module is read-only with respect to the parsed
stream: blocks and their raw data are never mutated and no output file
is written by the analysis path.
"""

import io
import json
import struct

from pcapng.blocks import SectionHeader, UnknownBlock
from pcapng.scanner import FileScanner

__all__ = [
    # Wire constants / codec
    "CUSTOM_BLOCK_TYPE",
    "PRIVATE_SPEC_BLOCK_TYPE",
    "PRIVATE_RECORD_BLOCK_TYPE",
    "PRIVATE_PAYLOAD_MAGIC",
    "ROLE_SPEC",
    "ROLE_RECORD",
    "PrivatePayload",
    "encode_private_payload",
    "decode_private_payload",
    "frame_private_block",
    "build_spec_block",
    "build_record_block",
    # Domain model
    "Organization",
    "AuthorizedOrganizations",
    "AuthorizationPolicy",
    "AllowAllOrganizations",
    "PrivateSpec",
    "SourceRef",
    "SourceIndex",
    "Annotation",
    "PreservedPrivateBlock",
    "SectionAnalysis",
    "PrivateAnalysis",
    "PrivateSpecRegistry",
    "PrivateBlockIndexer",
    "PrivateBlockParser",
    "PrivateBlockReader",
    "PrivateSourceIndex",
    # Convenience entry points
    "index_stream",
    "index_file",
    "index_sources",
    "scan_private",
    "iter_private_annotations",
    "read_private_blocks",
    "parse_private_block",
    # Friendly aliases
    "Org",
    "PrivateBlockSpec",
    "PrivateBlockRegistry",
    "PrivateIndexer",
    "PrivateAnalyzer",
    "PrivateBlockParser",
    "PrivateBlockReader",
    "PrivateSourceIndex",
    "ProvenanceIndex",
    "PrivateIndexResult",
    "analyze_private_blocks",
    "build_private_index",
    "read_private_blocks",
    "parse_private_block",
]

# ---------------------------------------------------------------------------
# Wire constants
# ---------------------------------------------------------------------------

#: Standard pcapng Custom Block type (see the pcapng specification).  Its
#: body starts with a 32-bit IANA Private Enterprise Number (PEN).
CUSTOM_BLOCK_TYPE = 0x00000BA0

#: Block type used by the canonical registration / specification blocks
#: emitted by :func:`build_spec_block` (ASCII ``PSRB``).
PRIVATE_SPEC_BLOCK_TYPE = 0x50535242

#: Block type used by the canonical private record blocks emitted by
#: :func:`build_record_block` (ASCII ``PRCB``).
PRIVATE_RECORD_BLOCK_TYPE = 0x50524342

#: Magic prefix of the canonical TLV private payload (ASCII ``PRV1``).
PRIVATE_PAYLOAD_MAGIC = b"PRV1"

ROLE_SPEC = 1
ROLE_RECORD = 2

# TLV tags for the canonical payload encoding.
TAG_ORG_ID = 1  # UTF-8 organization key / identifier
TAG_ORG_PEN = 2  # u32 Private Enterprise Number
TAG_CODE = 3  # u32 numeric private code
TAG_SPEC_NAME = 4  # UTF-8 human readable name of the code
TAG_DESCRIPTION = 5  # UTF-8 specification / explanation text
TAG_ORG_NAME = 6  # UTF-8 display name of the organization
TAG_RECORD_DATA = 7  # opaque record payload, preserved byte for byte
TAG_ROLE = 8  # u8 role (ROLE_SPEC / ROLE_RECORD)

_STRING_TAGS = {
    TAG_ORG_ID,
    TAG_SPEC_NAME,
    TAG_DESCRIPTION,
    TAG_ORG_NAME,
}

_JSON_KEY_ALIASES = {
    "organization": "organization",
    "org": "organization",
    "org_id": "organization",
    "organization_id": "organization",
    "institution": "organization",
    "agency": "organization",
    "pen": "pen",
    "enterprise_number": "pen",
    "private_enterprise_number": "pen",
    "code": "code",
    "block_code": "code",
    "numeric_code": "code",
    "type_code": "code",
    "name": "name",
    "spec_name": "name",
    "block_name": "name",
    "title": "name",
    "description": "description",
    "desc": "description",
    "summary": "description",
    "note": "description",
    "notes": "description",
    "explanation": "description",
    "org_name": "org_name",
    "organization_name": "org_name",
    "institution_name": "org_name",
    "role": "role",
    "kind": "role",
    "data": "record_data",
    "payload": "record_data",
    "record_data": "record_data",
    "raw": "record_data",
}


def _endian_struct(endianness):
    if endianness in (">", "!"):
        return ">"
    if endianness == "=":
        return "="
    return "<"


def _u32(value, endianness):
    return struct.pack(_endian_struct(endianness) + "I", int(value) & 0xFFFFFFFF)


def _read_u32(data, offset, endianness):
    return struct.unpack(
        _endian_struct(endianness) + "I", data[offset:offset + 4]
    )[0]


# ---------------------------------------------------------------------------
# Organization identity and authorization
# ---------------------------------------------------------------------------

class Organization(object):
    """Identity of an organization issuing private blocks.

    An organization is identified either by an IANA Private Enterprise
    Number (``pen``, a numeric code carried by standard Custom Blocks)
    or by a stable textual identifier (``org_id``).  At least one of the
    two should be provided.
    """

    __slots__ = ("org_id", "pen", "name")

    def __init__(self, org_id=None, pen=None, name=None):
        if isinstance(org_id, Organization):
            other = org_id
            org_id, pen, name = other.org_id, other.pen, other.name
        if pen is not None:
            pen = int(pen)
        if org_id is not None and not isinstance(org_id, str):
            # Allow Organization(12345) as a shorthand for a PEN.
            if pen is None and isinstance(org_id, int):
                pen = int(org_id)
                org_id = None
            else:
                org_id = str(org_id)
        if isinstance(org_id, str) and org_id.strip().isdigit() and pen is None:
            # A numeric textual identity is the same namespace as a PEN.
            pen = int(org_id.strip())
            org_id = None
        self.org_id = org_id
        self.pen = pen
        self.name = name or (org_id if org_id is not None else (
            "PEN:{0}".format(pen) if pen is not None else "unknown-org"
        ))

    @classmethod
    def coerce(cls, value):
        """Coerce a ``str``/``int``/mapping/Organization into an Organization."""
        if value is None or isinstance(value, Organization):
            return value
        if isinstance(value, cls):
            return value
        if isinstance(value, int):
            return cls(pen=value)
        if isinstance(value, str):
            return cls(org_id=value)
        if isinstance(value, dict):
            return cls(
                org_id=value.get("org_id") or value.get("id") or value.get("name"),
                pen=value.get("pen") or value.get("enterprise_number"),
                name=value.get("name"),
            )
        raise TypeError("Cannot coerce {0!r} into an Organization".format(value))

    @property
    def key(self):
        """Hashable canonical identity used in registry lookups."""
        if self.pen is not None:
            return ("pen", self.pen)
        return ("id", self.org_id)

    @property
    def label(self):
        return self.name

    def matches(self, other):
        """Return whether ``other`` denotes the same organization."""
        if not isinstance(other, Organization):
            other = Organization.coerce(other)
        if other is None:
            return False
        if self.pen is not None and other.pen is not None:
            return self.pen == other.pen
        if self.org_id is not None and other.org_id is not None:
            return self.org_id == other.org_id
        return self.key == other.key

    def to_dict(self):
        return {"org_id": self.org_id, "pen": self.pen, "name": self.name}

    def __eq__(self, other):
        return isinstance(other, Organization) and self.key == other.key

    def __hash__(self):
        return hash(self.key)

    def __repr__(self):
        return "<Organization {0}>".format(self.label)


Org = Organization


class AuthorizationPolicy(object):
    """Base class for organization authorization policies."""

    def allows(self, organization):  # pragma: no cover - interface
        raise NotImplementedError


class AllowAllOrganizations(AuthorizationPolicy):
    """Policy authorizing every organization (used when no allowlist is given)."""

    def allows(self, organization):
        return True

    def __repr__(self):
        return "<AllowAllOrganizations>"


class AuthorizedOrganizations(AuthorizationPolicy):
    """Explicit allowlist of organizations permitted to register specs."""

    def __init__(self, organizations=None):
        self._organizations = {}
        if organizations:
            for item in organizations:
                self.add(item)

    def add(self, organization):
        org = Organization.coerce(organization)
        if org is None:
            return self
        self._organizations[org.key] = org
        return self

    def allows(self, organization):
        if organization is None:
            return False
        org = Organization.coerce(organization)
        if org is None:
            return False
        if org.key in self._organizations:
            return True
        return any(
            configured.matches(org)
            for configured in self._organizations.values()
        )

    def __contains__(self, organization):
        return self.allows(organization)

    def __len__(self):
        return len(self._organizations)

    def to_list(self):
        return [org.to_dict() for org in self._organizations.values()]

    def __repr__(self):
        return "<AuthorizedOrganizations {0!r}>".format(self.to_list())


# Friendly alias
Authorization = AuthorizedOrganizations


def coerce_authorization(authorized_orgs):
    """Normalize the various accepted authorization inputs into a policy."""
    if authorized_orgs is None:
        return AllowAllOrganizations()
    if isinstance(authorized_orgs, AuthorizationPolicy):
        return authorized_orgs
    if isinstance(authorized_orgs, (str, int, Organization, dict)):
        return AuthorizedOrganizations([authorized_orgs])
    try:
        return AuthorizedOrganizations(list(authorized_orgs))
    except TypeError:
        return AuthorizedOrganizations([authorized_orgs])


# ---------------------------------------------------------------------------
# Source provenance index
# ---------------------------------------------------------------------------

class SourceRef(object):
    """Location of a block inside a parsed pcapng source.

    This is the entry of the *source index*: it records where a
    registration block (or an annotated record) lives so that every
    explanatory note can be traced back to the exact block that supplied
    it.
    """

    __slots__ = (
        "source_id",
        "file",
        "section",
        "stream_index",
        "section_index",
        "block_type",
        "offset",
        "length",
        "org_key",
        "org_label",
        "code",
    )

    def __init__(
        self,
        source_id=None,
        file=None,
        section=None,
        stream_index=None,
        section_index=None,
        block_type=None,
        offset=None,
        length=None,
        org_key=None,
        org_label=None,
        code=None,
    ):
        self.source_id = source_id
        self.file = file
        self.section = section
        self.stream_index = stream_index
        self.section_index = section_index
        self.block_type = block_type
        self.offset = offset
        self.length = length
        self.org_key = org_key
        self.org_label = org_label
        self.code = code

    def to_dict(self):
        return {
            "source_id": self.source_id,
            "file": self.file,
            "section": self.section,
            "stream_index": self.stream_index,
            "section_index": self.section_index,
            "block_type": (
                "0x{0:08X}".format(self.block_type)
                if isinstance(self.block_type, int)
                else self.block_type
            ),
            "offset": self.offset,
            "length": self.length,
            "organization": self.org_label,
            "org_key": list(self.org_key) if self.org_key is not None else None,
            "code": self.code,
        }

    def __repr__(self):
        return (
            "<SourceRef {sid} file={file} section={section} "
            "block=#{idx} type=0x{bt:08X} offset={offset}>"
        ).format(
            sid=self.source_id,
            file=self.file,
            section=self.section,
            idx=self.stream_index,
            bt=self.block_type or 0,
            offset=self.offset,
        )


SourceLocation = SourceRef
Provenance = SourceRef
SourceIndexEntry = SourceRef


class SourceIndex(object):
    """Ordered, queryable index of registration / provenance sources."""

    def __init__(self):
        self.entries = []
        self._by_id = {}
        self._by_org_code = {}

    def add(self, ref):
        if ref.source_id is None:
            ref.source_id = "S{0:04d}".format(len(self.entries) + 1)
        self.entries.append(ref)
        self._by_id[ref.source_id] = ref
        if ref.org_key is not None and ref.code is not None:
            self._by_org_code.setdefault((ref.org_key, ref.code), []).append(ref)
        return ref

    def get(self, source_id):
        return self._by_id.get(source_id)

    def for_org_code(self, organization, code):
        org = Organization.coerce(organization)
        return list(self._by_org_code.get((org.key, code), []))

    def for_code(self, code):
        """Return all sources registering ``code`` for any organization."""
        return [ref for ref in self.entries if ref.code == code]

    def __iter__(self):
        return iter(self.entries)

    def __len__(self):
        return len(self.entries)

    def to_list(self):
        return [ref.to_dict() for ref in self.entries]

    def __repr__(self):
        return "<SourceIndex {0} sources>".format(len(self.entries))


ProvenanceIndex = SourceIndex
SourceMap = SourceIndex


# ---------------------------------------------------------------------------
# Specification / annotation / preservation model
# ---------------------------------------------------------------------------

class PrivateSpec(object):
    """A registered private-block specification (the "private block note").

    A spec is always owned by exactly one :class:`Organization` and
    describes one numeric ``code``.  The ``source`` is the
    :class:`SourceRef` of the registration block that confirmed it.
    """

    __slots__ = (
        "organization",
        "code",
        "name",
        "description",
        "source",
        "confirmed",
        "metadata",
    )

    def __init__(
        self,
        organization,
        code,
        description="",
        name=None,
        source=None,
        confirmed=True,
        metadata=None,
    ):
        self.organization = Organization.coerce(organization)
        self.code = int(code)
        self.name = name
        self.description = description or ""
        self.source = source
        self.confirmed = bool(confirmed)
        self.metadata = dict(metadata or {})

    @property
    def key(self):
        return (self.organization.key, self.code)

    @classmethod
    def from_dict(cls, data, source=None):
        org = Organization.coerce(
            data.get("organization")
            or data.get("org")
            or {"org_id": data.get("org_id"), "pen": data.get("pen")}
        )
        return cls(
            organization=org,
            code=data["code"],
            description=data.get("description", ""),
            name=data.get("name"),
            source=source,
            confirmed=data.get("confirmed", True),
            metadata={k: v for k, v in data.items() if k not in (
                "organization", "org", "org_id", "pen", "code",
                "description", "name", "confirmed",
            )},
        )

    def to_dict(self):
        return {
            "organization": self.organization.to_dict(),
            "code": self.code,
            "name": self.name,
            "description": self.description,
            "confirmed": self.confirmed,
            "source": self.source.to_dict() if self.source is not None else None,
            "metadata": self.metadata,
        }

    def __eq__(self, other):
        return (
            isinstance(other, PrivateSpec)
            and self.key == other.key
            and self.description == other.description
            and self.name == other.name
        )

    def __repr__(self):
        return "<PrivateSpec {org} code=0x{code:08X} {desc!r}>".format(
            org=self.organization.label, code=self.code, desc=self.description
        )


PrivateBlockSpec = PrivateSpec
BlockSpec = PrivateSpec
PrivateSpecification = PrivateSpec
SpecDefinition = PrivateSpec


class Annotation(object):
    """Supplementary explanation attached to one record block.

    The annotation keeps two provenance points: ``record`` (the block
    being explained) and ``source`` (the registration block whose spec
    supplies the explanation).
    """

    __slots__ = ("organization", "code", "spec", "description", "record", "source")

    def __init__(self, organization, code, spec, record, source):
        self.organization = Organization.coerce(organization)
        self.code = int(code)
        self.spec = spec
        self.description = spec.description if spec is not None else None
        self.record = record
        self.source = source

    def to_dict(self):
        return {
            "organization": self.organization.to_dict(),
            "code": self.code,
            "description": self.description,
            "spec_name": self.spec.name if self.spec is not None else None,
            "record": self.record.to_dict() if self.record is not None else None,
            "source": self.source.to_dict() if self.source is not None else None,
        }

    def __repr__(self):
        return "<Annotation org={org} code=0x{code:08X} -> source={src}>".format(
            org=self.organization.label,
            code=self.code,
            src=self.source.source_id if self.source is not None else None,
        )


PrivateAnnotation = Annotation
BlockAnnotation = Annotation


class PreservedPrivateBlock(object):
    """A private block that could not be (or must not be) interpreted.

    The original block remains available through the scanner; this record
    only keeps the index-facing metadata and a byte-for-byte copy of the
    private payload so unknown blocks are preserved for later analysis.
    """

    __slots__ = ("location", "block_type", "data", "reason", "organization", "code")

    def __init__(self, location, block_type, data, reason,
                 organization=None, code=None):
        self.location = location
        self.block_type = block_type
        self.data = bytes(data) if data is not None else b""
        self.reason = reason
        self.organization = Organization.coerce(organization) if organization else None
        self.code = code

    @property
    def data_hex(self):
        return self.data.hex()

    def to_dict(self):
        return {
            "location": self.location.to_dict() if self.location is not None else None,
            "block_type": "0x{0:08X}".format(self.block_type)
            if isinstance(self.block_type, int) else self.block_type,
            "reason": self.reason,
            "organization": self.organization.to_dict() if self.organization else None,
            "code": self.code,
            "data_hex": self.data_hex,
            "data_length": len(self.data),
        }

    def __repr__(self):
        return (
            "<PreservedPrivateBlock type=0x{bt:08X} reason={reason} "
            "{n} bytes>".format(
                bt=self.block_type or 0,
                reason=self.reason,
                n=len(self.data),
            )
        )


RawPrivateBlock = PreservedPrivateBlock
UnresolvedPrivateBlock = PreservedPrivateBlock


class SectionAnalysis(object):
    """Index state for a single pcapng section (SHB delimited)."""

    __slots__ = ("index", "header", "endianness", "registry", "specs",
                 "annotations", "preserved")

    def __init__(self, index, header=None, endianness="<", authorization=None):
        self.index = index
        self.header = header
        self.endianness = endianness
        self.registry = PrivateSpecRegistry(authorization=authorization, section=index)
        self.specs = []
        self.annotations = []
        self.preserved = []

    def to_dict(self):
        return {
            "section": self.index,
            "endianness": self.endianness,
            "specs": [spec.to_dict() for spec in self.specs],
            "annotations": [ann.to_dict() for ann in self.annotations],
            "preserved": [item.to_dict() for item in self.preserved],
        }

    def __repr__(self):
        return "<SectionAnalysis #{0} specs={1} annotations={2} preserved={3}>".format(
            self.index, len(self.specs), len(self.annotations), len(self.preserved)
        )


class PrivateAnalysis(object):
    """Result of a read-only private-block index over one or more sources."""

    def __init__(self, file_label=None, authorization=None):
        self.file_label = file_label
        self.authorization = authorization
        self.sections = []
        self.source_index = SourceIndex()
        self.annotations = []
        self.preserved = []
        self.blocks = []

    @property
    def sources(self):
        return self.source_index.entries

    def annotation_for_stream_index(self, stream_index):
        for ann in self.annotations:
            if ann.record is not None and ann.record.stream_index == stream_index:
                return ann
        return None

    def specs_for(self, organization, code):
        org = Organization.coerce(organization)
        result = []
        for section in self.sections:
            spec = section.registry.get(org, code)
            if spec is not None:
                result.append(spec)
        return result

    def merge(self, other):
        """Merge another :class:`PrivateAnalysis` (e.g. another source file)."""
        self.sections.extend(other.sections)
        for ref in other.source_index.entries:
            # Re-issue source ids so the combined index has unique ids;
            # annotation/spec objects share these very ref instances.
            ref.source_id = None
            self.source_index.add(ref)
        self.annotations.extend(other.annotations)
        self.preserved.extend(other.preserved)
        self.blocks.extend(other.blocks)
        return self

    def to_dict(self):
        return {
            "file": self.file_label,
            "authorized_organizations": (
                self.authorization.to_list()
                if isinstance(self.authorization, AuthorizedOrganizations)
                else "*"
            ),
            "source_index": self.source_index.to_list(),
            "sections": [section.to_dict() for section in self.sections],
            "annotations": [ann.to_dict() for ann in self.annotations],
            "preserved": [item.to_dict() for item in self.preserved],
        }

    def __repr__(self):
        return (
            "<PrivateAnalysis file={file} sections={secs} sources={srcs} "
            "annotations={anns} preserved={pres}>"
        ).format(
            file=self.file_label,
            secs=len(self.sections),
            srcs=len(self.source_index),
            anns=len(self.annotations),
            pres=len(self.preserved),
        )


PrivateIndexResult = PrivateAnalysis
PrivateReport = PrivateAnalysis
AnalysisResult = PrivateAnalysis


# ---------------------------------------------------------------------------
# Section-scoped specification registry
# ---------------------------------------------------------------------------

class PrivateSpecRegistry(object):
    """Section-scoped registry of active ``(organization, code)`` specs.

    The registry is the stateful core of the feature.  It is deliberately
    keyed by the pair ``(organization key, numeric code)`` so that two
    organizations sharing a code never overwrite or borrow each other's
    specifications.
    """

    def __init__(self, authorization=None, section=0):
        self.authorization = coerce_authorization(authorization)
        self.section = section
        self._specs = {}  # (org_key, code) -> latest PrivateSpec
        self.history = []  # all registered PrivateSpec in order

    def authorize(self, organization):
        """Add an organization to the allowlist (when policy is explicit)."""
        if isinstance(self.authorization, AuthorizedOrganizations):
            self.authorization.add(organization)
        else:
            # Switch an allow-all registry to an explicit allowlist that
            # already contains every organization seen so far?  Keep it
            # predictable: replace with an explicit policy containing the
            # requested organization only.
            self.authorization = AuthorizedOrganizations([organization])
        return self

    def is_authorized(self, organization):
        return self.authorization.allows(Organization.coerce(organization))

    def register(self, spec):
        """Register (or replace the latest) specification for its key."""
        if not isinstance(spec, PrivateSpec):
            spec = PrivateSpec.from_dict(spec)
        spec.organization = Organization.coerce(spec.organization)
        self._specs[spec.key] = spec
        self.history.append(spec)
        return spec

    def register_dict(self, data, source=None):
        return self.register(PrivateSpec.from_dict(data, source=source))

    def get(self, organization, code):
        """Return the active spec for exactly ``(organization, code)``."""
        org = Organization.coerce(organization)
        if org is None:
            return None
        return self._specs.get((org.key, int(code)))

    def resolve(self, organization, code):
        """Alias for :meth:`get`."""
        return self.get(organization, code)

    def describe(self, organization, code):
        spec = self.get(organization, code)
        return spec.description if spec is not None else None

    def annotate(self, organization, code, record_ref=None):
        """Build an :class:`Annotation` for a record of this org/code.

        Returns ``None`` when the owning organization has no confirmed
        registration for the code in the current section.  In particular
        it never falls back to a specification registered by another
        organization that happens to use the same numeric code.
        """
        spec = self.get(organization, code)
        if spec is None or not spec.confirmed:
            return None
        return Annotation(
            organization=spec.organization,
            code=spec.code,
            spec=spec,
            record=record_ref,
            source=spec.source,
        )

    def keys(self):
        return list(self._specs.keys())

    def __contains__(self, key):
        org, code = key
        return (Organization.coerce(org).key, int(code)) in self._specs

    def __len__(self):
        return len(self._specs)

    def __repr__(self):
        return "<PrivateSpecRegistry section={0} specs={1}>".format(
            self.section, len(self._specs)
        )


PrivateBlockRegistry = PrivateSpecRegistry
PrivateRegistry = PrivateSpecRegistry
SpecRegistry = PrivateSpecRegistry
BlockSpecRegistry = PrivateSpecRegistry


# ---------------------------------------------------------------------------
# Payload codec (canonical TLV + tolerant JSON / TLV detection)
# ---------------------------------------------------------------------------

class PrivatePayload(object):
    """Decoded view of a private block payload."""

    __slots__ = ("role", "organization", "pen", "code", "name",
                 "description", "org_name", "record_data", "raw")

    def __init__(self, role=None, organization=None, pen=None, code=None,
                 name=None, description=None, org_name=None, record_data=None,
                 raw=b""):
        self.role = role
        self.pen = pen
        self.org_name = org_name
        if organization is not None:
            self.organization = Organization.coerce(organization)
        elif pen is not None:
            self.organization = Organization(pen=pen, name=org_name)
        else:
            self.organization = None
        self.code = None if code is None else int(code)
        self.name = name
        self.description = description
        self.record_data = record_data
        self.raw = raw

    def to_spec(self, source=None, confirmed=True):
        return PrivateSpec(
            organization=self.organization,
            code=self.code,
            description=self.description or "",
            name=self.name,
            source=source,
            confirmed=confirmed,
        )

    def __repr__(self):
        return "<PrivatePayload role={role} org={org} code={code}>".format(
            role=self.role, org=self.organization.label if self.organization else None,
            code=self.code,
        )


def _encode_tlv(items, endianness="<"):
    out = io.BytesIO()
    for tag, value in items:
        if isinstance(value, str):
            value = value.encode("utf-8")
        elif value is None:
            value = b""
        out.write(struct.pack(_endian_struct(endianness) + "HH", int(tag), len(value)))
        out.write(value)
        padding = (4 - (len(value) % 4)) % 4
        if padding:
            out.write(b"\x00" * padding)
    return out.getvalue()


def _decode_tlv(data, endianness="<", require_known=True):
    items = []
    pos = 0
    fmt = _endian_struct(endianness)
    while pos + 4 <= len(data):
        tag, length = struct.unpack(fmt + "HH", data[pos:pos + 4])
        pos += 4
        if length > len(data) - pos:
            return None
        value = data[pos:pos + length]
        pos += length
        # TLV values are 4-byte padded in the canonical encoding; skip
        # the padding only when it matches the declared alignment.
        pad = (4 - (length % 4)) % 4
        if pad and pos + pad <= len(data):
            pos += pad
        if require_known and tag not in (
            TAG_ORG_ID, TAG_ORG_PEN, TAG_CODE, TAG_SPEC_NAME,
            TAG_DESCRIPTION, TAG_ORG_NAME, TAG_RECORD_DATA, TAG_ROLE,
        ):
            return None
        items.append((tag, value))
    if pos != len(data):
        return None
    return items


def _payload_from_items(items, raw):
    values = {}
    for tag, value in items:
        values.setdefault(tag, value)

    def text(tag):
        value = values.get(tag)
        if value is None:
            return None
        return value.rstrip(b"\x00").decode("utf-8", "replace")

    # Numeric fields are decoded with the section endianness by
    # ``_fix_tlv_endianness`` immediately after construction.
    pen = None
    code = None
    role = None
    if TAG_ROLE in values and values[TAG_ROLE]:
        role = values[TAG_ROLE][0]
    org_id = text(TAG_ORG_ID)
    org_name = text(TAG_ORG_NAME)
    organization = None
    if pen is not None:
        organization = Organization(pen=pen, name=org_name)
    elif org_id is not None:
        organization = Organization(org_id=org_id, name=org_name)
    record_data = values.get(TAG_RECORD_DATA)
    return PrivatePayload(
        role=role,
        organization=organization,
        pen=pen,
        code=code,
        name=text(TAG_SPEC_NAME),
        description=text(TAG_DESCRIPTION),
        org_name=org_name,
        record_data=record_data,
        raw=raw,
    )


def _decode_json_payload(data):
    raw = bytes(data)
    candidates = []
    try:
        candidates.append(raw.rstrip(b"\x00").decode("utf-8").strip())
    except UnicodeDecodeError:
        pass
    # Tolerate a binary prefix (e.g. a leading PEN u32) before JSON.
    brace_positions = [pos for pos in (raw.find(b"{"), raw.find(b"[")) if pos >= 0]
    if brace_positions:
        start = min(brace_positions)
        try:
            candidates.append(raw[start:].rstrip(b"\x00").decode("utf-8").strip())
        except UnicodeDecodeError:
            pass
    for stripped in candidates:
        if not stripped or stripped[0] not in "{[":
            continue
        try:
            obj = json.loads(stripped)
        except (ValueError, TypeError):
            continue
        if isinstance(obj, list):
            # A list of registration records: the single-block decoder
            # represents the first object; ``decode_private_payloads``
            # expands whole lists.
            obj = obj[0] if obj and isinstance(obj[0], dict) else None
        if isinstance(obj, dict):
            return _payload_from_mapping(obj, raw)
    return None


def _decode_kv_payload(data):
    """Decode a simple ``key=value`` / ``key: value`` text specification."""
    try:
        text_data = bytes(data).rstrip(b"\x00").decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not text_data.strip() or ("=" not in text_data and ":" not in text_data):
        return None
    mapping = {}
    recognized = 0
    for line in text_data.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        separator = "=" if "=" in line else ":"
        key, value = line.split(separator, 1)
        key = key.strip().lower().replace("-", "_").replace(" ", "_")
        value = value.strip().strip("\"").strip("'")
        canonical = _JSON_KEY_ALIASES.get(key, key)
        if canonical in (
            "organization", "pen", "code", "name", "description",
            "org_name", "role", "record_data",
        ):
            recognized += 1
        mapping[canonical] = value
    if recognized < 2 or "code" not in mapping:
        return None
    return _payload_from_mapping(mapping, data)


def _payload_from_mapping(obj, raw):
    def pick(*names):
        for name in names:
            if name in obj and obj[name] is not None:
                return obj[name]
        return None

    # Allow a nested registration/spec object.
    nested = pick("spec", "registration", "private_spec", "block")
    if isinstance(nested, dict):
        merged = dict(obj)
        merged.update(nested)
        obj = merged

    org_value = pick("organization", "org", "org_id", "organization_id",
                      "institution", "agency")
    pen_value = pick("pen", "enterprise_number", "private_enterprise_number")
    code_value = pick("code", "block_code", "numeric_code", "type_code")
    name_value = pick("name", "spec_name", "block_name", "title")
    desc_value = pick("description", "desc", "summary", "note", "notes",
                      "explanation")
    org_name_value = pick("org_name", "organization_name", "institution_name")
    role_value = pick("role", "kind")
    data_value = pick("data", "payload", "record_data", "raw")

    organization = Organization.coerce(org_value) if org_value is not None else None
    pen = None
    if pen_value is not None:
        pen = int(pen_value)
        if organization is None:
            organization = Organization(pen=pen, name=org_name_value)
    elif organization is not None and organization.pen is not None:
        pen = organization.pen

    code = int(code_value) if code_value is not None else None
    role = None
    if isinstance(role_value, int):
        role = role_value
    elif isinstance(role_value, str):
        lowered = role_value.lower()
        if "spec" in lowered or "regist" in lowered or "desc" in lowered:
            role = ROLE_SPEC
        elif "record" in lowered or "data" in lowered:
            role = ROLE_RECORD

    record_data = None
    if isinstance(data_value, (bytes, bytearray)):
        record_data = bytes(data_value)
    elif isinstance(data_value, str):
        try:
            record_data = bytes.fromhex(data_value)
        except ValueError:
            record_data = data_value.encode("utf-8")

    return PrivatePayload(
        role=role,
        organization=organization,
        pen=pen,
        code=code,
        name=None if name_value is None else str(name_value),
        description=None if desc_value is None else str(desc_value),
        org_name=None if org_name_value is None else str(org_name_value),
        record_data=record_data,
        raw=raw,
    )


def decode_private_payload(data, endianness="<"):
    """Decode a private block payload into a :class:`PrivatePayload`.

    Returns ``None`` when the bytes do not match any supported private
    specification convention; callers must then preserve the block raw.
    """
    if not data:
        return None
    data = bytes(data)

    if data.startswith(PRIVATE_PAYLOAD_MAGIC):
        items = _decode_tlv(data[len(PRIVATE_PAYLOAD_MAGIC):], endianness)
        if items is None:
            return None
        payload = _payload_from_items(items, data)
        # Numeric TLV values are decoded using the section endianness.
        payload = _fix_tlv_endianness(payload, items, endianness)
        return payload

    json_payload = _decode_json_payload(data)
    if json_payload is not None and (
        json_payload.code is not None or json_payload.description
        or json_payload.organization is not None
    ):
        return json_payload

    kv_payload = _decode_kv_payload(data)
    if kv_payload is not None and kv_payload.code is not None:
        return kv_payload

    # Conservative fallback: a magic-less TLV stream using known tags.
    items = _decode_tlv(data, endianness)
    if items is not None:
        tags = {tag for tag, _ in items}
        if TAG_CODE in tags and (TAG_DESCRIPTION in tags or TAG_ROLE in tags
                                or TAG_ORG_PEN in tags or TAG_ORG_ID in tags):
            payload = _payload_from_items(items, data)
            return _fix_tlv_endianness(payload, items, endianness)

    return None


def decode_private_payloads(data, endianness="<"):
    """Decode possibly multiple JSON registration records in one payload."""
    payload = decode_private_payload(data, endianness)
    if payload is None:
        return []
    # JSON lists are collapsed to the first element by the single decoder;
    # handle lists explicitly here.
    try:
        obj = json.loads(bytes(data).decode("utf-8").strip())
    except (ValueError, UnicodeDecodeError):
        return [payload]
    if isinstance(obj, list) and all(isinstance(item, dict) for item in obj):
        return [_payload_from_mapping(item, bytes(data)) for item in obj]
    return [payload]


def _fix_tlv_endianness(payload, items, endianness):
    fmt = _endian_struct(endianness)
    values = {}
    for tag, value in items:
        values.setdefault(tag, value)
    if TAG_ORG_PEN in values and len(values[TAG_ORG_PEN]) >= 4:
        payload.pen = struct.unpack(fmt + "I", values[TAG_ORG_PEN][:4])[0]
        if payload.organization is None or payload.organization.pen is None:
            payload.organization = Organization(pen=payload.pen, name=payload.org_name)
        else:
            payload.organization.pen = payload.pen
    if TAG_CODE in values and len(values[TAG_CODE]) >= 4:
        payload.code = struct.unpack(fmt + "I", values[TAG_CODE][:4])[0]
    return payload


def encode_private_payload(role=None, organization=None, code=None, name=None,
                           description=None, org_name=None, record_data=None,
                           pen=None, endianness="<"):
    """Encode the canonical TLV private payload (with ``PRV1`` magic)."""
    org = Organization.coerce(organization) if organization is not None else None
    if pen is not None and org is None:
        org = Organization(pen=pen)
    items = []
    if role is not None:
        items.append((TAG_ROLE, struct.pack("B", int(role))))
    if org is not None:
        if org.org_id is not None:
            items.append((TAG_ORG_ID, org.org_id.encode("utf-8")))
        if org.pen is not None:
            items.append((TAG_ORG_PEN, _u32(org.pen, endianness)))
        if org.name and org.name != org.org_id and not (
            org.pen is not None and org.name == "PEN:{0}".format(org.pen)
        ):
            items.append((TAG_ORG_NAME, org.name.encode("utf-8")))
    if org_name is not None:
        items.append((TAG_ORG_NAME, str(org_name).encode("utf-8")))
    if code is not None:
        items.append((TAG_CODE, _u32(code, endianness)))
    if name is not None:
        items.append((TAG_SPEC_NAME, str(name).encode("utf-8")))
    if description is not None:
        items.append((TAG_DESCRIPTION, str(description).encode("utf-8")))
    if record_data is not None:
        if isinstance(record_data, str):
            record_data = record_data.encode("utf-8")
        items.append((TAG_RECORD_DATA, bytes(record_data)))
    return PRIVATE_PAYLOAD_MAGIC + _encode_tlv(items, endianness)


def frame_private_block(block_type, body, endianness="<"):
    """Frame a payload as a pcapng block (type + length + padding + trailer)."""
    body = bytes(body)
    padded = body + b"\x00" * ((4 - (len(body) % 4)) % 4)
    block_length = 12 + len(padded)
    fmt = _endian_struct(endianness)
    out = io.BytesIO()
    out.write(struct.pack(fmt + "I", block_type & 0xFFFFFFFF))
    out.write(struct.pack(fmt + "I", block_length))
    out.write(padded)
    out.write(struct.pack(fmt + "I", block_length))
    return out.getvalue()


def build_spec_block(organization, code, description="", name=None, pen=None,
                    block_type=PRIVATE_SPEC_BLOCK_TYPE, endianness="<"):
    """Build a canonical registration/spec pcapng block as bytes."""
    body = encode_private_payload(
        role=ROLE_SPEC,
        organization=organization,
        pen=pen,
        code=code,
        name=name,
        description=description,
        endianness=endianness,
    )
    return frame_private_block(block_type, body, endianness)


def build_record_block(organization, code, record_data=b"", pen=None,
                      block_type=PRIVATE_RECORD_BLOCK_TYPE, endianness="<",
                      name=None, description=None):
    """Build a canonical private record pcapng block as bytes."""
    body = encode_private_payload(
        role=ROLE_RECORD,
        organization=organization,
        pen=pen,
        code=code,
        name=name,
        description=description,
        record_data=record_data,
        endianness=endianness,
    )
    return frame_private_block(block_type, body, endianness)


# ---------------------------------------------------------------------------
# Position-tracking stream wrapper
# ---------------------------------------------------------------------------

class _PositionStream(object):
    """Wrap a binary stream while counting bytes read (for source offsets)."""

    def __init__(self, stream):
        object.__setattr__(self, "_stream", stream)
        object.__setattr__(self, "pos", 0)

    def read(self, size=-1):
        stream = object.__getattribute__(self, "_stream")
        if size is None or size < 0:
            data = stream.read()
        else:
            data = stream.read(size)
        if data:
            current = object.__getattribute__(self, "pos")
            object.__setattr__(self, "pos", current + len(data))
        return data

    def tell(self):
        return object.__getattribute__(self, "pos")

    def seek(self, offset, whence=0):
        stream = object.__getattribute__(self, "_stream")
        result = stream.seek(offset, whence)
        new_pos = stream.tell() if hasattr(stream, "tell") else offset
        object.__setattr__(self, "pos", new_pos)
        return result

    def __getattr__(self, name):
        return getattr(object.__getattribute__(self, "_stream"), name)


# ---------------------------------------------------------------------------
# Streaming indexer / analyzer
# ---------------------------------------------------------------------------

class PrivateBlockIndexer(object):
    """Feed pcapng blocks in stream order and build the private index.

    Usage::

        indexer = PrivateBlockIndexer(authorized_orgs=["ACME", 4242])
        scanner = FileScanner(fp)
        for block in scanner:
            indexer.feed(block)
        result = indexer.result()

    The indexer is stateful across sections: a
    :class:`~pcapng.blocks.SectionHeader` starts a fresh section registry,
    so specifications are re-judged for every new section.
    """

    def __init__(self, authorized_orgs=None, file_label=None,
                 keep_blocks=True, decoder=None, initial_specs=None):
        self.authorization = coerce_authorization(authorized_orgs)
        self.file_label = file_label
        self.keep_blocks = keep_blocks
        self.decoder = decoder  # optional callable(block, data, endianness)
        self.analysis = PrivateAnalysis(file_label=file_label,
                                        authorization=self.authorization)
        self._section = None
        self._stream_index = -1
        self._section_index = -1
        self._endianness = "<"
        self._seed_specs = self._coerce_seed_specs(initial_specs)

    def _coerce_seed_specs(self, initial_specs):
        """Normalize an independently registered catalog of specs."""
        if not initial_specs:
            return []
        if isinstance(initial_specs, PrivateSpecRegistry):
            raw_specs = list(initial_specs.history)
        else:
            try:
                raw_specs = list(initial_specs)
            except TypeError:
                raw_specs = [initial_specs]
        seeds = []
        for item in raw_specs:
            if isinstance(item, PrivateSpec):
                spec = item
            else:
                spec = PrivateSpec.from_dict(item)
            if spec.source is None:
                ref = SourceRef(
                    file="independent-registry",
                    section=None,
                    stream_index=None,
                    block_type=None,
                    org_key=spec.organization.key,
                    org_label=spec.organization.label,
                    code=spec.code,
                )
                self.analysis.source_index.add(ref)
                spec = PrivateSpec(
                    organization=spec.organization,
                    code=spec.code,
                    description=spec.description,
                    name=spec.name,
                    source=ref,
                    confirmed=spec.confirmed,
                    metadata=spec.metadata,
                )
            seeds.append(spec)
        return seeds

    # -- lifecycle ---------------------------------------------------------

    def begin_section(self, block, offset=None):
        self._stream_index += 1
        self._section_index = 0
        endianness = getattr(block, "endianness", "<") or "<"
        self._endianness = endianness
        section = SectionAnalysis(
            index=len(self.analysis.sections),
            header=block,
            endianness=endianness,
            authorization=self.authorization,
        )
        self.analysis.sections.append(section)
        self._section = section
        if self.keep_blocks:
            self.analysis.blocks.append(block)
        # An independently registered catalog is seeded into every section;
        # in-file registrations remain strictly section scoped and override
        # the seed for their (organization, code) key.
        for seed in self._seed_specs:
            section.registry.register(seed)
            section.specs.append(seed)
        return section

    def feed(self, block, offset=None):
        """Process one block; return the :class:`Annotation` created (if any)."""
        if isinstance(block, SectionHeader):
            self.begin_section(block, offset=offset)
            return None

        self._stream_index += 1
        self._section_index += 1
        if self._section is None:
            # Defensive: FileScanner guarantees an SHB first, but allow
            # feeding arbitrary block iterables in tests.
            self.begin_section(SectionHeader(endianness=self._endianness), offset=None)

        if self.keep_blocks:
            self.analysis.blocks.append(block)

        block_type = self._block_type(block)
        location = SourceRef(
            file=self.file_label,
            section=self._section.index,
            stream_index=self._stream_index,
            section_index=self._section_index,
            block_type=block_type,
            offset=offset,
        )

        payload_data, org_hint = self._extract_payload(block)
        if payload_data is None:
            return None

        payloads = self._decode(block, payload_data)
        if not payloads:
            self._preserve(location, block_type, payload_data,
                           reason="unrecognized_private_block")
            return None

        created = []
        for payload in payloads:
            if org_hint is not None and payload.organization is None:
                payload.organization = org_hint
                if payload.pen is None:
                    payload.pen = getattr(org_hint, "pen", None)
            ann = self._process_payload(payload, location, block_type, payload_data)
            if ann is not None:
                created.append(ann)
        return created[0] if created else None

    def _process_payload(self, payload, location, block_type, raw_data):
        org = payload.organization
        code = payload.code
        is_spec = payload.role == ROLE_SPEC or (
            payload.description is not None and code is not None
            and payload.role != ROLE_RECORD
        )

        if is_spec and code is not None:
            return self._ingest_spec(payload, location, block_type, raw_data, org, code)

        if code is not None:
            return self._match_record(
                payload, location, block_type, raw_data, org, code
            )

        # Payload carries neither a code nor a spec description: preserve.
        self._preserve(location, block_type, raw_data,
                       reason="missing_numeric_code", organization=org)
        return None

    def _ingest_spec(self, payload, location, block_type, raw_data, org, code):
        if org is None:
            self._preserve(location, block_type, raw_data,
                           reason="registration_without_organization")
            return None

        if not self.authorization.allows(org):
            self._preserve(
                location, block_type, raw_data,
                reason="organization_not_authorized",
                organization=org, code=code,
            )
            return None

        source_ref = SourceRef(
            file=self.file_label,
            section=self._section.index,
            stream_index=location.stream_index,
            section_index=location.section_index,
            block_type=block_type,
            offset=location.offset,
            length=len(raw_data),
            org_key=org.key,
            org_label=org.label,
            code=code,
        )
        self.analysis.source_index.add(source_ref)
        location.source_id = source_ref.source_id

        spec = payload.to_spec(source=source_ref, confirmed=True)
        self._section.registry.register(spec)
        self._section.specs.append(spec)
        return None

    def _match_record(self, payload, location, block_type, raw_data, org, code):
        annotation = self._section.registry.annotate(org, code, record_ref=location)
        if annotation is None:
            reason = "no_confirmed_spec_for_org_code"
            if org is not None:
                # Distinguish the dangerous collision case for the index.
                if self._code_known_for_other_org(org, code):
                    reason = "code_registered_by_other_organization_only"
            self._preserve(
                location, block_type, raw_data, reason=reason,
                organization=org, code=code,
            )
            return None

        location.org_key = annotation.organization.key
        location.org_label = annotation.organization.label
        location.code = code
        self._section.annotations.append(annotation)
        self.analysis.annotations.append(annotation)
        return annotation

    def _code_known_for_other_org(self, org, code):
        for key in self._section.registry.keys():
            org_key, reg_code = key
            if reg_code == code and org_key != org.key:
                return True
        return False

    def _preserve(self, location, block_type, data, reason,
                   organization=None, code=None):
        item = PreservedPrivateBlock(
            location=location,
            block_type=block_type,
            data=data,
            reason=reason,
            organization=organization,
            code=code,
        )
        self._section.preserved.append(item)
        self.analysis.preserved.append(item)
        return item

    # -- extraction / decoding --------------------------------------------

    @staticmethod
    def _block_type(block):
        # UnknownBlock stores its type in its own slot and does not run
        # Block.__init__ (so ``_decoded`` is absent); asking for the
        # base ``magic_number`` slot would recurse through __getattr__.
        if isinstance(block, UnknownBlock):
            return block.block_type
        return getattr(type(block), "magic_number", None)

    def _extract_payload(self, block):
        """Return ``(payload_bytes, org_hint)`` for a private-ish block."""
        if isinstance(block, UnknownBlock):
            data = bytes(block.data)
            block_type = block.block_type
        else:
            data = None
            options = getattr(block, "options", None)
            if options is not None:
                # Custom options (codes 2988/2989/19372/19373) already carry
                # a PEN prefix decoded as ``(pen, value)`` tuples.
                for option_name in ("custom_bytes", "custom_str",
                                    "custom_bytes_safe", "custom_str_safe"):
                    try:
                        values = options.get_all(option_name)
                    except (KeyError, AttributeError):
                        continue
                    for value in values:
                        if isinstance(value, tuple) and len(value) == 2:
                            pen, custom = value
                            if isinstance(custom, str):
                                custom = custom.encode("utf-8")
                            return bytes(custom), Organization(pen=pen)
            return None, None

        org_hint = None
        if block_type == CUSTOM_BLOCK_TYPE and len(data) >= 4:
            pen = struct.unpack(
                _endian_struct(self._endianness) + "I", data[:4]
            )[0]
            org_hint = Organization(pen=pen)
            data = data[4:]
        return data, org_hint

    def _decode(self, block, data):
        if self.decoder is not None:
            try:
                custom = self.decoder(block, data, self._endianness)
            except Exception:
                custom = None
            if custom is not None:
                return custom if isinstance(custom, list) else [custom]
        try:
            return decode_private_payloads(data, self._endianness)
        except Exception:
            return []

    def result(self):
        return self.analysis


PrivateBlockAnalyzer = PrivateBlockIndexer
PrivateIndexer = PrivateBlockIndexer
PrivateAnalyzer = PrivateBlockIndexer
PrivateBlockParser = PrivateBlockIndexer
PrivateBlockReader = PrivateBlockIndexer
PrivateSourceIndex = SourceIndex


def index_stream(stream, authorized_orgs=None, file_label=None, keep_blocks=True,
                 decoder=None, initial_specs=None):
    """Parse a pcapng stream and build its read-only private index.

    :param stream: a binary file-like object (or ``bytes`` wrapped in
        :class:`io.BytesIO` by the caller).
    :param authorized_orgs: optional allowlist of organizations (PEN
        integers, textual ids, :class:`Organization` objects or an
        iterable of them).  ``None`` authorizes every organization.
    :param file_label: label stored on every :class:`SourceRef` (useful
        when indexing several files).
    :param initial_specs: optional independently registered catalog of
        :class:`PrivateSpec` objects (or dicts) seeded into every section;
        in-file registrations still follow the per-section reset rule.
    :return: a :class:`PrivateAnalysis`.
    """
    if isinstance(stream, (bytes, bytearray)):
        stream = io.BytesIO(bytes(stream))
    positioned = _PositionStream(stream)
    scanner = FileScanner(positioned)
    indexer = PrivateBlockIndexer(
        authorized_orgs=authorized_orgs,
        file_label=file_label,
        keep_blocks=keep_blocks,
        decoder=decoder,
        initial_specs=initial_specs,
    )
    iterator = iter(scanner)
    while True:
        start_offset = positioned.tell()
        try:
            block = next(iterator)
        except StopIteration:
            break
        indexer.feed(block, offset=start_offset)
    return indexer.result()


analyze_private_blocks = index_stream
parse_private_blocks = index_stream
build_private_index = index_stream
read_private_blocks = index_stream
parse_private_block = index_stream


def index_file(path, authorized_orgs=None, file_label=None, keep_blocks=True,
               decoder=None, initial_specs=None):
    """Open a pcapng file path and index its private blocks (read-only)."""
    label = file_label or str(path)
    with open(str(path), "rb") as fp:
        return index_stream(
            fp, authorized_orgs=authorized_orgs,
            file_label=label, keep_blocks=keep_blocks, decoder=decoder,
            initial_specs=initial_specs,
        )


def index_sources(sources, authorized_orgs=None, keep_blocks=False, decoder=None,
                  initial_specs=None):
    """Index several pcapng sources (paths or file-like objects).

    ``sources`` may be a list of paths / streams or a mapping of
    ``label -> path_or_stream``.  Returns a merged :class:`PrivateAnalysis`
    with a combined source index.
    """
    if isinstance(sources, dict):
        items = list(sources.items())
    else:
        items = [(None, source) for source in sources]
    merged = None
    for label, source in items:
        if hasattr(source, "read"):
            result = index_stream(
                source, authorized_orgs=authorized_orgs,
                file_label=label, keep_blocks=keep_blocks, decoder=decoder,
                initial_specs=initial_specs,
            )
        else:
            result = index_file(
                source, authorized_orgs=authorized_orgs,
                file_label=label or str(source), keep_blocks=keep_blocks,
                decoder=decoder, initial_specs=initial_specs,
            )
        if merged is None:
            merged = result
        else:
            merged.merge(result)
    if merged is None:
        merged = PrivateAnalysis(authorization=coerce_authorization(authorized_orgs))
    return merged


def scan_private(stream, authorized_orgs=None, file_label=None):
    """Return ``(scanner, analysis)`` while scanning a stream."""
    if isinstance(stream, (bytes, bytearray)):
        stream = io.BytesIO(bytes(stream))
    positioned = _PositionStream(stream)
    scanner = FileScanner(positioned)
    indexer = PrivateBlockIndexer(
        authorized_orgs=authorized_orgs, file_label=file_label,
    )
    iterator = iter(scanner)
    while True:
        start_offset = positioned.tell()
        try:
            block = next(iterator)
        except StopIteration:
            break
        indexer.feed(block, offset=start_offset)
    return scanner, indexer.result()


def iter_private_annotations(stream, authorized_orgs=None, file_label=None):
    """Yield ``(block, annotation_or_None)`` pairs in stream order."""
    if isinstance(stream, (bytes, bytearray)):
        stream = io.BytesIO(bytes(stream))
    positioned = _PositionStream(stream)
    scanner = FileScanner(positioned)
    indexer = PrivateBlockIndexer(
        authorized_orgs=authorized_orgs, file_label=file_label,
        keep_blocks=False,
    )
    iterator = iter(scanner)
    while True:
        start_offset = positioned.tell()
        try:
            block = next(iterator)
        except StopIteration:
            break
        annotation = indexer.feed(block, offset=start_offset)
        yield block, annotation
