"""
Class to read the symbol table from a Mach-O header
"""

from __future__ import with_statement

import sys

from macholib.mach_o import (
    CPU_TYPE_NAMES,
    MH_CIGAM_64,
    MH_MAGIC_64,
    N_ABS,
    N_EXT,
    N_INDR,
    N_PBUD,
    N_PEXT,
    N_SECT,
    N_STAB,
    N_TYPE,
    N_UNDF,
    dylib_module,
    dylib_reference,
    dylib_table_of_contents,
    nlist,
    nlist_64,
    relocation_info,
)

__all__ = [
    "SymbolTable",
    "PublicSymbol",
    "PublicInterfaceAudit",
    "SymbolDefinition",
    "audit_public_interface",
    "public_symbols",
    "classify_symbol",
    "symbol_kind",
    "is_public_symbol",
    "is_exported",
    "is_public_export",
    "PublicInterface",
    "SymbolAudit",
]


# Status values used by the public interface audit.  Only entries with the
# ``PUBLIC`` status are counted as approved link targets; ``REVIEW`` entries
# are those that could not be verified and must be inspected by hand.
PUBLIC = "public"
REVIEW = "review"
LOCAL = "local"
DEBUG = "debug"
PRIVATE = "private"
UNDEFINED = "undefined"
ALIAS = "alias"
COMMON = "common"
ABSOLUTE = "absolute"
SECTION = "section"
PREBOUND = "prebound"
UNKNOWN = "unknown"


def _as_int(value):
    return int(value)


class _SymbolName(str):
    """Text symbol name that also compares equal to its byte form.

    Symbol tables store names as bytes while most callers prefer text.  This
    keeps both spellings comparable without forcing one representation on the
    audit result.
    """

    def __eq__(self, other):
        if isinstance(other, (bytes, bytearray)):
            return self.encode("utf-8") == bytes(other)
        return str.__eq__(self, other)

    def __ne__(self, other):
        result = self.__eq__(other)
        if result is NotImplemented:
            return result
        return not result

    def __hash__(self):
        return str.__hash__(self)

    def decode(self, encoding="utf-8", errors="strict"):
        return self.encode(encoding, errors)

    @property
    def bytes(self):
        return self.encode("utf-8")


def _symbol_name(name):
    """Return a printable symbol name.

    The symbol table stores names as bytes, but the public interface is easier
    to consume (and to compare) when names are text.
    """

    if isinstance(name, bytes):
        return _SymbolName(name.decode("utf-8", "replace"))
    if isinstance(name, bytearray):
        return _SymbolName(bytes(name).decode("utf-8", "replace"))
    if isinstance(name, str):
        return _SymbolName(name)
    return _SymbolName("") if name is None else _SymbolName(str(name))


def _string_at(table, offset):
    """Read a NUL terminated string from a string table."""

    if table is None:
        return None
    try:
        offset = int(offset)
    except (TypeError, ValueError):
        return None
    if offset < 0 or offset >= len(table):
        return None

    terminator = b"\x00" if isinstance(table, bytes) else "\x00"
    end = table.find(terminator, offset)
    if end < 0:
        return None
    raw = table[offset:end]
    if isinstance(raw, bytes):
        return raw.decode("utf-8", "replace")
    if isinstance(raw, bytearray):
        return bytes(raw).decode("utf-8", "replace")
    return raw


def _symbol_type(cmd):
    return _as_int(cmd.n_type)


def classify_symbol(cmd):
    """Classify a single ``nlist`` entry.

    The result describes what the entry means to the linker.  Debugging
    entries (``N_STAB``) and local entries are deliberately given their own
    names so that callers cannot accidentally treat them as exports.
    """

    bits = _symbol_type(cmd)
    if bits & N_STAB:
        return DEBUG
    if bits & N_PEXT:
        return PRIVATE

    symbol_type = bits & N_TYPE
    if symbol_type == N_UNDF:
        if bits & N_EXT and _as_int(cmd.n_value) != 0:
            return COMMON
        return UNDEFINED
    if symbol_type == N_ABS:
        return ABSOLUTE
    if symbol_type == N_SECT:
        return SECTION
    if symbol_type == N_INDR:
        return ALIAS
    if symbol_type == N_PBUD:
        return PREBOUND
    return UNKNOWN


def is_public_symbol(cmd):
    """Return True when *cmd* is a linkable public definition.

    Symbols defined in a section or at an absolute address and exported with
    ``N_EXT`` are public.  Debug, private, and undefined entries are not,
    even when they carry ``N_EXT``.  An external indirect (alias) entry is a
    public export candidate; :func:`audit_public_interface` additionally
    verifies that the target it points at is itself public before crediting
    the alias.
    """

    kind = classify_symbol(cmd)
    bits = _symbol_type(cmd)
    if kind == ALIAS:
        return bool(bits & N_EXT)
    if kind not in (SECTION, ABSOLUTE, COMMON):
        return False
    if not (bits & N_EXT):
        return False
    if kind == SECTION and _as_int(cmd.n_sect) == 0:
        return False
    return True


class SymbolDefinition(object):
    """The actual storage location shared by one or more symbol names."""

    __slots__ = ("name", "address", "section", "kind")

    def __init__(self, name, address, section, kind):
        self.name = name
        self.address = address
        self.section = section
        self.kind = kind

    def as_dict(self):
        return {
            "name": self.name,
            "address": self.address,
            "section": self.section,
            "kind": self.kind,
        }

    to_dict = as_dict

    def __getitem__(self, key):
        try:
            return getattr(self, key)
        except AttributeError:
            raise KeyError(key)

    def get(self, key, default=None):
        return getattr(self, key, default)

    def __eq__(self, other):
        if isinstance(other, SymbolDefinition):
            return (
                self.name,
                self.address,
                self.section,
                self.kind,
            ) == (
                other.name,
                other.address,
                other.section,
                other.kind,
            )
        return NotImplemented

    def __ne__(self, other):
        result = self.__eq__(other)
        if result is NotImplemented:
            return result
        return not result

    def __hash__(self):
        return hash((self.name, self.address, self.section, self.kind))

    def __repr__(self):
        return "<SymbolDefinition %s @ 0x%x>" % (self.name, self.address)

    def __str__(self):
        if self.section:
            return "%s @ 0x%x (section %d)" % (
                self.name,
                self.address,
                self.section,
            )
        return "%s @ 0x%x" % (self.name, self.address)


class PublicSymbol(object):
    """One entry in the public interface audit.

    ``status`` is ``public`` for a verified export, ``review`` when the entry
    could not be verified, and a descriptive value (``local``, ``debug``,
    ``undefined``, ...) for entries that are intentionally not part of the
    public interface.

    For aliases, ``definition`` points at the target's real definition and
    ``alias_of``/``resolved_name`` expose the shared name.  This makes the
    alias display the definition it actually shares instead of inventing a
    second definition for the alias name.
    """

    __slots__ = (
        "name",
        "status",
        "kind",
        "address",
        "section",
        "definition",
        "alias_of",
        "reason",
        "raw_name",
        "nlist",
        "index",
    )

    def __init__(
        self,
        name,
        status,
        kind,
        address=None,
        section=None,
        definition=None,
        alias_of=None,
        reason=None,
        raw_name=None,
        nlist=None,
        index=None,
    ):
        self.name = name
        self.status = status
        self.kind = kind
        self.address = address
        self.section = section
        self.definition = definition
        self.alias_of = alias_of
        self.reason = reason
        self.raw_name = raw_name if raw_name is not None else name
        self.nlist = nlist
        self.index = index

    @property
    def is_public(self):
        return self.status == PUBLIC

    @property
    def is_exported(self):
        return self.is_public

    @property
    def is_local(self):
        return self.status == LOCAL

    @property
    def is_debug(self):
        return self.status == DEBUG

    @property
    def is_alias(self):
        return self.alias_of is not None

    @property
    def needs_review(self):
        return self.status == REVIEW

    @property
    def resolved_name(self):
        if self.definition is not None:
            return self.definition.name
        return self.name

    @property
    def definition_name(self):
        return self.resolved_name

    @property
    def target(self):
        return self.alias_of

    @property
    def shared_with(self):
        return self.alias_of

    @property
    def shared_definition(self):
        return self.is_alias

    @property
    def credited(self):
        return self.is_public

    def as_dict(self):
        return {
            "name": self.name,
            "status": self.status,
            "kind": self.kind,
            "address": self.address,
            "section": self.section,
            "definition": (
                self.definition.as_dict() if self.definition is not None else None
            ),
            "alias_of": self.alias_of,
            "resolved_name": self.resolved_name,
            "shared_definition": self.shared_definition,
            "reason": self.reason,
            "index": self.index,
        }

    to_dict = as_dict

    def __getitem__(self, key):
        try:
            return getattr(self, key)
        except AttributeError:
            raise KeyError(key)

    def get(self, key, default=None):
        return getattr(self, key, default)

    def keys(self):
        return [slot for slot in self.__slots__]

    def items(self):
        return [(key, getattr(self, key)) for key in self.keys()]

    def values(self):
        return [getattr(self, key) for key in self.keys()]

    def __iter__(self):
        return iter(self.keys())

    def __repr__(self):
        return "<PublicSymbol %s %s %s>" % (self.name, self.status, self.kind)

    def __str__(self):
        if self.status == PUBLIC:
            return "public %s -> %s" % (self.name, self.definition)
        if self.status == REVIEW:
            return "review %s: %s" % (self.name, self.reason)
        return "%s %s" % (self.status, self.name)


def _definition_for(cmd, name):
    return SymbolDefinition(
        name,
        _as_int(cmd.n_value),
        _as_int(cmd.n_sect),
        classify_symbol(cmd),
    )


class PublicInterfaceAudit(object):
    """Architecture-level acceptance result for a public symbol interface."""

    def __init__(self, nlists=None, strtab=None, approved=None, architecture=None):
        if hasattr(nlists, "nlists"):
            source = nlists
            nlists = getattr(source, "nlists", [])
            if strtab is None:
                strtab = getattr(source, "strtab", None)
            if architecture is None:
                architecture = getattr(source, "architecture", None)
        elif hasattr(nlists, "headers") and hasattr(nlists, "filename"):
            source = SymbolTable(nlists)
            nlists = source.nlists
            if strtab is None:
                strtab = source.strtab
            if architecture is None:
                architecture = source.architecture

        self.architecture = architecture
        self.nlists = list(nlists or [])
        self.strtab = strtab
        self.approved_names = None
        if approved is not None:
            if isinstance(approved, (bytes, str)):
                approved = [approved]
            self.approved_names = {_symbol_name(name) for name in approved}

        self.public = []
        self.review = []
        self.excluded = []
        self.definitions = {}
        self.symbols = {}
        self.notes = []

        self._audit()

    def _audit(self):
        public_by_name = {}
        aliases = []

        for index, entry in enumerate(self.nlists):
            cmd, raw_name = entry
            name = _symbol_name(raw_name)
            kind = classify_symbol(cmd)
            bits = _symbol_type(cmd)

            if not name:
                self.review.append(
                    PublicSymbol(
                        name,
                        REVIEW,
                        kind,
                        reason="empty symbol name",
                        raw_name=raw_name,
                        nlist=cmd,
                        index=index,
                    )
                )
                continue

            if kind == DEBUG:
                self.excluded.append(
                    PublicSymbol(
                        name,
                        DEBUG,
                        kind,
                        reason="debugging symbol (N_STAB)",
                        raw_name=raw_name,
                        nlist=cmd,
                        index=index,
                    )
                )
                continue

            if kind == PRIVATE:
                self.excluded.append(
                    PublicSymbol(
                        name,
                        PRIVATE,
                        kind,
                        reason="private external symbol (N_PEXT)",
                        raw_name=raw_name,
                        nlist=cmd,
                        index=index,
                    )
                )
                continue

            if not (bits & N_EXT):
                self.excluded.append(
                    PublicSymbol(
                        name,
                        LOCAL,
                        kind,
                        reason="local symbol (not exported)",
                        raw_name=raw_name,
                        nlist=cmd,
                        index=index,
                    )
                )
                continue

            if kind in (UNDEFINED, PREBOUND):
                self.excluded.append(
                    PublicSymbol(
                        name,
                        UNDEFINED,
                        kind,
                        reason="undefined symbol (import, not an export)",
                        raw_name=raw_name,
                        nlist=cmd,
                        index=index,
                    )
                )
                continue

            if kind == ALIAS:
                target = _string_at(self.strtab, cmd.n_value)
                aliases.append((index, cmd, raw_name, name, target))
                continue

            if kind in (SECTION, ABSOLUTE, COMMON):
                if kind == SECTION and _as_int(cmd.n_sect) == 0:
                    self.review.append(
                        PublicSymbol(
                            name,
                            REVIEW,
                            kind,
                            reason="section definition has no section number",
                            raw_name=raw_name,
                            nlist=cmd,
                            index=index,
                        )
                    )
                    continue
                definition = _definition_for(cmd, name)
                public_by_name.setdefault(name, []).append(
                    PublicSymbol(
                        name,
                        PUBLIC,
                        kind,
                        address=definition.address,
                        section=definition.section,
                        definition=definition,
                        raw_name=raw_name,
                        nlist=cmd,
                        index=index,
                    )
                )
                continue

            self.review.append(
                PublicSymbol(
                    name,
                    REVIEW,
                    kind,
                    reason="unrecognized symbol type 0x%x" % bits,
                    raw_name=raw_name,
                    nlist=cmd,
                    index=index,
                )
            )

        # Aliases may form chains, so resolve them in passes.  An alias can
        # only be credited once the definition it ultimately shares has been
        # verified as public.
        pending = aliases
        while pending:
            remaining = []
            progress = False
            for index, cmd, raw_name, name, target in pending:
                if target is None:
                    remaining.append((index, cmd, raw_name, name, target))
                    continue

                resolved = self._resolve_definition(target, public_by_name)
                if resolved is None:
                    remaining.append((index, cmd, raw_name, name, target))
                    continue

                progress = True
                public_by_name.setdefault(name, []).append(
                    PublicSymbol(
                        name,
                        PUBLIC,
                        ALIAS,
                        address=resolved.address,
                        section=resolved.section,
                        definition=resolved,
                        alias_of=target,
                        raw_name=raw_name,
                        nlist=cmd,
                        index=index,
                    )
                )
            if not progress:
                break
            pending = remaining

        for index, cmd, raw_name, name, target in pending:
            reason = "alias target could not be read from string table"
            if target is not None:
                reason = "alias target %s has no verified public definition" % (target,)
            self.review.append(
                PublicSymbol(
                    name,
                    REVIEW,
                    ALIAS,
                    reason=reason,
                    alias_of=target,
                    raw_name=raw_name,
                    nlist=cmd,
                    index=index,
                )
            )

        self._finalize(public_by_name)

    def _resolve_definition(self, target, public_by_name):
        """Resolve an alias target, following N_INDR chains."""

        seen = set()
        current = target
        while current is not None and current not in seen:
            seen.add(current)
            candidates = public_by_name.get(current)
            if not candidates:
                return None
            for candidate in candidates:
                if candidate.kind != ALIAS:
                    return candidate.definition
            # All definitions for this name are themselves aliases.  Resolve
            # the first one that has a concrete target.
            current = candidates[0].alias_of
        return None

    def _finalize(self, public_by_name):
        for name, entries in public_by_name.items():
            unique = {}
            for entry in entries:
                unique[entry.definition] = entry
            if len(unique) == 1:
                entry = entries[0]
                self.public.append(entry)
                self.symbols[name] = entry
                if isinstance(entry.raw_name, bytes):
                    self.symbols[entry.raw_name] = entry
            else:
                for entry in entries:
                    self.review.append(
                        PublicSymbol(
                            name,
                            REVIEW,
                            entry.kind,
                            address=entry.address,
                            section=entry.section,
                            definition=entry.definition,
                            alias_of=entry.alias_of,
                            reason="conflicting public definitions for the same name",
                            raw_name=entry.raw_name,
                            nlist=entry.nlist,
                            index=entry.index,
                        )
                    )

        # Coalesce symbols that share one storage location.  Two public names
        # at the same address/section are aliases of the same definition, and
        # the report should display that single definition instead of
        # inventing one per name.  Common symbols are sized, not addressed, so
        # they keep their own definition.
        storage = {}
        shared_definitions = {}
        for entry in self.public:
            definition = entry.definition
            if definition.kind == COMMON:
                key = (COMMON, entry.resolved_name)
            else:
                key = (definition.address, definition.section)
            canonical = storage.get(key)
            if canonical is None:
                canonical = definition
                storage[key] = canonical
            else:
                entry.definition = canonical
                entry.address = canonical.address
                entry.section = canonical.section
            self.definitions[entry.name] = canonical
            shared_definitions.setdefault(key, []).append(entry.name)

        self._unique_definitions = storage
        self.shared_definitions = shared_definitions

        public_names = {entry.name for entry in self.public}

        if self.approved_names is None:
            self.approved = list(self.public)
        else:
            self.approved = [
                entry for entry in self.public if entry.name in self.approved_names
            ]
            missing = sorted(self.approved_names - public_names)
            for name in missing:
                entry = PublicSymbol(
                    name,
                    REVIEW,
                    UNKNOWN,
                    reason="approved symbol has no verified public definition",
                )
                self.review.append(entry)
                self.notes.append(entry.reason)

        self.review = sorted(
            self.review, key=lambda entry: (entry.index is None, entry.index or 0)
        )

    @property
    def public_symbols(self):
        return self.public

    @property
    def credited(self):
        return self.approved

    @property
    def unapproved(self):
        return [entry for entry in self.public if entry not in self.approved]

    @property
    def needs_review(self):
        return self.review

    @property
    def unverified(self):
        return self.review

    @property
    def pending_review(self):
        return self.review

    @property
    def flagged(self):
        return self.review

    @property
    def exported(self):
        return self.public

    @property
    def entries(self):
        return self.public + self.review + self.excluded

    @property
    def all(self):
        return self.entries

    @property
    def public_names(self):
        return [entry.name for entry in self.public]

    @property
    def review_names(self):
        return [entry.name for entry in self.review]

    @property
    def public_by_name(self):
        return {entry.name: entry for entry in self.public}

    @property
    def review_by_name(self):
        return {entry.name: entry for entry in self.review}

    @property
    def records(self):
        return self.symbols

    @property
    def count(self):
        return len(self.approved)

    @property
    def public_count(self):
        return len(self.public)

    @property
    def definition_count(self):
        return len(self._unique_definitions)

    @property
    def review_count(self):
        return len(self.review)

    def __len__(self):
        return self.count

    def __bool__(self):
        return bool(self.approved)

    __nonzero__ = __bool__

    def as_dict(self):
        return {
            "architecture": self.architecture,
            "public": [entry.as_dict() for entry in self.public],
            "review": [entry.as_dict() for entry in self.review],
            "excluded": [entry.as_dict() for entry in self.excluded],
            "approved": [entry.as_dict() for entry in self.approved],
            "unapproved": [entry.as_dict() for entry in self.unapproved],
            "count": self.count,
            "public_count": self.public_count,
            "definition_count": self.definition_count,
            "review_count": self.review_count,
        }

    report = as_dict
    to_dict = as_dict

    def __getitem__(self, key):
        if hasattr(self, key):
            return getattr(self, key)
        return self.as_dict()[key]

    def get(self, key, default=None):
        if hasattr(self, key):
            return getattr(self, key)
        return self.as_dict().get(key, default)

    def __repr__(self):
        return "<PublicInterfaceAudit architecture=%r public=%d review=%d>" % (
            self.architecture,
            self.public_count,
            self.review_count,
        )

    def __str__(self):
        lines = []
        for entry in self.public:
            lines.append(str(entry))
        for entry in self.review:
            lines.append(str(entry))
        return "\n".join(lines)


def audit_public_interface(nlists, strtab=None, approved=None, architecture=None):
    """Audit *nlists* and return a :class:`PublicInterfaceAudit`."""

    return PublicInterfaceAudit(
        nlists,
        strtab=strtab,
        approved=approved,
        architecture=architecture,
    )


def public_symbols(nlists, strtab=None, approved=None, architecture=None):
    """Return the verified public symbols for *nlists*."""

    return audit_public_interface(
        nlists,
        strtab=strtab,
        approved=approved,
        architecture=architecture,
    ).public


symbol_kind = classify_symbol
is_exported = is_public_symbol
is_public_export = is_public_symbol
PublicInterface = PublicInterfaceAudit
SymbolAudit = PublicInterfaceAudit

if sys.version_info[0] == 2:
    range = xrange  # noqa: F821


class SymbolTable(object):
    def __init__(self, macho, header=None, openfile=None):
        if openfile is None:
            openfile = open
        if header is None:
            header = macho.headers[0]
        self.macho_header = header
        self.nlists = []
        self.strtab = b""
        with openfile(macho.filename, "rb") as fh:
            self.symtab = header.getSymbolTableCommand()
            self.dysymtab = header.getDynamicSymbolTableCommand()

            if self.symtab is not None:
                self.nlists = self.readSymbolTable(fh)

            if self.dysymtab is not None:
                self.readDynamicSymbolTable(fh)

    def readSymbolTable(self, fh):
        cmd = self.symtab
        fh.seek(self.macho_header.offset + cmd.stroff)
        strtab = fh.read(cmd.strsize)
        self.strtab = strtab
        fh.seek(self.macho_header.offset + cmd.symoff)
        nlists = []

        if self.macho_header.MH_MAGIC in [MH_MAGIC_64, MH_CIGAM_64]:
            cls = nlist_64
        else:
            cls = nlist

        for _i in range(cmd.nsyms):
            cmd = cls.from_fileobj(fh, _endian_=self.macho_header.endian)
            name_offset = _as_int(cmd.n_un)
            if name_offset == 0 or name_offset >= len(strtab):
                nlists.append((cmd, ""))
            else:
                end = strtab.find(b"\x00", name_offset)
                if end < 0:
                    nlists.append((cmd, ""))
                    continue
                nlists.append(
                    (
                        cmd,
                        strtab[name_offset:end],  # noqa: E203
                    )
                )
        return nlists

    @property
    def architecture(self):
        """Name of the CPU architecture this symbol table belongs to."""

        header = getattr(self.macho_header, "header", self.macho_header)
        cputype = _as_int(getattr(header, "cputype", 0))
        return CPU_TYPE_NAMES.get(cputype, cputype)

    @property
    def cputype(self):
        header = getattr(self.macho_header, "header", self.macho_header)
        return _as_int(getattr(header, "cputype", 0))

    def audit_public_interface(self, approved=None):
        """Return the public interface audit for this architecture."""

        return audit_public_interface(
            self.nlists,
            strtab=self.strtab,
            approved=approved,
            architecture=self.architecture,
        )

    public_interface = audit_public_interface
    audit = audit_public_interface
    getPublicInterface = audit_public_interface
    get_public_interface = audit_public_interface

    def public_symbols(self, approved=None):
        """Return only the verified public symbol entries."""

        return self.audit_public_interface(approved).public

    getPublicSymbols = public_symbols
    get_public_symbols = public_symbols
    exported_symbols = public_symbols
    getExportedSymbols = public_symbols

    def readDynamicSymbolTable(self, fh):
        cmd = self.dysymtab
        nlists = self.nlists

        self.localsyms = nlists[
            cmd.ilocalsym : cmd.ilocalsym + cmd.nlocalsym  # noqa: E203
        ]
        self.extdefsyms = nlists[
            cmd.iextdefsym : cmd.iextdefsym + cmd.nextdefsym  # noqa: E203
        ]
        self.undefsyms = nlists[
            cmd.iundefsym : cmd.iundefsym + cmd.nundefsym  # noqa: E203
        ]
        if cmd.tocoff == 0:
            self.toc = None
        else:
            self.toc = self.readtoc(fh, cmd.tocoff, cmd.ntoc)

    def readtoc(self, fh, off, n):
        fh.seek(self.macho_header.offset + off)
        return [dylib_table_of_contents.from_fileobj(fh) for i in range(n)]

    def readmodtab(self, fh, off, n):
        fh.seek(self.macho_header.offset + off)
        return [dylib_module.from_fileobj(fh) for i in range(n)]

    def readsym(self, fh, off, n):
        fh.seek(self.macho_header.offset + off)
        refs = []
        for _i in range(n):
            ref = dylib_reference.from_fileobj(fh)
            isym, flags = divmod(ref.isym_flags, 256)
            refs.append((self.nlists[isym], flags))
        return refs

    def readrel(self, fh, off, n):
        fh.seek(self.macho_header.offset + off)
        return [relocation_info.from_fileobj(fh) for i in range(n)]
