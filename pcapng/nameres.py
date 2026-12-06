"""
Name resolution provenance and validity windows.

The Name Resolution Block (NRB) stores address-to-name mappings but, per the
pcapng specification, carries no timestamp of its own. NRBs can be appended to
a capture file long after the packets were recorded, so a name found in an NRB
is only evidence that *somebody* associated the name with the address at some
point; it is not, by itself, proof that the name was known when the packets
were captured.

This module keeps each source of name information separate instead of merging
names blindly:

- :class:`NameSource` records where a name came from and what can be said about
  the time window in which the association is known to be valid.
- :class:`NameResolutionIndex` collects sources for an address, preserves
  disagreements between sources, and answers forensic questions such as
  "which names were independently known at capture time?" versus "which names
  were only attached later, for retrieval purposes?".

Times are kept as opaque, comparable values (``datetime`` instances, epoch
numbers, ...).  A window with unknown bounds is represented by ``None`` so that
later edits without a recorded timestamp are preserved but never silently
back-dated into the capture window.
"""

from collections import OrderedDict

from pcapng.blocks import NameResolution


# Source kind constants.  ``nrb`` sources are mappings read out of Name
# Resolution Blocks; ``testimony`` sources are independent statements supplied
# alongside the capture (eg. investigator notes).
SOURCE_NRB = "nrb"
SOURCE_TESTIMONY = "testimony"


class ValidityWindow(object):
    """
    Time interval in which an address-to-name association is known to hold.

    Bounds are inclusive, comparable values supplied by the caller; either
    bound may be ``None`` when it is not documented.  A completely empty
    window therefore means "the association exists in the evidence, but no
    point in time can be established for it" -- which is exactly the situation
    of an NRB edited into a file without a recorded timestamp.
    """

    __slots__ = ["start", "end"]

    def __init__(self, start=None, end=None):
        if start is not None and end is not None and start > end:
            raise ValueError("validity window start is after end")
        self.start = start
        self.end = end

    def covers(self, moment):
        """Return whether ``moment`` is documented as inside this window."""
        if moment is None:
            return False
        if self.start is None and self.end is None:
            # Undocumented window: no point in time can be established.
            return False
        if self.start is not None and moment < self.start:
            return False
        if self.end is not None and moment > self.end:
            return False
        return True

    def __eq__(self, other):
        if not isinstance(other, ValidityWindow):
            return NotImplemented
        return self.start == other.start and self.end == other.end

    def __hash__(self):
        return hash((self.start, self.end))

    def __repr__(self):
        return "ValidityWindow(start={0!r}, end={1!r})".format(
            self.start, self.end
        )


class NameSource(object):
    """
    A single piece of evidence associating one name with one address.

    :param address: the numeric address (IPv4 or IPv6 string)
    :param name: the domain name asserted by this source
    :param source_kind: one of :data:`SOURCE_NRB` / :data:`SOURCE_TESTIMONY`
    :param source_ref: human-readable coordinates of the evidence, such as the
        section and block ordinal of an NRB, or a testimony document id
    :param window: :class:`ValidityWindow` documented for the association;
        an empty window means the timing is undocumented
    :param recorded_after_capture: set when the source is positively known to
        have been appended after the packets were captured (eg. an NRB added
        during later analysis).  Such names remain usable for retrieval but
        must never be treated as capture-time ownership.
    :param independent: whether this source can establish the association on
        its own, without relying on other entries in the index
    :param detail: optional free-form provenance notes
    """

    __slots__ = [
        "address",
        "name",
        "source_kind",
        "source_ref",
        "window",
        "recorded_after_capture",
        "independent",
        "detail",
    ]

    def __init__(
        self,
        address,
        name,
        source_kind,
        source_ref,
        window=None,
        recorded_after_capture=False,
        independent=None,
        detail=None,
    ):
        if source_kind not in (SOURCE_NRB, SOURCE_TESTIMONY):
            raise ValueError("unknown source kind: {0!r}".format(source_kind))
        self.address = address
        self.name = name
        self.source_kind = source_kind
        self.source_ref = source_ref
        self.window = window if window is not None else ValidityWindow()
        self.recorded_after_capture = recorded_after_capture
        # Testimony is, by definition, an independent statement.  NRB entries
        # are only independent when provenance shows they predate the edit.
        if independent is None:
            independent = source_kind == SOURCE_TESTIMONY
        self.independent = independent
        self.detail = detail

    def known_at(self, moment):
        """
        Whether this source documents the name as known at ``moment``.

        A post-capture attachment can never establish capture-time knowledge,
        whatever its window says.  An undocumented window cannot establish any
        point in time either; the name is still retained for retrieval.
        """
        if self.recorded_after_capture:
            return False
        return self.window.covers(moment)

    def __eq__(self, other):
        if not isinstance(other, NameSource):
            return NotImplemented
        return all(
            getattr(self, attr) == getattr(other, attr) for attr in self.__slots__
        )

    def __hash__(self):
        return hash(
            (
                self.address,
                self.name,
                self.source_kind,
                self.source_ref,
                self.window,
                self.recorded_after_capture,
                self.independent,
                self.detail,
            )
        )

    def __repr__(self):
        return (
            "NameSource(address={0!r}, name={1!r}, source_kind={2!r}, "
            "source_ref={3!r}, window={4!r}, recorded_after_capture={5!r}, "
            "independent={6!r})"
        ).format(
            self.address,
            self.name,
            self.source_kind,
            self.source_ref,
            self.window,
            self.recorded_after_capture,
            self.independent,
        )


class NameResolutionIndex(object):
    """
    Collects :class:`NameSource` evidence grouped by address.

    Sources are kept in insertion order and are never merged away, so when two
    sources give different names for the same address both names -- and their
    conflicting provenance -- remain inspectable.
    """

    def __init__(self):
        # address -> list of NameSource, insertion ordered
        self._sources = OrderedDict()
        # section_index -> count of NRB blocks already indexed from it
        self._nrb_counts = {}

    def add(self, source):
        """Add a :class:`NameSource` to the index."""
        if not isinstance(source, NameSource):
            raise TypeError("expected a NameSource, got {0!r}".format(type(source)))
        self._sources.setdefault(source.address, []).append(source)
        return source

    def add_nrb(self, block, source_ref=None, section_index=0, block_index=None,
                window=None, recorded_after_capture=False, independent=None,
                detail=None):
        """
        Record every address/name pair contained in one Name Resolution Block.

        :param block: a parsed :class:`pcapng.blocks.NameResolution`
        :param source_ref: explicit coordinates; defaults to a generated
            ``section <n>, nrb block <n>`` reference so the origin of a later
            appended block can always be traced back in the file
        :param section_index: section ordinal used when generating ``source_ref``
        :param block_index: block ordinal within the section used when
            generating ``source_ref``; if ``None`` the current count of NRBs
            already indexed in that section is used
        :param window: optional :class:`ValidityWindow` for the block.  An NRB
            has no timestamp field, so leaving this empty preserves the fact
            that the edit time is unknown.
        :param recorded_after_capture: set ``True`` when the block is known to
            have been appended after capture
        :param independent: whether the NRB entries are independently
            credible; defaults to ``False`` for post-capture blocks and
            ``True`` otherwise
        :param detail: optional provenance notes
        """
        if not isinstance(block, NameResolution):
            raise TypeError(
                "expected a NameResolution block, got {0!r}".format(type(block))
            )
        if source_ref is None:
            ordinal = block_index
            if ordinal is None:
                ordinal = self._nrb_counts.get(section_index, 0) + 1
            source_ref = "section {0}, nrb block {1}".format(
                section_index, ordinal
            )
        if independent is None:
            independent = not recorded_after_capture
        block_detail = {"section_index": section_index}
        if block_index is not None:
            block_detail["block_index"] = block_index
        if detail is not None:
            block_detail.update(detail)
        if block_index is None:
            self._nrb_counts[section_index] = (
                self._nrb_counts.get(section_index, 0) + 1
            )

        added = []
        for record in block.records:
            if "address" not in record:
                # Unknown/raw NRB record types carry no address mapping.
                continue
            address = record["address"]
            for name in record.get("names", []):
                added.append(
                    self.add(
                        NameSource(
                            address=address,
                            name=name,
                            source_kind=SOURCE_NRB,
                            source_ref=source_ref,
                            window=window,
                            recorded_after_capture=recorded_after_capture,
                            independent=independent,
                            detail=dict(block_detail),
                        )
                    )
                )
        return added

    def add_testimony(self, address, name, source_ref, window=None,
                      detail=None):
        """
        Record an independent, external statement about an address/name pair.

        Testimony is treated as independently credible even if an NRB for the
        same address disagrees or was attached later.
        """
        return self.add(
            NameSource(
                address=address,
                name=name,
                source_kind=SOURCE_TESTIMONY,
                source_ref=source_ref,
                window=window,
                recorded_after_capture=False,
                independent=True,
                detail=detail,
            )
        )

    def addresses(self):
        """Return all addresses with at least one recorded source."""
        return list(self._sources.keys())

    def sources_for(self, address):
        """Return all :class:`NameSource` objects for an address."""
        return list(self._sources.get(address, []))

    def names_for(self, address):
        """
        Return every name asserted for an address across all sources.

        Conflicting names from different sources are both retained, in the
        order their sources were recorded, with duplicates removed.
        """
        seen = OrderedDict()
        for source in self.sources_for(address):
            seen.setdefault(source.name, None)
        return list(seen.keys())

    def names_known_at(self, address, moment):
        """
        Return names documented as known for ``address`` at ``moment``.

        Post-capture attachments and sources with undocumented timing are
        excluded; callers can still retrieve them via :meth:`names_for`.
        Independently credible sources are returned first, with duplicates
        removed.
        """
        matching = [
            source
            for source in self.sources_for(address)
            if source.known_at(moment)
        ]
        matching.sort(key=lambda source: not source.independent)
        seen = OrderedDict()
        for source in matching:
            seen.setdefault(source.name, source)
        return list(seen.keys())

    def independent_names_known_at(self, address, moment):
        """
        Return names backed by an independent source valid at ``moment``.

        This is the conservative forensic answer to "what was the address
        called when the packets were captured?": a later-pasted name that
        only exists in an appended NRB can never appear here, while an early
        independent testimony survives even if it conflicts with that NRB.
        """
        seen = OrderedDict()
        for source in self.sources_for(address):
            if source.independent and source.known_at(moment):
                seen.setdefault(source.name, None)
        return list(seen.keys())

    def retrieval_names(self, address):
        """
        Return names that are only useful for retrieval, not for ownership.

        These are names from post-capture attachments or from sources with no
        documented time window: they help search the evidence but cannot be
        presented as the capture-time identity of the address.
        """
        seen = OrderedDict()
        for source in self.sources_for(address):
            if source.recorded_after_capture or (
                source.window.start is None and source.window.end is None
            ):
                seen.setdefault(source.name, None)
        return list(seen.keys())

    def conflicts_for(self, address):
        """
        Return groups of sources that disagree on the name for an address.

        The result maps each distinct name to the sources asserting it.  A
        single-name mapping means there is no conflict; two or more names
        means the sources disagree and each side's provenance is preserved.
        """
        groups = OrderedDict()
        for source in self.sources_for(address):
            groups.setdefault(source.name, []).append(source)
        return groups

    def __len__(self):
        return len(self._sources)

    def __contains__(self, address):
        return address in self._sources

    def __iter__(self):
        return iter(self._sources)

    def __repr__(self):
        return "NameResolutionIndex(addresses={0!r})".format(self.addresses())
