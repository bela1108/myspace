"""Sharing closure over STIX relationship justifications.

Several exchanging parties may know both endpoints of a directed
relationship while the *reason* the edge exists is sensitive.  If the
only justification for an edge is restricted material - or its public
justification is inferred through an upstream restricted relationship -
exporting the edge would leak the restricted inference path even though
both endpoints are public.

This module sits between a data source and a STIX bundle export.  It
computes the *sharing closure*: the set of relationships that are
independently supported by public material, and produces a per-edge
summary explaining why an edge may be shared or must stay internal.

"""

import collections

"""Classification for a justification that may be shared externally."""
PUBLIC = "public"

"""Classification for a justification that must stay internal."""
RESTRICTED = "restricted"

CLASSIFICATIONS = (PUBLIC, RESTRICTED)


class Justification(collections.namedtuple(
    "Justification",
    ["relationship_id", "classification", "depends_on", "summary"],
)):
    """A recorded reason why a relationship edge exists.

    Args:
        relationship_id (str): id of the STIX relationship this
            justification supports.
        classification (str): 'public' or 'restricted'.
        depends_on (tuple): ids of upstream relationships whose
            inference this justification relies on.  Every dependency
            must itself be shareable for a public justification to
            ground its edge.
        summary (str): human readable description of the basis,
            e.g. 'public report ACME-2026-114'.

    """
    __slots__ = ()

    def __new__(cls, relationship_id, classification, depends_on=(),
                summary=""):
        if classification not in CLASSIFICATIONS:
            raise ValueError(
                "classification must be one of %s, got '%s'"
                % (CLASSIFICATIONS, classification),
            )
        self = super(Justification, cls).__new__(
            cls, relationship_id, classification, tuple(depends_on), summary,
        )
        return self


class SharingDecision(collections.namedtuple(
    "SharingDecision", ["relationship_id", "shareable", "reason"],
)):
    """Explains why a relationship edge is exportable or internal only.

    Attributes:
        relationship_id (str): id of the STIX relationship.
        shareable (bool): True if the edge may be exported.
        reason (str): human readable summary of the decision.

    """
    __slots__ = ()

    def __str__(self):
        visibility = "shareable" if self.shareable else "internal only"
        return "%s: %s (%s)" % (self.relationship_id, visibility, self.reason)


def paginate(items, page_size):
    """Yield an iterable as successive pages (lists) of 'page_size'.

    Args:
        items: any iterable of items.
        page_size (int): maximum number of items per page.

    Yields:
        list: successive pages; the last page may be short.

    """
    if page_size < 1:
        raise ValueError("page_size must be a positive integer")
    page = []
    for item in items:
        page.append(item)
        if len(page) == page_size:
            yield page
            page = []
    if page:
        yield page


def load_justifications(fetch_page, page_size=100):
    """Pull all justifications from a paginated justification source.

    Keeps requesting pages until a short (or empty) page is returned,
    so callers do not need to know the total count up front.

    Args:
        fetch_page: callable 'fetch_page(offset, limit)' returning one
            page of :class:'Justification' records.
        page_size (int): requested page size.

    Returns:
        list: all justifications, in source order.

    """
    justifications = []
    offset = 0
    while True:
        page = list(fetch_page(offset, page_size))
        justifications.extend(page)
        if len(page) < page_size:
            break
        offset += page_size
    return justifications


class SharingClosure(object):
    """Least fixpoint of relationships grounded in public material.

    A relationship is shareable when at least one of its justifications
    is public *and* every upstream relationship that justification
    depends on is itself shareable.  Circular references therefore stay
    internal unless the cycle is grounded by a public justification with
    no unresolved dependencies.  Relationships without any recorded
    justification fall back to 'default_classification'.

    Args:
        justifications: iterable of :class:'Justification' records.
        default_classification (str): policy applied to relationships
            with no recorded justification.  Defaults to 'restricted'
            (safe: unknown edges stay internal).

    """
    def __init__(self, justifications=(), default_classification=RESTRICTED):
        if default_classification not in CLASSIFICATIONS:
            raise ValueError(
                "default_classification must be one of %s, got '%s'"
                % (CLASSIFICATIONS, default_classification),
            )
        self.default_classification = default_classification
        self._justifications = collections.OrderedDict()
        for justification in justifications:
            self._justifications.setdefault(
                justification.relationship_id, [],
            ).append(justification)
        self._shareable = set()
        self._witness = {}
        self._compute()

    @classmethod
    def from_source(cls, fetch_page, page_size=100,
                    default_classification=RESTRICTED):
        """Build a closure from a paginated justification source.

        Args:
            fetch_page: callable 'fetch_page(offset, limit)' returning
                one page of :class:'Justification' records.
            page_size (int): requested page size.
            default_classification (str): policy for relationships with
                no recorded justification.

        Returns:
            SharingClosure: the computed closure.

        """
        return cls(
            load_justifications(fetch_page, page_size),
            default_classification=default_classification,
        )

    @property
    def shareable_ids(self):
        """frozenset: ids of relationships grounded in public material."""
        return frozenset(self._shareable)

    @property
    def _default_shareable(self):
        return self.default_classification == PUBLIC

    def _compute(self):
        changed = True
        while changed:
            changed = False
            for rel_id, justifications in self._justifications.items():
                if rel_id in self._shareable:
                    continue
                for justification in justifications:
                    if justification.classification != PUBLIC:
                        continue
                    if all(
                        self._dep_shareable(dep)
                        for dep in justification.depends_on
                    ):
                        self._shareable.add(rel_id)
                        self._witness[rel_id] = justification
                        changed = True
                        break

    def _dep_shareable(self, rel_id):
        if rel_id in self._shareable:
            return True
        if rel_id not in self._justifications:
            return self._default_shareable
        return False

    def is_shareable(self, relationship_id):
        """Check whether a relationship edge may be exported.

        Args:
            relationship_id (str): id of the STIX relationship.

        Returns:
            bool: True if the edge is publicly grounded (or the default
                policy allows unjustified edges).

        """
        if relationship_id in self._shareable:
            return True
        if relationship_id not in self._justifications:
            return self._default_shareable
        return False

    def explain(self, relationship_id):
        """Summarize why an edge is exportable or internal only.

        Args:
            relationship_id (str): id of the STIX relationship.

        Returns:
            SharingDecision: the decision and its human readable reason.

        """
        if relationship_id not in self._justifications:
            reason = (
                "no justification recorded; default policy '%s' applies"
                % self.default_classification
            )
            return SharingDecision(
                relationship_id, self._default_shareable, reason,
            )

        if relationship_id in self._shareable:
            witness = self._witness[relationship_id]
            label = witness.summary or "unnamed justification"
            if witness.depends_on:
                reason = (
                    "public justification '%s'; upstream dependencies %s "
                    "are each independently shareable"
                    % (label, ", ".join(witness.depends_on))
                )
            else:
                reason = (
                    "public justification '%s' with no restricted "
                    "dependencies" % label
                )
            return SharingDecision(relationship_id, True, reason)

        failures = []
        for justification in self._justifications[relationship_id]:
            label = justification.summary or "unnamed justification"
            if justification.classification != PUBLIC:
                failures.append("justification '%s' is restricted" % label)
            else:
                blocked = [
                    dep for dep in justification.depends_on
                    if not self.is_shareable(dep)
                ]
                failures.append(
                    "public justification '%s' depends on non-shareable "
                    "relationship(s): %s" % (label, ", ".join(blocked))
                )
        return SharingDecision(
            relationship_id, False, "; ".join(failures),
        )

    def summary(self):
        """Summarize the decision for every relationship with a basis.

        Returns:
            dict: relationship id mapped to its :class:'SharingDecision'.

        """
        return collections.OrderedDict(
            (rel_id, self.explain(rel_id))
            for rel_id in self._justifications
        )


def filter_exportable(stix_objects, closure):
    """Filter STIX objects down to those safe to export.

    Non-relationship objects (including both public endpoints of every
    edge) pass through unchanged.  Relationship objects are kept only
    when the closure considers them shareable, so restricted-only
    shortcuts and ungrounded inference paths are stripped.

    Args:
        stix_objects: iterable of STIX objects (or dicts), e.g. the
            result of a data source query.
        closure (SharingClosure): the computed sharing closure.

    Returns:
        list: the exportable objects, in input order.

    """
    exportable = []
    for stix_obj in stix_objects:
        if stix_obj["type"] == "relationship":
            if closure.is_shareable(stix_obj["id"]):
                exportable.append(stix_obj)
        else:
            exportable.append(stix_obj)
    return exportable


def export_bundle(stix_objects, closure, spec_version="2.1"):
    """Export the shareable slice of a data source as a STIX bundle.

    Args:
        stix_objects: iterable of STIX objects (or dicts), e.g. the
            result of a data source query.
        closure (SharingClosure): the computed sharing closure.
        spec_version (str): '2.1' (default) or '2.0' bundle to build.

    Returns:
        Bundle: a STIX bundle without internal-only relationships.

    """
    if spec_version == "2.1":
        from stix2.v21 import Bundle
    elif spec_version == "2.0":
        from stix2.v20 import Bundle
    else:
        raise ValueError("spec_version must be '2.0' or '2.1'")
    return Bundle(objects=filter_exportable(stix_objects, closure))
