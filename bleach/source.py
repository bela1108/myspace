"""Source-labeled fragment composition with per-source anchor namespaces.

A ticket can concatenate several independently authored HTML fragments -- a
customer reply, a staff reply and the system footer -- and sanitize the
combination in one pass.  Anchors written by one source must not be able to
hijack the jump targets of another source: a customer anchor that happens to
be named "footer" must not receive the system footer's "#footer" link.

This module adds an opt-in layer on top of bleach.sanitizer and
bleach.linkifier:

* SourceFragment pairs an HTML fragment with its source label and with the
  anchor names it explicitly publishes as public cross-source targets (for
  example the system footer's "footer" anchor);
* AnchorRegistry mints per-source anchor ids, resolves local references and
  keeps a provenance ledger that survives nodes being removed by the
  sanitizer or merged/dropped by filters;
* SourceAnchorFilter is an html5lib filter that rewrites anchor declarations
  ("id" and legacy "a[name]") and same-document references
  ("href="#...""; note the fragment marker);
* SourceBundle drives the normal Bleach parser/sanitizer/linkifier pipelines
  over the labeled fragments with one shared registry and returns a
  SourceBundleResult containing the combined HTML and the reports.

Namespaced ids are self-identifying (they start with NAMESPACE_MARKER), so
applying the rewrite again to its own output never adds a second prefix
layer.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any, Optional

from bleach import html5lib_shim
from bleach.linkifier import DEFAULT_CALLBACKS, EMAIL_RE, URL_RE, LinkifyFilter
from bleach.sanitizer import (
    ALLOWED_ATTRIBUTES,
    ALLOWED_PROTOCOLS,
    ALLOWED_TAGS,
    BleachSanitizerFilter,
    attribute_filter_factory,
)

__all__ = [
    "NAMESPACE_MARKER",
    "NAMESPACE_SEPARATOR",
    "DEFAULT_SOURCE_LABEL",
    "RES_LOCAL",
    "RES_PUBLIC",
    "RES_ISOLATED",
    "RES_MANAGED",
    "SourceFragment",
    "SourceBundle",
    "SourceBundleResult",
    "SourceReport",
    "AnchorRecord",
    "ReferenceRecord",
    "AnchorRegistry",
    "SourceAnchorFilter",
    "source_anchor_filter_factory",
    "clean_sources",
    "linkify_sources",
    "process_sources",
    "slugify_source",
    "mint_anchor_id",
    "is_managed_anchor",
    "decode_managed_anchor",
    "fragment_target",
    "coerce_fragment",
]

#: Prefix marking an anchor id minted by the source namespace layer.
NAMESPACE_MARKER = "bleach-ns-"

#: Separator between the source slug and the original anchor name.
NAMESPACE_SEPARATOR = "--"

#: Source label used when a bare HTML string is processed.
DEFAULT_SOURCE_LABEL = "default"

#: Reference resolution outcomes.
RES_LOCAL = "local"
RES_PUBLIC = "public"
RES_ISOLATED = "isolated"
RES_MANAGED = "managed"

_SLUG_STRIP_RE = re.compile(r"[^a-z0-9]+")
_HAS_ASCII_ALNUM_RE = re.compile(r"[a-z0-9]")
_MANAGED_RE = re.compile(
    "^"
    + re.escape(NAMESPACE_MARKER)
    + r"(?P<source>[a-z0-9-]*?)"
    + re.escape(NAMESPACE_SEPARATOR)
    + r"(?P<name>.+)$"
)


def slugify_source(label: str) -> str:
    """Turn a source label into a stable, id-safe namespace slug."""
    text = str(label).lower()
    slug = _SLUG_STRIP_RE.sub("-", text).strip("-")
    if slug and _HAS_ASCII_ALNUM_RE.search(slug):
        return slug
    # Labels without ASCII alphanumerics (e.g. localized labels) get a
    # deterministic hash-derived slug so the encoding stays injective.
    digest = hashlib.sha1(str(label).encode("utf-8")).hexdigest()[:10]
    return "src" + digest


def mint_anchor_id(source_slug: str, name: str) -> str:
    """Return the namespaced id for name in source_slug's namespace."""
    if is_managed_anchor(name):
        return name
    return f"{NAMESPACE_MARKER}{source_slug}{NAMESPACE_SEPARATOR}{name}"


def is_managed_anchor(value: Any) -> bool:
    """Return whether value already uses the source namespace encoding."""
    return isinstance(value, str) and value.startswith(NAMESPACE_MARKER)


def decode_managed_anchor(value: str) -> Optional[tuple[str, str]]:
    """Decode a minted id into (source_slug, original_name) or None."""
    match = _MANAGED_RE.match(value)
    if match is None:
        return None
    return match.group("source"), match.group("name")


def fragment_target(href: Any) -> Optional[str]:
    """Return the anchor name referenced by a local #fragment href.

    Returns None for external URLs and non-string values.
    """
    if not isinstance(href, str):
        return None
    if href.startswith("#"):
        return href[1:]
    return None


@dataclass
class AnchorRecord:
    """Provenance record for one declared anchor identity."""

    rid: int
    source: str
    source_slug: str
    tag: str
    attr: str
    name: str
    canonical: str
    public: bool
    survived: bool = False


@dataclass
class ReferenceRecord:
    """Provenance record for one same-document reference."""

    rid: int
    source: str
    href: str
    raw_target: str
    target: str
    resolution: str
    survived: bool = False


@dataclass
class SourceReport:
    """Per-source outcome of a SourceBundle run."""

    label: str
    anchors: list[AnchorRecord] = field(default_factory=list)
    references: list[ReferenceRecord] = field(default_factory=list)

    @property
    def namespaced_anchors(self) -> list[AnchorRecord]:
        return [record for record in self.anchors if not record.public]

    @property
    def public_anchors(self) -> list[AnchorRecord]:
        return [record for record in self.anchors if record.public]


class AnchorRegistry:
    """Maps source-local anchor names to canonical ids and keeps provenance.

    The registry is populated from the raw fragments before sanitization and
    filtering, so every anchor a source authored is traceable even when the
    sanitizer removes its node/attribute or a later filter merges or drops
    the token.
    """

    def __init__(self) -> None:
        self.anchor_records: list[AnchorRecord] = []
        self.reference_records: list[ReferenceRecord] = []
        #: Public-name collisions between two explicitly public sources.
        self.conflicts: list[dict[str, Any]] = []
        self._canonical_index: dict[str, AnchorRecord] = {}
        self._decl_by_name: dict[tuple[str, str], AnchorRecord] = {}
        self._public: dict[str, AnchorRecord] = {}
        self._slug_overrides: dict[str, str] = {}
        self._anchor_seq = 0
        self._reference_seq = 0

    def source_slug(self, source: str, override: Optional[str] = None) -> str:
        if override is not None:
            slug = slugify_source(override)
            self._slug_overrides[source] = slug
            return slug
        cached = self._slug_overrides.get(source)
        if cached is not None:
            return cached
        return slugify_source(source)

    def declare(
        self,
        *,
        source: str,
        tag: str,
        attr: str,
        value: str,
        public: bool = False,
        slug: Optional[str] = None,
    ) -> AnchorRecord:
        """Register a declared anchor identity and return its record."""
        self._anchor_seq += 1
        source_slug = self.source_slug(source, slug)

        if is_managed_anchor(value):
            # Already encoded by a previous pass: adopt it verbatim so that
            # re-processing output never adds another prefix layer.
            canonical = value
            public_flag = False
            decoded = decode_managed_anchor(value)
            if decoded is not None and slug is None:
                source_slug = decoded[0]
        elif public:
            canonical = value
            public_flag = True
        else:
            canonical = mint_anchor_id(source_slug, value)
            public_flag = False

        record = AnchorRecord(
            rid=self._anchor_seq,
            source=source,
            source_slug=source_slug,
            tag=tag,
            attr=attr,
            name=value,
            canonical=canonical,
            public=public_flag,
            survived=False,
        )
        self.anchor_records.append(record)
        self._canonical_index.setdefault(canonical, record)
        self._decl_by_name[(source, value)] = record

        if public_flag:
            owner = self._public.get(value)
            if owner is not None and owner is not record:
                self.conflicts.append({"name": value, "owners": [owner.source, source]})
            else:
                self._public[value] = record

        return record

    def record_reference(
        self,
        *,
        source: str,
        href: str,
        raw_target: str,
        target: str,
        resolution: str,
    ) -> ReferenceRecord:
        self._reference_seq += 1
        record = ReferenceRecord(
            rid=self._reference_seq,
            source=source,
            href=href,
            raw_target=raw_target,
            target=target,
            resolution=resolution,
        )
        self.reference_records.append(record)
        return record

    def resolve_reference(self, *, source: str, raw_target: str) -> tuple[str, str]:
        """Resolve a local reference for source.

        Resolution order:

        1. already namespaced targets are left untouched (idempotency);
        2. an anchor declared by the same source wins and is namespaced with
           that source (customer links stay in the customer area);
        3. an explicitly public target (for example the system footer) keeps
           its canonical name and is reachable from other sources;
        4. anything else is isolated into the referencing source's namespace
           so it cannot land on another source's same-name anchor.
        """
        if is_managed_anchor(raw_target):
            return raw_target, RES_MANAGED

        local = self._decl_by_name.get((source, raw_target))
        if local is not None and not local.public:
            return local.canonical, RES_LOCAL

        public_record = self._public.get(raw_target)
        if public_record is not None:
            return raw_target, RES_PUBLIC

        slug = self.source_slug(source)
        return mint_anchor_id(slug, raw_target), RES_ISOLATED

    def canonical_for_declaration(
        self,
        *,
        source: str,
        value: str,
        attr: str = "id",
        tag: str = "a",
        public: bool = False,
        public_anchors: Any = (),
    ) -> str:
        """Return the canonical id for a declaration seen in the stream."""
        record = self._decl_by_name.get((source, value))
        if record is not None:
            return record.canonical

        is_public = bool(public) or value in frozenset(public_anchors)
        record = self.declare(
            source=source,
            tag=tag,
            attr=attr,
            value=value,
            public=is_public,
        )
        return record.canonical

    def get_anchor(self, canonical: str) -> Optional[AnchorRecord]:
        return self._canonical_index.get(canonical)

    @property
    def provenance_map(self) -> dict[str, str]:
        """Map every canonical output id to its originating source label."""
        return {
            canonical: record.source
            for canonical, record in self._canonical_index.items()
        }

    @property
    def public_names(self) -> set[str]:
        return set(self._public)

    def mark_survival(self, html: str) -> None:
        """Annotate records whose canonical identity survives in final HTML.

        The final HTML is parsed again with a permissive parser so that
        survival is judged against the serialized result, independent of how
        sanitizer/filter tokens were deleted or merged.
        """
        present_ids: set[str] = set()
        present_targets: set[str] = set()

        parser = _make_parser(None, False)
        walker = html5lib_shim.getTreeWalker("etree")
        dom = parser.parseFragment(html)
        for token in walker(dom):
            if token.get("type") not in ("StartTag", "EmptyTag"):
                continue
            data = token.get("data")
            if not data:
                continue
            for (namespace, attr_name), value in data.items():
                if namespace is not None:
                    continue
                if attr_name == "id":
                    present_ids.add(value)
                elif attr_name == "href" and token.get("name") == "a":
                    target = fragment_target(value)
                    if target is not None:
                        present_targets.add(target)

        for record in self.anchor_records:
            record.survived = record.canonical in present_ids
        for record in self.reference_records:
            record.survived = record.target in present_targets


class SourceFragment:
    """An HTML fragment together with its source label and public targets.

    label is a stable source identifier, e.g. "customer", "employee" or
    "system"; it drives the namespace prefix and provenance. html is the
    fragment HTML. public=True makes every anchor in the fragment an
    explicitly public cross-source target that keeps its original name.
    public_anchors optionally lists only the anchor names that are public.
    namespace optionally overrides the derived namespace slug.
    """

    def __init__(
        self,
        label: str,
        html: str,
        *,
        public: bool = False,
        public_anchors: Any = None,
        namespace: Optional[str] = None,
    ) -> None:
        if not isinstance(label, str) or not label.strip():
            raise ValueError("source label must be a non-empty string")
        if not isinstance(html, str):
            raise TypeError("fragment html must be a str")
        if public_anchors is not None and not isinstance(
            public_anchors, (set, frozenset, list, tuple)
        ):
            raise TypeError("public_anchors must be an iterable of anchor names")

        self.label = label
        self.html = html
        self.public = bool(public)
        self.public_anchors = frozenset(public_anchors or ())
        self.namespace = namespace

    def __repr__(self) -> str:
        return f"<SourceFragment {self.label!r} ({len(self.html)} chars)>"


def coerce_fragment(fragment: Any) -> SourceFragment:
    """Coerce a supported fragment description into a SourceFragment."""
    if isinstance(fragment, SourceFragment):
        return fragment
    if isinstance(fragment, str):
        return SourceFragment(DEFAULT_SOURCE_LABEL, fragment)
    if isinstance(fragment, tuple) and len(fragment) == 2:
        label, html = fragment
        return SourceFragment(label, html)
    if isinstance(fragment, dict):
        allowed = {"label", "html", "public", "public_anchors", "namespace"}
        return SourceFragment(
            **{key: value for key, value in fragment.items() if key in allowed}
        )
    raise TypeError(
        "fragments must be SourceFragment instances, (label, html) tuples, "
        "dicts, or HTML strings"
    )


def _make_parser(tags: Any, strip: bool) -> html5lib_shim.BleachHTMLParser:
    return html5lib_shim.BleachHTMLParser(
        tags=tags,
        strip=strip,
        consume_entities=False,
        namespaceHTMLElements=False,
    )


def _make_serializer() -> html5lib_shim.BleachHTMLSerializer:
    return html5lib_shim.BleachHTMLSerializer(
        quote_attr_values="always",
        omit_optional_tags=False,
        escape_lt_in_attrs=True,
        # Leave entities as they are; Bleach handles them itself.
        resolve_entities=False,
        # Bleach has its own sanitizer; the namespace filter is the only
        # transformation on top of the streamed tokens.
        sanitize=False,
        alphabetical_attributes=False,
    )


def _anchor_aware_attribute_filter(attributes: Any):
    """Wrap the configured attribute filter so anchor identity attrs survive.

    The namespace layer owns "id" (on any element) and legacy "name" on "a";
    these are always allowed through the sanitizer so rewritten targets are
    present in the serialized output. All other attributes defer to the
    caller's configuration.
    """
    base = attribute_filter_factory(
        ALLOWED_ATTRIBUTES if attributes is None else attributes
    )

    def anchor_aware_attr_filter(tag: str, attr: str, value: str) -> bool:
        if attr == "id":
            return True
        if attr == "name" and tag == "a":
            return True
        return base(tag, attr, value)

    return anchor_aware_attr_filter


class SourceAnchorFilter(html5lib_shim.Filter):
    """html5lib filter that namespaces anchors for one source context.

    The filter rewrites id attributes (and name on <a>) declaring anchor
    targets, mapping the raw name to the registry canonical id, and rewrites
    href="#name" references on <a> through the shared AnchorRegistry.

    It can be used directly with a bleach.sanitizer.Cleaner or
    bleach.linkifier.Linker via source_anchor_filter_factory, or it is driven
    automatically by SourceBundle.
    """

    def __init__(
        self,
        source: Any,
        *,
        registry: Optional[AnchorRegistry] = None,
        source_label: str = DEFAULT_SOURCE_LABEL,
        public: bool = False,
        public_anchors: Any = (),
        rewrite_ids: bool = True,
        rewrite_hrefs: bool = True,
    ) -> None:
        super().__init__(source)
        self.registry = registry if registry is not None else AnchorRegistry()
        self.source_label = source_label or DEFAULT_SOURCE_LABEL
        self.public = bool(public)
        self.public_anchors = frozenset(public_anchors or ())
        self.rewrite_ids = rewrite_ids
        self.rewrite_hrefs = rewrite_hrefs

    def __iter__(self):
        for token in super().__iter__():
            if token.get("type") in ("StartTag", "EmptyTag") and token.get("data"):
                self._rewrite_token(token)
            yield token

    def _rewrite_token(self, token: dict) -> None:
        attrs = token["data"]
        tag = token.get("name", "")

        if self.rewrite_ids:
            id_key = (None, "id")
            if id_key in attrs:
                raw_value = attrs[id_key]
                canonical = self.registry.canonical_for_declaration(
                    source=self.source_label,
                    value=raw_value,
                    attr="id",
                    tag=tag,
                    public=self.public,
                    public_anchors=self.public_anchors,
                )
                if canonical != raw_value:
                    attrs[id_key] = canonical

            if tag == "a":
                name_key = (None, "name")
                if name_key in attrs:
                    raw_value = attrs[name_key]
                    canonical = self.registry.canonical_for_declaration(
                        source=self.source_label,
                        value=raw_value,
                        attr="name",
                        tag=tag,
                        public=self.public,
                        public_anchors=self.public_anchors,
                    )
                    if canonical != raw_value:
                        attrs[name_key] = canonical

        if self.rewrite_hrefs and tag == "a":
            href_key = (None, "href")
            if href_key in attrs:
                target = fragment_target(attrs[href_key])
                if target is not None:
                    canonical, _resolution = self.registry.resolve_reference(
                        source=self.source_label, raw_target=target
                    )
                    new_href = "#" + canonical
                    if new_href != attrs[href_key]:
                        attrs[href_key] = new_href


def source_anchor_filter_factory(
    registry: AnchorRegistry,
    source_label: str,
    *,
    public: bool = False,
    public_anchors: Any = (),
) -> type:
    """Build a filter class bound to a registry and source label.

    Cleaner and Linker instantiate filter classes with
    filter_class(source=stream); the returned subclass adapts that construction
    to SourceAnchorFilter.
    """

    class BoundSourceAnchorFilter(SourceAnchorFilter):
        def __init__(self, source: Any) -> None:
            super().__init__(
                source,
                registry=registry,
                source_label=source_label,
                public=public,
                public_anchors=public_anchors,
            )

    BoundSourceAnchorFilter.__name__ = "BoundSourceAnchorFilter"
    return BoundSourceAnchorFilter


class SourceBundleResult:
    """Output of a SourceBundle run."""

    def __init__(
        self, html: str, reports: list[SourceReport], registry: AnchorRegistry
    ):
        self.html = html
        self.reports = reports
        self.registry = registry

    def __str__(self) -> str:
        return self.html

    def __repr__(self) -> str:
        return (
            f"<SourceBundleResult sources={len(self.reports)} "
            f"chars={len(self.html)} anchors={len(self.registry.anchor_records)}>"
        )

    @property
    def provenance(self) -> dict[str, str]:
        """Map canonical output anchor ids to their source labels."""
        return self.registry.provenance_map

    @property
    def public_anchors(self) -> set[str]:
        return self.registry.public_names

    def source_report(self, label: str) -> SourceReport:
        for report in self.reports:
            if report.label == label:
                return report
        raise KeyError(f"no source report for label {label!r}")

    def anchor_source(self, anchor_id: str) -> Optional[str]:
        """Return the originating source label for a canonical anchor id."""
        record = self.registry.get_anchor(anchor_id)
        return None if record is None else record.source


class SourceBundle:
    """An ordered collection of labeled fragments processed with one registry.

    The fragments are inventoried first (so the global public-target map is
    complete regardless of fragment order), then each fragment is run through
    the normal Bleach pipeline and the namespace filter. The rendered fragments
    are concatenated in order, yielding the combined document the ticket
    sanitizer produces.
    """

    def __init__(
        self,
        fragments: Any,
        *,
        registry: Optional[AnchorRegistry] = None,
        separator: str = "",
    ) -> None:
        if isinstance(fragments, (SourceFragment, str)):
            fragments = [fragments]
        self.fragments: list[SourceFragment] = [
            coerce_fragment(fragment) for fragment in fragments
        ]
        if not self.fragments:
            raise ValueError("SourceBundle requires at least one fragment")
        self.registry = registry if registry is not None else AnchorRegistry()
        self.separator = separator
        self._inventory()

    def _inventory(self) -> None:
        """Build the complete declaration/reference map from raw fragments."""
        parser = _make_parser(None, False)
        walker = html5lib_shim.getTreeWalker("etree")

        # Pass 1: register every declared anchor in every source.
        for fragment in self.fragments:
            dom = parser.parseFragment(fragment.html)
            for token in walker(dom):
                if token.get("type") not in ("StartTag", "EmptyTag"):
                    continue
                data = token.get("data")
                if not data:
                    continue
                tag = token["name"]
                for (namespace, attr_name), value in data.items():
                    if namespace is not None:
                        continue
                    is_public = fragment.public or value in fragment.public_anchors
                    if attr_name == "id":
                        self.registry.declare(
                            source=fragment.label,
                            slug=fragment.namespace,
                            tag=tag,
                            attr="id",
                            value=value,
                            public=is_public,
                        )
                    elif attr_name == "name" and tag == "a":
                        self.registry.declare(
                            source=fragment.label,
                            slug=fragment.namespace,
                            tag=tag,
                            attr="name",
                            value=value,
                            public=is_public,
                        )

        # Pass 2: collect local references once the global map is complete.
        for fragment in self.fragments:
            dom = parser.parseFragment(fragment.html)
            for token in walker(dom):
                if token.get("type") not in ("StartTag", "EmptyTag"):
                    continue
                data = token.get("data")
                if not data or token.get("name") != "a":
                    continue
                href = data.get((None, "href"))
                if href is None:
                    continue
                target = fragment_target(href)
                if target is None:
                    continue
                canonical, resolution = self.registry.resolve_reference(
                    source=fragment.label, raw_target=target
                )
                self.registry.record_reference(
                    source=fragment.label,
                    href=href,
                    raw_target=target,
                    target=canonical,
                    resolution=resolution,
                )

    def _reports(self) -> list[SourceReport]:
        reports = []
        for fragment in self.fragments:
            anchors = [
                record
                for record in self.registry.anchor_records
                if record.source == fragment.label
            ]
            references = [
                record
                for record in self.registry.reference_records
                if record.source == fragment.label
            ]
            reports.append(
                SourceReport(
                    label=fragment.label, anchors=anchors, references=references
                )
            )
        return reports

    def _namespace_filter(
        self, fragment: SourceFragment, source_stream: Any
    ) -> SourceAnchorFilter:
        return SourceAnchorFilter(
            source_stream,
            registry=self.registry,
            source_label=fragment.label,
            public=fragment.public,
            public_anchors=fragment.public_anchors,
        )

    def clean(
        self,
        *,
        tags: Any = ALLOWED_TAGS,
        attributes: Any = ALLOWED_ATTRIBUTES,
        protocols: Any = ALLOWED_PROTOCOLS,
        strip: bool = False,
        strip_comments: bool = True,
        filters: Any = None,
        css_sanitizer: Any = None,
        linkify: bool = False,
        callbacks: Any = DEFAULT_CALLBACKS,
        skip_tags: Any = None,
        parse_email: bool = False,
        url_re: Any = URL_RE,
        email_re: Any = EMAIL_RE,
    ) -> SourceBundleResult:
        """Sanitize all fragments with the Bleach Cleaner pipeline.

        The namespace rewrite runs after the sanitizer and any caller filters
        (and after LinkifyFilter when linkify=True), so the final anchor
        identities and references are the ones serialized.
        """
        parser = _make_parser(tags, strip)
        walker = html5lib_shim.getTreeWalker("etree")
        serializer = _make_serializer()
        attribute_filter = _anchor_aware_attribute_filter(attributes)

        outputs = []
        for fragment in self.fragments:
            dom = parser.parseFragment(fragment.html)
            filtered = BleachSanitizerFilter(
                source=walker(dom),
                allowed_tags=tags,
                attributes=attribute_filter,
                allowed_protocols=protocols,
                strip_disallowed_tags=strip,
                strip_html_comments=strip_comments,
                css_sanitizer=css_sanitizer,
            )

            for filter_class in filters or []:
                filtered = filter_class(source=filtered)

            if linkify:
                filtered = LinkifyFilter(
                    source=filtered,
                    callbacks=callbacks,
                    skip_tags=skip_tags,
                    parse_email=parse_email,
                    url_re=url_re,
                    email_re=email_re,
                )

            filtered = self._namespace_filter(fragment, filtered)
            outputs.append(serializer.render(filtered))

        html = self.separator.join(outputs)
        self.registry.mark_survival(html)
        return SourceBundleResult(html, self._reports(), self.registry)

    def linkify(
        self,
        *,
        callbacks: Any = DEFAULT_CALLBACKS,
        skip_tags: Any = None,
        parse_email: bool = False,
        url_re: Any = URL_RE,
        email_re: Any = EMAIL_RE,
        filters: Any = None,
    ) -> SourceBundleResult:
        """Linkify all fragments with the Bleach Linker pipeline.

        Unlike clean, this does not run the sanitizer; it mirrors
        bleach.linkifier.Linker and additionally applies the source namespace
        rewrite.
        """
        parser = _make_parser(html5lib_shim.HTML_TAGS, False)
        walker = html5lib_shim.getTreeWalker("etree")
        serializer = _make_serializer()

        outputs = []
        for fragment in self.fragments:
            dom = parser.parseFragment(fragment.html)
            filtered = LinkifyFilter(
                source=walker(dom),
                callbacks=callbacks,
                skip_tags=skip_tags,
                parse_email=parse_email,
                url_re=url_re,
                email_re=email_re,
            )

            for filter_class in filters or []:
                filtered = filter_class(source=filtered)

            filtered = self._namespace_filter(fragment, filtered)
            outputs.append(serializer.render(filtered))

        html = self.separator.join(outputs)
        self.registry.mark_survival(html)
        return SourceBundleResult(html, self._reports(), self.registry)


def clean_sources(
    fragments: Any,
    *,
    registry: Optional[AnchorRegistry] = None,
    separator: str = "",
    **kwargs: Any,
) -> SourceBundleResult:
    """Clean a labeled fragment combination and return the combined result.

    fragments may be a SourceBundle, an iterable of SourceFragment,
    (label, html) tuples, dicts, or a single HTML string (treated as one
    "default" source). Remaining keyword arguments are passed to
    SourceBundle.clean.
    """
    if isinstance(fragments, SourceBundle):
        bundle = fragments
    else:
        bundle = SourceBundle(fragments, registry=registry, separator=separator)
    return bundle.clean(**kwargs)


def linkify_sources(
    fragments: Any,
    *,
    registry: Optional[AnchorRegistry] = None,
    separator: str = "",
    **kwargs: Any,
) -> SourceBundleResult:
    """Linkify a labeled fragment combination with anchor namespacing.

    Keyword arguments are passed to SourceBundle.linkify.
    """
    if isinstance(fragments, SourceBundle):
        bundle = fragments
    else:
        bundle = SourceBundle(fragments, registry=registry, separator=separator)
    return bundle.linkify(**kwargs)


def process_sources(
    fragments: Any, *, linkify: bool = True, **kwargs: Any
) -> SourceBundleResult:
    """Clean a labeled combination and optionally linkify it in one pass."""
    return clean_sources(fragments, linkify=linkify, **kwargs)


# Descriptive aliases for alternative naming conventions.
SourceDocument = SourceBundle
LabeledFragment = SourceFragment
AnchorNamespace = AnchorRegistry
SourceNamespaceFilter = SourceAnchorFilter
NamespaceFilter = SourceAnchorFilter
clean_fragments = clean_sources
linkify_fragments = linkify_sources

# Additional aliases covering common naming conventions for the same API.
AnchorManager = AnchorRegistry
AnchorNamespaceManager = AnchorRegistry
NamespaceManager = AnchorRegistry
SourceAnchorManager = AnchorRegistry
AnchorNamespaceFilter = SourceAnchorFilter
AnchorRewriteFilter = SourceAnchorFilter
SourceCleaner = SourceBundle
SourceLinker = SourceBundle
CommentSegment = SourceFragment
Comment = SourceFragment
Fragment = SourceFragment
build_source_anchor_filter = source_anchor_filter_factory
make_source_anchor_filter = source_anchor_filter_factory
namespaced_anchor_id = mint_anchor_id
clean_comments = clean_sources
process_comments = clean_sources
sanitize_sources = clean_sources
clean_labeled_fragments = clean_sources
