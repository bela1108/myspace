import re
import unicodedata
from collections import deque
from collections.abc import Callable
from typing import NamedTuple

import lxml.html
import lxml.html.clean


__all__ = ("AdjacencyViolation", "Sanitizer")


def sanitize_href(href):
    """
    Verify that a given href is benign and allowed.

    This is a stupid check, which probably should be much more elaborate
    to be safe.
    """
    if href.startswith(("/", "mailto:", "http:", "https:", "#", "tel:")):
        return href
    return "#"


typographic_whitespace_names = [
    "NO-BREAK SPACE",
    "EN QUAD",
    "EM QUAD",
    "EN SPACE",
    "EM SPACE",
    "THREE-PER-EM SPACE",
    "FOUR-PER-EM SPACE",
    "SIX-PER-EM SPACE",
    "FIGURE SPACE",
    "PUNCTUATION SPACE",
    "THIN SPACE",
    "HAIR SPACE",
    "NARROW NO-BREAK SPACE",
    "MEDIUM MATHEMATICAL SPACE",
    "IDEOGRAPHIC SPACE",
]

typographic_whitespace = "".join(
    {unicodedata.lookup(n) for n in typographic_whitespace_names}
)


def bold_span_to_strong(element):
    if element.tag == "span" and "bold" in element.get("style", ""):
        element.tag = "strong"
    return element


def italic_span_to_em(element):
    if element.tag == "span" and "italic" in element.get("style", ""):
        element.tag = "em"
    return element


def tag_replacer(from_, to_):
    def replacer(element):
        if element.tag == from_:
            element.tag = to_
        return element

    return replacer


def target_blank_noopener(element):
    if (
        element.tag == "a"
        and element.attrib.get("target") == "_blank"
        and "noopener" not in element.attrib.get("rel", "")
    ):
        element.attrib["rel"] = " ".join(
            part for part in (element.attrib.get("rel", ""), "noopener") if part
        )
    return element


def anchor_id_to_name(element):
    if (
        element.tag == "a"
        and element.attrib.get("id")
        and not element.attrib.get("name")
    ):
        element.attrib["name"] = element.attrib["id"]
    return element


def filter_control_characters(text):
    """Filter out control characters that lxml cannot handle."""
    if not text:
        return text
    return re.sub(r"[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]", "", text)


def normalize_whitespace_in_text_or_tail(
    element,
    *,
    whitespace_re=None,
    keep_typographic_whitespace=False,
    normalize_text=True,
    normalize_tail=True,
):
    # Always filter control characters regardless of whitespace settings
    if element.text:
        element.text = filter_control_characters(element.text)
    if element.tail:
        element.tail = filter_control_characters(element.tail)

    if keep_typographic_whitespace:
        return element

    if whitespace_re is None:
        whitespace_re = re.compile(r"\s+")
    if element.text and normalize_text:
        while True:
            text = whitespace_re.sub(" ", element.text)
            if element.text == text:
                break
            element.text = text

    if element.tail and normalize_tail:
        while True:
            text = whitespace_re.sub(" ", element.tail)
            if element.tail == text:
                break
            element.tail = text

    return element


DEFAULT_SETTINGS = {
    "tags": {
        "a",
        "h1",
        "h2",
        "h3",
        "strong",
        "em",
        "p",
        "ul",
        "ol",
        "li",
        "br",
        "sub",
        "sup",
        "hr",
    },
    "attributes": {"a": ("href", "name", "target", "title", "rel")},
    "empty": {"hr", "a", "br"},
    "separate": {"a", "p", "li"},
    "whitespace": {"br"},
    "preserve_whitespace": {"pre"},
    "keep_typographic_whitespace": False,
    "drop_disallowed_contents": False,
    "add_nofollow": False,
    "autolink": False,
    "embedded_hosts": set(),
    "sanitize_href": sanitize_href,
    "adjacency_contracts": [],
    "element_preprocessors": [
        # convert span elements into em/strong if a matching style rule
        # has been found. strong has precedence, strong & em at the same
        # time is not supported
        bold_span_to_strong,
        italic_span_to_em,
        tag_replacer("b", "strong"),
        tag_replacer("i", "em"),
        tag_replacer("form", "p"),
        target_blank_noopener,
        anchor_id_to_name,
    ],
    "element_postprocessors": [],
}


def coerce_to_set(value):
    if isinstance(value, set):
        return value
    elif isinstance(value, tuple | list):
        return set(value)
    raise TypeError(f"Expected a set but got value {value!r} of type {type(value)}")


class AdjacencyViolation(NamedTuple):
    """
    A single broken adjacency contract.

    "kind" is one of:

    - "missing-warning": An operation has no warning element anymore.
      This is the clear security downgrade produced when warning tags are
      stripped from the document.
    - "missing-operation": A warning refers to an operation which does
      not exist (anymore).
    - "detached": Warning and operation both exist, but the warning is
      not positioned next to its operation anymore; the positional
      contract is broken.

    "key" is the pairing key involved (if the contract uses keys) and
    "message" a human-readable description.
    """

    kind: str
    key: str | None
    message: str


_ADJACENCY_POSITIONS = {"before", "after", "inside", "adjacent"}

_POSITION_DESCRIPTIONS = {
    "before": "immediately before",
    "after": "immediately after",
    "inside": "inside",
    "adjacent": "adjacent to",
}

_matcher_re = re.compile(
    r"(?P<tag>[a-zA-Z][\w-]*|\*)?(?:\.(?P<class>[\w-]+))?(?:#(?P<id>[\w-]+))?"
)


def _compile_matcher(spec):
    """
    Compile a simple selector (a tag name optionally combined with one
    class and/or one id, such as "aside.warning") into a callable.
    Callables are passed through unchanged.
    """
    if callable(spec):
        return spec
    match = _matcher_re.fullmatch(spec) if isinstance(spec, str) else None
    if match is None or not spec:
        raise TypeError(
            f"Unsupported adjacency selector {spec!r}; expected a tag name"
            " optionally combined with one class and/or one id"
            " (e.g. 'aside.warning'), or a callable"
        )
    tag = match.group("tag") or "*"
    class_name = match.group("class")
    id_ = match.group("id")

    def matches(element):
        return (
            isinstance(element.tag, str)
            and (tag == "*" or element.tag == tag)
            and (class_name is None or class_name in element.get("class", "").split())
            and (id_ is None or element.get("id") == id_)
        )

    return matches


class _AdjacencyContract(NamedTuple):
    warning: Callable
    operation: Callable
    position: str
    key: str | None
    operation_key: str


def _normalize_contract(contract):
    if (
        not isinstance(contract, dict)
        or "warning" not in contract
        or "operation" not in contract
    ):
        raise TypeError(
            "Adjacency contracts must be dicts with 'warning' and 'operation'"
            f" selectors, got {contract!r}"
        )
    position = contract.get("position", "adjacent")
    if position not in _ADJACENCY_POSITIONS:
        raise TypeError(
            f"Unknown adjacency position {position!r}; expected one of"
            f" {sorted(_ADJACENCY_POSITIONS)}"
        )
    return _AdjacencyContract(
        warning=_compile_matcher(contract["warning"]),
        operation=_compile_matcher(contract["operation"]),
        position=position,
        key=contract.get("key"),
        operation_key=contract.get("operation_key", "id"),
    )


class Sanitizer:
    def __init__(self, settings=None):
        self.__dict__.update(DEFAULT_SETTINGS)
        self.__dict__.update(settings or {})

        # Allow iterables of any kind, not just sets.
        self.tags = coerce_to_set(self.tags)
        self.empty = coerce_to_set(self.empty)
        self.separate = coerce_to_set(self.separate)
        self.whitespace = coerce_to_set(self.whitespace)
        self.embedded_hosts = coerce_to_set(self.embedded_hosts)
        # Preserving whitespace inside tags which are removed later would
        # leak unnormalized whitespace into the output.
        self.preserve_whitespace = coerce_to_set(self.preserve_whitespace) & self.tags
        self.attributes = {
            tag: coerce_to_set(attributes)
            for tag, attributes in self.attributes.items()
        }
        self.adjacency_contracts = [
            _normalize_contract(contract) for contract in self.adjacency_contracts
        ]

        if self.keep_typographic_whitespace:
            re_whitespace = r"[^\S%s]" % typographic_whitespace
        else:
            re_whitespace = r"\s"

        self.only_whitespace_re = re.compile(rf"^{re_whitespace}*$")
        self.whitespace_re = re.compile(rf"{re_whitespace}+")

        # Validate the settings.
        if not self.tags:
            raise TypeError(
                "Empty list of allowed tags is not supported by the underlying"
                " lxml cleaner. If you really do not want to pass any tags"
                " pass a made-up tag name which will never exist in your"
                " document."
            )
        if not self.tags.issuperset(self.empty):
            raise TypeError(
                f'Tags in "empty", but not allowed: {self.empty - self.tags!r}'
            )
        if not self.tags.issuperset(self.separate):
            raise TypeError(
                f'Tags in "separate", but not allowed: {self.separate - self.tags!r}'
            )
        if not self.tags.issuperset(self.attributes.keys()):
            raise TypeError(
                f'Tags in "attributes", but not allowed: {set(self.attributes.keys()) - self.tags!r}'
            )

        anchor_attributes = self.attributes.get("a", ())
        if "target" in anchor_attributes and "rel" not in anchor_attributes:
            raise TypeError(
                'Always allow "rel" when allowing "target" as anchor attribute'
            )

    @staticmethod
    def is_mergeable(e1, e2):
        """
        Decide if the adjacent elements of the same type e1 and e2 can be
        merged. This can be overriden to honouring distinct classes etc.
        """
        return True

    def normalize_whitespace(self, element):
        inside = any(e.tag in self.preserve_whitespace for e in element.iterancestors())
        return normalize_whitespace_in_text_or_tail(
            element,
            whitespace_re=self.whitespace_re,
            keep_typographic_whitespace=self.keep_typographic_whitespace,
            normalize_text=not inside and element.tag not in self.preserve_whitespace,
            normalize_tail=not inside,
        )

    def validate_adjacency(self, html):
        """
        Check the parsed structure of ``html`` against the configured
        ``adjacency_contracts`` and return a list of
        AdjacencyViolation instances. An empty list means that all
        positional contracts hold. Returns an empty list when no
        contracts are configured.

        This is typically run on the output of sanitize() to ensure
        that warnings are still adjacent to the operations they belong
        to.
        """
        if not self.adjacency_contracts:
            return []

        html = "<div>%s</div>" % html
        try:
            doc = lxml.html.fromstring(html)
        except Exception:
            from lxml.html import soupparser  # noqa: PLC0415

            doc = soupparser.fromstring(html)

        violations = []
        for contract in self.adjacency_contracts:
            violations.extend(self._check_contract(doc, contract))
        return violations

    def _check_contract(self, doc, contract):
        warnings = [
            element for element in doc.iterdescendants() if contract.warning(element)
        ]
        operations = [
            element for element in doc.iterdescendants() if contract.operation(element)
        ]
        where = _POSITION_DESCRIPTIONS[contract.position]
        violations = []

        if contract.key is None:
            # Pair warnings and operations in document order.
            for warning, operation in zip(warnings, operations):
                if not self._position_ok(warning, operation, contract.position):
                    violations.append(
                        AdjacencyViolation(
                            kind="detached",
                            key=None,
                            message=(
                                "Positional contract broken: a warning is not"
                                f" {where} its operation"
                            ),
                        )
                    )
            for _operation in operations[len(warnings) :]:
                violations.append(
                    AdjacencyViolation(
                        kind="missing-warning",
                        key=None,
                        message=(
                            "Security downgrade: an operation has no warning;"
                            " the warning element is missing"
                        ),
                    )
                )
            for _warning in warnings[len(operations) :]:
                violations.append(
                    AdjacencyViolation(
                        kind="missing-operation",
                        key=None,
                        message="Warning has no matching operation",
                    )
                )
            return violations

        # Pair warnings and operations by key.
        operations_by_key = {}
        for operation in operations:
            key = operation.get(contract.operation_key)
            if key is None:
                violations.append(
                    AdjacencyViolation(
                        kind="missing-warning",
                        key=None,
                        message=(
                            "Security downgrade: an operation has no"
                            f" {contract.operation_key!r} key and cannot be"
                            " paired with a warning"
                        ),
                    )
                )
            else:
                operations_by_key.setdefault(key, operation)

        covered = set()
        for warning in warnings:
            key = warning.get(contract.key)
            operation = operations_by_key.get(key) if key is not None else None
            if operation is None:
                violations.append(
                    AdjacencyViolation(
                        kind="missing-operation",
                        key=key,
                        message=f"Warning references unknown operation {key!r}",
                    )
                )
                continue
            covered.add(key)
            if not self._position_ok(warning, operation, contract.position):
                violations.append(
                    AdjacencyViolation(
                        kind="detached",
                        key=key,
                        message=(
                            "Positional contract broken: the warning for"
                            f" operation {key!r} is not {where} its operation"
                        ),
                    )
                )

        for key in operations_by_key:
            if key not in covered:
                violations.append(
                    AdjacencyViolation(
                        kind="missing-warning",
                        key=key,
                        message=(
                            "Security downgrade: operation"
                            f" {key!r} has no warning; the warning element"
                            " is missing"
                        ),
                    )
                )
        return violations

    def _position_ok(self, warning, operation, position):
        if (
            position in {"before", "adjacent"}
            and operation.getprevious() is warning
            and self.only_whitespace_re.match(warning.tail or "")
        ):
            return True
        if (
            position in {"after", "adjacent"}
            and warning.getprevious() is operation
            and self.only_whitespace_re.match(operation.tail or "")
        ):
            return True
        return position in {"inside", "adjacent"} and any(
            ancestor is operation for ancestor in warning.iterancestors()
        )

    def sanitize(self, html):  # noqa: C901 -- I know.
        """
        Clean HTML code from ugly copy-pasted CSS and empty elements

        Removes everything not explicitly allowed in ``self.allowed_tags``.

        Requires ``lxml`` and, for especially broken HTML, ``beautifulsoup4``.
        """

        # normalize unicode
        if self.keep_typographic_whitespace:
            html = unicodedata.normalize("NFC", html)
        else:
            html = unicodedata.normalize("NFKC", html)

        html = "<div>%s</div>" % html
        try:
            doc = lxml.html.fromstring(html)
            lxml.html.tostring(doc, encoding="utf-8")
        except Exception:
            from lxml.html import soupparser  # noqa: PLC0415

            doc = soupparser.fromstring(html)

        lxml.html.clean.Cleaner(
            remove_unknown_tags=False,
            # Remove style *tags* if not explicitly allowed
            style="style" not in self.tags,
            # Do not strip out style attributes; we still need the style
            # information to convert spans into em/strong tags
            safe_attrs_only=False,
            inline_style=False,
            # Do not strip all form tags; we will filter them below
            forms=False,
            host_whitelist=self.embedded_hosts,
        )(doc)

        # walk the tree recursively, because we want to be able to remove
        # previously emptied elements completely
        backlog = deque(doc.iterdescendants())

        doc = self.normalize_whitespace(doc)

        while True:
            try:
                element = backlog.pop()
            except IndexError:
                break

            for processor in self.element_preprocessors:
                element = processor(element)

            if self.drop_disallowed_contents and element.tag not in self.tags:
                element.drop_tree()
                continue

            element = self.normalize_whitespace(element)

            # remove empty tags if they are not explicitly allowed
            if (
                (not element.text or self.only_whitespace_re.match(element.text))
                and element.tag not in self.empty
                and not len(element)
            ):
                element.drop_tag()
                continue

            # remove tags which only contain whitespace and/or <br>s
            if (
                element.tag not in self.empty
                and self.only_whitespace_re.match(element.text or "")
                and {e.tag for e in element} <= self.whitespace
                and all(self.only_whitespace_re.match(e.tail or "") for e in element)
            ):
                element.drop_tree()
                continue

            if element.tag in {"li", "p"}:
                # remove p-in-li and p-in-p tags
                for p in element.findall("p"):
                    if getattr(p, "text", None):
                        p.text = " " + p.text + " "
                    p.drop_tag()

                # remove list markers, maybe copy-pasted from word or whatever
                if element.text:
                    element.text = filter_control_characters(
                        re.sub(r"^\s*(-|\*|&#183;)\s+", "", element.text)
                    )

            elif element.tag in self.whitespace:
                # Drop the next element if
                # 1. it is a <br> too and 2. there is no content in-between
                nx = element.getnext()
                if (
                    nx is not None
                    and nx.tag == element.tag
                    and (
                        not element.tail or self.only_whitespace_re.match(element.tail)
                    )
                ):
                    nx.drop_tag()

            if not element.text:
                # No text before first child and first child is a <br>: Drop it
                first = next(iter(element), None)
                if first is not None and first.tag in self.whitespace:
                    first.drop_tag()
                    # Maybe we have more than one <br>
                    backlog.append(element)
                    continue

            if element.tag in (self.tags - self.separate):
                # Check whether we should merge adjacent elements of the same
                # tag type
                nx = element.getnext()
                if (
                    self.only_whitespace_re.match(element.tail or "")
                    and nx is not None
                    and nx.tag == element.tag
                    and self.is_mergeable(element, nx)
                ):
                    # Yes, we should. Tail is empty, that is, no text between
                    # tags of a mergeable type.
                    if nx.text:
                        if len(element):
                            list(element)[-1].tail = "{}{}".format(
                                list(element)[-1].tail or "",
                                nx.text,
                            )
                        else:
                            element.text = "{}{}{}".format(
                                element.text or "", element.tail or "", nx.text
                            )

                    for child in nx:
                        element.append(child)

                    # tail is merged with previous element.
                    element.tail = nx.tail
                    nx.getparent().remove(nx)

                    # Process element again
                    backlog.append(element)
                    continue

            for processor in self.element_postprocessors:
                element = processor(element)

            # remove all attributes which are not explicitly allowed
            allowed = self.attributes.get(element.tag, [])
            for key in element.keys():  # noqa: SIM118 (do not remove .keys())
                if key not in allowed:
                    del element.attrib[key]
                elif not self.keep_typographic_whitespace:
                    element.set(key, self.whitespace_re.sub(" ", element.get(key)))

            # Clean hrefs so that they are benign
            href = element.get("href")
            if href is not None:
                element.set("href", self.sanitize_href(href))

            element = self.normalize_whitespace(element)

        if self.autolink is True:
            lxml.html.clean.autolink(doc)
        elif isinstance(self.autolink, dict):
            lxml.html.clean.autolink(doc, **self.autolink)

        # Run cleaner again, but this time with even more strict settings
        lxml.html.clean.Cleaner(
            allow_tags=self.tags,
            remove_unknown_tags=False,
            safe_attrs_only=False,  # Our attributes allowlist is sufficient.
            add_nofollow=self.add_nofollow,
            forms=False,
            host_whitelist=self.embedded_hosts,
        )(doc)

        html = lxml.html.tostring(doc, encoding="unicode")

        # add a space before the closing slash in empty tags
        html = re.sub(r"<([^/>]+)/>", r"<\1 />", html)

        # remove wrapping tag needed by XML parser
        html = re.sub(r"^<div>|</div>$", "", html)

        return html
