"""Semantic comparison helpers for link approval workflows."""

import re
from collections import defaultdict, deque
from dataclasses import dataclass
from html import unescape

from bleach import html5lib_shim
from bleach.linkifier import DEFAULT_CALLBACKS, EMAIL_RE, LinkifyFilter, URL_RE


ADDED = "added"
MODIFIED = "modified"
PENDING = "pending"
REMOVED = "removed"
UNCHANGED = "unchanged"


@dataclass(frozen=True)
class LinkSemantic:
    """A link's display text and destination after HTML normalization."""

    text: str
    href: str
    index: int
    origin: str
    pending: bool = False
    error: str | None = None


@dataclass(frozen=True)
class LinkChange:
    """An approval-facing link difference."""

    status: str
    old: LinkSemantic | None = None
    new: LinkSemantic | None = None
    message: str = ""

    @property
    def label(self):
        link = self.new if self.new is not None else self.old
        return link.text if link is not None else ""


@dataclass(frozen=True)
class LinkComparison:
    """Result of comparing two HTML fragments at link-semantic level."""

    status: str
    changes: tuple[LinkChange, ...]
    old_links: tuple[LinkSemantic, ...]
    new_links: tuple[LinkSemantic, ...]

    @property
    def is_unchanged(self):
        return self.status == UNCHANGED


def _make_traced_callbacks(callbacks):
    records = deque()

    def traced_callback(attrs, is_new):
        record = {
            "is_new": is_new,
            "pending": False,
            "error": None,
        }
        records.append(record)
        current = attrs

        for callback in callbacks:
            try:
                current = callback(current, is_new)
            except Exception as exc:
                record["pending"] = True
                record["error"] = str(exc)
                return current

            if current is None:
                records.pop()
                return None

        return current

    return traced_callback, records


def _collapse_text(parts):
    return re.sub(r"\s+", " ", "".join(parts)).strip()


def extract_link_semantics(
    html,
    callbacks=DEFAULT_CALLBACKS,
    skip_tags=None,
    parse_email=False,
    url_re=URL_RE,
    email_re=EMAIL_RE,
    recognized_tags=html5lib_shim.HTML_TAGS,
):
    """Return normalized label/href pairs produced by ``LinkifyFilter``."""

    if not isinstance(html, str):
        raise TypeError("argument must be of text type")

    parser = html5lib_shim.BleachHTMLParser(
        tags=frozenset(recognized_tags),
        strip=False,
        consume_entities=False,
        namespaceHTMLElements=False,
    )
    walker = html5lib_shim.getTreeWalker("etree")
    traced_callback, records = _make_traced_callbacks(callbacks or [])
    token_stream = LinkifyFilter(
        source=walker(parser.parseFragment(html)),
        callbacks=[traced_callback],
        skip_tags=skip_tags,
        parse_email=parse_email,
        url_re=url_re,
        email_re=email_re,
    )

    links = []
    active_anchors = []

    for token in token_stream:
        token_type = token["type"]

        if token_type == "StartTag" and token["name"] == "a":
            if not records:
                continue
            record = records.popleft()
            href = token["data"].get((None, "href"), "")
            active_anchors.append({"parts": [], "record": record, "href": href})

        elif token_type == "EndTag" and token["name"] == "a" and active_anchors:
            anchor = active_anchors.pop()
            record = anchor["record"]
            links.append(
                LinkSemantic(
                    text=_collapse_text(anchor["parts"]),
                    href=anchor["href"],
                    index=len(links),
                    origin="generated" if record["is_new"] else "existing",
                    pending=record["pending"],
                    error=record["error"],
                )
            )

        elif active_anchors and token_type in ("Characters", "SpaceCharacters"):
            for anchor in active_anchors:
                anchor["parts"].append(token["data"])

        elif active_anchors and token_type == "Entity":
            entity_text = unescape(f"&{token['name']};")
            for anchor in active_anchors:
                anchor["parts"].append(entity_text)

    return tuple(links)


def _change_for(old_link, new_link):
    if old_link is not None and old_link.pending:
        return LinkChange(
            PENDING,
            old=old_link,
            new=new_link,
            message=old_link.error or "",
        )
    if new_link is not None and new_link.pending:
        return LinkChange(
            PENDING,
            old=old_link,
            new=new_link,
            message=new_link.error or "",
        )
    if old_link is None:
        return LinkChange(ADDED, new=new_link)
    if new_link is None:
        return LinkChange(REMOVED, old=old_link)
    if old_link.href != new_link.href:
        return LinkChange(MODIFIED, old=old_link, new=new_link)
    return LinkChange(UNCHANGED, old=old_link, new=new_link)


def compare_links(
    approved_html,
    candidate_html,
    callbacks=DEFAULT_CALLBACKS,
    skip_tags=None,
    parse_email=False,
    url_re=URL_RE,
    email_re=EMAIL_RE,
    recognized_tags=html5lib_shim.HTML_TAGS,
):
    """Compare approved and candidate HTML using normalized link semantics."""

    options = {
        "callbacks": callbacks,
        "skip_tags": skip_tags,
        "parse_email": parse_email,
        "url_re": url_re,
        "email_re": email_re,
        "recognized_tags": recognized_tags,
    }
    old_links = extract_link_semantics(approved_html, **options)
    new_links = extract_link_semantics(candidate_html, **options)

    old_by_label = defaultdict(deque)
    new_by_label = defaultdict(deque)
    for link in old_links:
        old_by_label[link.text].append(link)
    for link in new_links:
        new_by_label[link.text].append(link)

    changes = []
    for old_link in old_links:
        remaining_new = new_by_label[old_link.text]
        new_link = remaining_new.popleft() if remaining_new else None
        change = _change_for(old_link, new_link)
        if change.status != UNCHANGED:
            changes.append(change)

    for remaining in new_by_label.values():
        changes.extend(
            _change_for(None, remaining.popleft()) for _ in range(len(remaining))
        )

    has_pending = any(link.pending for link in old_links + new_links)
    if has_pending:
        status = PENDING
    elif changes:
        status = MODIFIED
    else:
        status = UNCHANGED

    return LinkComparison(
        status=status,
        changes=tuple(changes),
        old_links=old_links,
        new_links=new_links,
    )
