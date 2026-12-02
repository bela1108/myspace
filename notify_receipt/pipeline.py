"""End-to-end pipeline: Bleach linkifier + recorded callbacks + serialization.

A single NotifyLinkPipeline runs one article body through two Bleach stages:

1. bleach.linkifier.Linker parses the editor HTML, recognizes local URLs with
   a configurable regex and runs AuditCallbackChain; callbacks decide keep/drop
   and stamp audit attributes.
2. bleach.clean performs the final publication serialization with an explicit
   tag/attribute/protocol allowlist.

The serialized HTML is parsed back to enumerate the anchors that survived, and
each receipt action is reconciled with its final clickable anchor
(rendered_as_link / final_anchor_text).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Callable

import bleach
from bleach.linkifier import Linker, build_url_re

from notify_receipt.chain import AuditCallbackChain, PolicyConfig
from notify_receipt.model import (
    DEFAULT_ALLOWED_HOST_SUFFIXES,
    DEFAULT_ALLOWED_SCHEMES,
    DEFAULT_LOCAL_TLDS,
    RECEIPT_ID_ATTR,
    ActionReceipt,
    LinkAction,
    sha256_hex,
    utc_now_iso,
)


#: Tags the notification article may contain in the final serialization.
FINAL_TAGS = (
    "p",
    "a",
    "br",
    "strong",
    "em",
    "b",
    "i",
    "u",
    "ul",
    "ol",
    "li",
    "h1",
    "h2",
    "h3",
    "h4",
    "blockquote",
    "span",
    "code",
    "hr",
)

#: Attributes allowed on anchors after the final serialization.  The
#: data-review-* attributes are the receipt's HTML projection; data-link-reason
#: carries the editor's mandatory reason through to the published page.
FINAL_ATTRIBUTES = {
    "a": [
        "href",
        "target",
        "rel",
        RECEIPT_ID_ATTR,
        "data-review-route",
        "data-review-status",
        "data-review-code",
        "data-link-reason",
    ],
}


@dataclass
class AnchorInfo:
    """An anchor recovered from the final serialized HTML."""

    attrs: dict[str, str]
    text: str

    @property
    def receipt_id(self) -> str | None:
        return self.attrs.get(RECEIPT_ID_ATTR)


class _AnchorExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.anchors: list[AnchorInfo] = []
        self._attrs: dict[str, str] | None = None
        self._text: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "a":
            self._attrs = {
                name: (value if value is not None else "") for name, value in attrs
            }
            self._text = []

    def handle_data(self, data: str) -> None:
        if self._attrs is not None:
            self._text.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "a" and self._attrs is not None:
            self.anchors.append(AnchorInfo(attrs=self._attrs, text="".join(self._text)))
            self._attrs = None
            self._text = []


def extract_anchors(html: str) -> list[AnchorInfo]:
    """Extract anchors from serialized HTML using the standard library."""
    parser = _AnchorExtractor()
    parser.feed(html)
    parser.close()
    return parser.anchors


@dataclass
class ProcessResult:
    """Output of one pipeline run for one article/stage."""

    article_id: str
    stage: str
    body: str
    linkified_html: str
    html: str
    receipt: ActionReceipt
    anchors: list[AnchorInfo] = field(default_factory=list)

    def clickable_texts(self) -> list[str]:
        """Visible text of every anchor in the final serialized HTML."""
        return [anchor.text for anchor in self.anchors]

    def clickable_hrefs(self) -> list[str]:
        return [anchor.attrs.get("href", "") for anchor in self.anchors]


class NotifyLinkPipeline:
    """Configurable Bleach-backed review/publish pipeline."""

    def __init__(
        self,
        *,
        allowed_host_suffixes: tuple[str, ...] = DEFAULT_ALLOWED_HOST_SUFFIXES,
        allowed_schemes: tuple[str, ...] = DEFAULT_ALLOWED_SCHEMES,
        local_tlds: tuple[str, ...] = DEFAULT_LOCAL_TLDS,
        final_sanitize: bool = True,
        final_tags: tuple[str, ...] = FINAL_TAGS,
        final_attributes: dict[str, list[str]] | None = None,
        clock: Callable[[], str] = utc_now_iso,
    ) -> None:
        self.policy = PolicyConfig(
            allowed_host_suffixes=tuple(allowed_host_suffixes),
            allowed_schemes=tuple(allowed_schemes),
            local_tlds=tuple(local_tlds),
        )
        # Custom regex so fully-local TLDs (.local/.localhost/.test/...) are
        # recognized by Bleach's linkifier.  The default TLDS list does not
        # include reserved local TLDs.
        self.url_re = build_url_re(tlds=list(self.policy.local_tlds))
        self.final_sanitize = final_sanitize
        self.final_tags = tuple(final_tags)
        self.final_attributes = (
            dict(final_attributes)
            if final_attributes is not None
            else dict(FINAL_ATTRIBUTES)
        )
        self.clock = clock

    def process(
        self,
        body: str,
        *,
        article_id: str,
        stage: str,
        approvals=None,
    ) -> ProcessResult:
        """Run the pipeline for one editor HTML fragment."""
        if not isinstance(body, str):
            raise TypeError("article body must be a text type")

        generated_at = self.clock()
        fingerprint = "sha256:" + sha256_hex(body)

        actions: list[LinkAction] = []
        chain = AuditCallbackChain(
            article_id=article_id,
            stage=stage,
            policy=self.policy,
            actions=actions,
            approvals=approvals,
        )
        linker = Linker(callbacks=chain.callbacks, url_re=self.url_re)

        # Stage 1+2: Bleach linkifier parses, matches and runs callbacks;
        # the Linker serializer renders the token stream.
        linkified_html = linker.linkify(body)

        # Stage 3: final publication serialization/sanitization.
        if self.final_sanitize:
            final_html = bleach.clean(
                linkified_html,
                tags=list(self.final_tags),
                attributes=self.final_attributes,
                protocols=list(self.policy.allowed_schemes),
            )
        else:
            final_html = linkified_html

        anchors = extract_anchors(final_html)
        self._reconcile(actions, anchors)

        receipt = ActionReceipt(
            receipt_id=(
                "RCP-" + sha256_hex(f"{article_id}|{stage}|{fingerprint}")[:12]
            ),
            article_id=article_id,
            stage=stage,
            generated_at=generated_at,
            article_fingerprint=fingerprint,
            policy=self.policy.to_dict(),
            actions=actions,
        )
        return ProcessResult(
            article_id=article_id,
            stage=stage,
            body=body,
            linkified_html=linkified_html,
            html=final_html,
            receipt=receipt,
            anchors=anchors,
        )

    @staticmethod
    def _reconcile(actions: list[LinkAction], anchors: list[AnchorInfo]) -> None:
        by_id: dict[str, AnchorInfo] = {}
        for anchor in anchors:
            receipt_id = anchor.receipt_id
            if receipt_id:
                by_id[receipt_id] = anchor

        for action in actions:
            anchor = by_id.get(action.action_id)
            if anchor is None:
                action.rendered_as_link = False
                action.final_anchor_text = None
            else:
                action.rendered_as_link = True
                action.final_anchor_text = anchor.text

        # Every surviving anchor is stamped with its action id, so the set
        # of stamped ids must be a subset of the recorded actions.
        tracked = set(by_id)
        assert tracked <= {action.action_id for action in actions}
