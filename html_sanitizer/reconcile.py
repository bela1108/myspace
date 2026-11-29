"""
Reconcile citations between two channels with different cleaning policies.

The help center and the reply system each own an ordinary
:class:`~html_sanitizer.sanitizer.Sanitizer` configuration. One of the two
policies allows richer formatting than the other. This module never merges the
policies; it applies the two existing configurations in turn and only keeps
citation content which both channels are entitled to provide.

Three kinds of problems are recorded separately:

* ``missing_evidence`` -- a channel cannot provide any content for the source,
* ``explicitly_prohibited`` -- the channel policy forbids the source outright,
* ``equivalent_expression`` -- both channels keep the citation and the two
  cleaned expressions are equivalent.
"""

from collections import Counter
from dataclasses import dataclass

import lxml.html

from .sanitizer import Sanitizer


MISSING_EVIDENCE = "missing_evidence"
EXPLICITLY_PROHIBITED = "explicitly_prohibited"
EQUIVALENT_EXPRESSION = "equivalent_expression"

__all__ = (
    "Citation",
    "CitationIssue",
    "CitationReconciler",
    "ReconciliationReport",
    "VerificationReport",
    "SharedCitation",
    "MISSING_EVIDENCE",
    "EXPLICITLY_PROHIBITED",
    "EQUIVALENT_EXPRESSION",
)


@dataclass(frozen=True)
class Citation:
    """A piece of citation content offered by a licensed source."""

    source_id: str
    content: str


@dataclass(frozen=True)
class CitationIssue:
    """A single reason why a citation could not be shared as-is."""

    channel: str
    source_id: str
    kind: str
    detail: str = ""


@dataclass(frozen=True)
class SharedCitation:
    """Citation content which both channels are entitled to provide."""

    source_id: str
    content: str
    sources: tuple = ()


@dataclass(frozen=True)
class ReconciliationReport:
    """Outcome of running both cleaning configurations over the citations."""

    shared: tuple = ()
    equivalent: tuple = ()
    issues: tuple = ()

    @property
    def issues_by_kind(self):
        counts = Counter(issue.kind for issue in self.issues)
        return {
            MISSING_EVIDENCE: counts.get(MISSING_EVIDENCE, 0),
            EXPLICITLY_PROHIBITED: counts.get(EXPLICITLY_PROHIBITED, 0),
            EQUIVALENT_EXPRESSION: counts.get(EQUIVALENT_EXPRESSION, 0),
        }


@dataclass(frozen=True)
class VerificationReport:
    """Result of tracing public content back to the licensed sources."""

    valid: bool
    verified: int = 0
    issues: tuple = ()


@dataclass(frozen=True)
class _Channel:
    name: str
    sanitizer: Sanitizer
    prohibited: frozenset = frozenset()


@dataclass(frozen=True)
class _CleanedCitation:
    source_id: str
    content: str
    cleaned: str
    text: str
    prohibited: bool


class CitationReconciler:
    """Apply two existing sanitizer configurations and reconcile citations.

    ``sanitizers`` maps the two channel names to either ready-made
    :class:`Sanitizer` instances or plain setting dictionaries accepted by
    :class:`Sanitizer`. The configurations are applied in the order given by
    ``channel_order`` so the richer policy runs first and the stricter policy
    second.

    ``explicit_prohibitions`` maps a channel name to the source ids that the
    channel policy forbids even before cleaning is considered.
    """

    def __init__(
        self,
        sanitizers,
        *,
        channels=("help_center", "reply_system"),
        channel_order=None,
        explicit_prohibitions=None,
    ):
        self.channels = tuple(channels)
        if len(self.channels) != 2 or len(set(self.channels)) != 2:
            raise TypeError("Exactly two distinct channel names are required.")

        unknown = set(sanitizers) - set(self.channels)
        if unknown:
            raise TypeError(
                f"Unknown channel(s) in sanitizer mapping: {sorted(unknown)!r}"
            )
        missing = set(self.channels) - set(sanitizers)
        if missing:
            raise TypeError(f"Missing sanitizer configuration(s): {sorted(missing)!r}")

        prohibitions = explicit_prohibitions or {}
        unknown = set(prohibitions) - set(self.channels)
        if unknown:
            raise TypeError(
                "Unknown channel(s) in explicit_prohibitions: "
                f"{sorted(unknown)!r}"
            )

        self.channel_order = tuple(channel_order or self.channels)
        if set(self.channel_order) != set(self.channels):
            raise TypeError("channel_order must mention each channel exactly once.")

        self._channels = {}
        for name in self.channels:
            configured = sanitizers[name]
            sanitizer = (
                configured
                if isinstance(configured, Sanitizer)
                else Sanitizer(configured)
            )
            prohibited = frozenset(prohibitions.get(name, ()))
            self._channels[name] = _Channel(name, sanitizer, prohibited)

    def reconcile(self, citations):
        """Run both policies over ``citations`` and collect what is shareable."""

        citations = tuple(citations)
        shared = []
        equivalent = []
        issues = []

        for citation in citations:
            cleaned = {
                channel.name: self._clean(channel, citation)
                for channel in self._ordered_channels()
            }

            if any(item.prohibited for item in cleaned.values()):
                for channel in self.channel_order:
                    if cleaned[channel].prohibited:
                        issues.append(
                            CitationIssue(
                                channel=channel,
                                source_id=citation.source_id,
                                kind=EXPLICITLY_PROHIBITED,
                                detail=(
                                    f"Channel {channel!r} explicitly prohibits "
                                    f"source {citation.source_id!r}."
                                ),
                            )
                        )
                continue

            missing = [
                channel
                for channel in self.channel_order
                if not cleaned[channel].text
            ]
            if missing:
                for channel in missing:
                    issues.append(
                        CitationIssue(
                            channel=channel,
                            source_id=citation.source_id,
                            kind=MISSING_EVIDENCE,
                            detail=(
                                f"Channel {channel!r} cannot provide any content "
                                f"for source {citation.source_id!r}."
                            ),
                        )
                    )
                continue

            first, second = (cleaned[name] for name in self.channel_order)
            if first.cleaned == second.cleaned:
                issues.append(
                    CitationIssue(
                        channel=",".join(self.channel_order),
                        source_id=citation.source_id,
                        kind=EQUIVALENT_EXPRESSION,
                        detail=(
                            "Both channels produce the same expression for "
                            f"source {citation.source_id!r}."
                        ),
                    )
                )
                equivalent.append(
                    SharedCitation(
                        source_id=citation.source_id,
                        content=second.cleaned,
                        sources=(citation.source_id,),
                    )
                )
                continue

            # The stricter channel drops the structure but keeps the text, so
            # publish the strict expression both channels are entitled to.
            shared.append(
                SharedCitation(
                    source_id=citation.source_id,
                    content=second.cleaned,
                    sources=(citation.source_id,),
                )
            )

        return ReconciliationReport(
            shared=tuple(shared),
            equivalent=tuple(equivalent),
            issues=tuple(issues),
        )

    def verify_publication(self, report, citations, published):
        """Trace each public citation back to the same licensed source passage.

        ``published`` maps a source id to the HTML that actually went out
        publicly. Every entry must correspond to a reconciled citation and its
        text must still be present (after whitespace folding) in the passage
        provided by the licensed source.
        """

        allowed = {
            item.source_id: item
            for item in (*report.shared, *report.equivalent)
        }
        original = {citation.source_id: citation.content for citation in citations}

        issues = []
        verified = 0
        for source_id, public_content in published.items():
            if source_id not in allowed:
                issues.append(
                    CitationIssue(
                        channel="publication",
                        source_id=source_id,
                        kind=MISSING_EVIDENCE,
                        detail="No reconciled citation exists for this source.",
                    )
                )
                continue

            source_text = normalize_text(original.get(source_id, ""))
            public_text = normalize_text(public_content)
            if not public_text or public_text not in source_text:
                issues.append(
                    CitationIssue(
                        channel="publication",
                        source_id=source_id,
                        kind=MISSING_EVIDENCE,
                        detail=(
                            "Public content cannot be traced back to the licensed "
                            f"source {source_id!r}."
                        ),
                    )
                )
                continue
            verified += 1

        return VerificationReport(
            valid=not issues,
            verified=verified,
            issues=tuple(issues),
        )

    def reconcile_with_verification(self, citations, published):
        """Reconcile first, then trace the public result back to its sources."""

        citations = tuple(citations)
        report = self.reconcile(citations)
        verification = self.verify_publication(report, citations, published)
        return report, verification

    def _ordered_channels(self):
        return [self._channels[name] for name in self.channel_order]

    def _clean(self, channel, citation):
        prohibited = citation.source_id in channel.prohibited
        cleaned = channel.sanitizer.sanitize(citation.content)
        return _CleanedCitation(
            source_id=citation.source_id,
            content=citation.content,
            cleaned=cleaned,
            text=normalize_text(cleaned),
            prohibited=prohibited,
        )


def normalize_text(html):
    """Return the whitespace-folded plain text of an HTML fragment."""

    if not html:
        return ""
    document = lxml.html.fragment_fromstring(f"<div>{html}</div>")
    for element in document.iter():
        if element.tag in {"p", "h1", "h2", "h3", "li", "div", "br", "hr"}:
            if element.text:
                element.text = f" {element.text}"
            element.tail = f" {element.tail or ''}"
    return " ".join(document.text_content().split())
