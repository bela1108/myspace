from unittest import TestCase

from .reconcile import (
    EQUIVALENT_EXPRESSION,
    EXPLICITLY_PROHIBITED,
    MISSING_EVIDENCE,
    Citation,
    CitationReconciler,
)


HELP_CENTER_SETTINGS = {
    "tags": {"h1", "h2", "p", "strong", "em", "ul", "ol", "li", "a", "br"},
    "attributes": {"a": ("href", "name", "target", "title", "rel")},
    "empty": {"a", "br"},
    "separate": {"a", "p", "li"},
    "whitespace": {"br"},
}

REPLY_SYSTEM_SETTINGS = {
    "tags": {"p", "strong", "em", "a", "br"},
    "attributes": {"a": ("href", "name", "target", "title", "rel")},
    "empty": {"a", "br"},
    "separate": {"a", "p"},
    "whitespace": {"br"},
}


class CitationReconcilerTestCase(TestCase):
    def build_reconciler(self, explicit_prohibitions=None):
        return CitationReconciler(
            {
                "help_center": HELP_CENTER_SETTINGS,
                "reply_system": REPLY_SYSTEM_SETTINGS,
            },
            channel_order=("help_center", "reply_system"),
            explicit_prohibitions=explicit_prohibitions,
        )

    def test_shared_text_but_structure_supported_by_one_side_only(self):
        # Two short documents share the same passage. Only the help center
        # policy allows the surrounding <h2> structure.
        citations = [
            Citation(
                source_id="doc-1",
                content=(
                    "<h2>Shared heading</h2>"
                    "<p>Shared body text about the topic.</p>"
                ),
            ),
            Citation(
                source_id="doc-2",
                content="<p>Shared body text about the topic.</p>",
            ),
        ]

        report = self.build_reconciler().reconcile(citations)

        # doc-1 survives both channels but with different expressions: the
        # reply system strips the heading while keeping the licensed text.
        doc1 = next(item for item in report.shared if item.source_id == "doc-1")
        self.assertEqual(
            doc1.content,
            "Shared heading<p>Shared body text about the topic.</p>",
        )
        self.assertEqual(doc1.sources, ("doc-1",))

        # doc-2 only uses tags both channels allow, so both expressions are
        # equivalent and recorded separately rather than merged.
        doc2 = next(item for item in report.equivalent if item.source_id == "doc-2")
        self.assertEqual(doc2.content, "<p>Shared body text about the topic.</p>")

        self.assertEqual(len(report.equivalent), 1)
        self.assertEqual(
            report.issues_by_kind,
            {
                MISSING_EVIDENCE: 0,
                EXPLICITLY_PROHIBITED: 0,
                EQUIVALENT_EXPRESSION: 1,
            },
        )

    def test_equivalent_expressions_are_recorded_separately(self):
        # <b> and <strong> are normalized to the same expression by both
        # ordinary cleaning configurations.
        citations = [
            Citation(source_id="eq-1", content="<b>Equivalent phrase</b>"),
            Citation(
                source_id="eq-2",
                content="<strong>Equivalent phrase</strong>",
            ),
        ]

        report = self.build_reconciler().reconcile(citations)

        self.assertEqual(len(report.shared), 0)
        self.assertEqual(len(report.equivalent), 2)
        self.assertEqual(
            [item.content for item in report.equivalent],
            [
                "<strong>Equivalent phrase</strong>",
                "<strong>Equivalent phrase</strong>",
            ],
        )
        kinds = [issue.kind for issue in report.issues]
        self.assertEqual(kinds, [EQUIVALENT_EXPRESSION, EQUIVALENT_EXPRESSION])
        self.assertEqual(report.issues_by_kind[EQUIVALENT_EXPRESSION], 2)

    def test_missing_evidence_when_a_channel_has_no_content(self):
        # An image carries no text and is not allowed by either policy.
        citations = [
            Citation(
                source_id="no-evidence",
                content='<img src="logo.png" alt="logo">',
            )
        ]

        report = self.build_reconciler().reconcile(citations)

        self.assertEqual(report.shared, ())
        self.assertEqual(report.equivalent, ())
        missing = [issue for issue in report.issues if issue.kind == MISSING_EVIDENCE]
        self.assertEqual(
            sorted(issue.channel for issue in missing),
            ["help_center", "reply_system"],
        )
        self.assertTrue(
            all(issue.source_id == "no-evidence" for issue in missing)
        )
        self.assertEqual(report.issues_by_kind[MISSING_EVIDENCE], 2)

    def test_explicit_channel_prohibition_is_recorded(self):
        citations = [Citation(source_id="forbidden", content="<p>Licensed text.</p>")]
        reconciler = self.build_reconciler(
            explicit_prohibitions={"reply_system": {"forbidden"}}
        )

        report = reconciler.reconcile(citations)

        self.assertEqual(report.shared, ())
        self.assertEqual(report.equivalent, ())
        prohibited = [
            issue
            for issue in report.issues
            if issue.kind == EXPLICITLY_PROHIBITED
        ]
        self.assertEqual(len(prohibited), 1)
        self.assertEqual(prohibited[0].channel, "reply_system")
        self.assertEqual(prohibited[0].source_id, "forbidden")
        self.assertEqual(report.issues_by_kind[EXPLICITLY_PROHIBITED], 1)

    def test_publication_is_traced_back_to_the_licensed_source(self):
        citations = [
            Citation(
                source_id="doc-1",
                content=(
                    "<h2>Shared heading</h2>"
                    "<p>Shared body text about the topic.</p>"
                ),
            ),
            Citation(
                source_id="doc-2",
                content="<p>Shared body text about the topic.</p>",
            ),
            Citation(source_id="eq-1", content="<b>Equivalent phrase</b>"),
        ]
        reconciler = self.build_reconciler()
        report = reconciler.reconcile(citations)

        published = {
            "doc-1": "Shared heading<p>Shared body text about the topic.</p>",
            "doc-2": "<p>Shared body text about the topic.</p>",
            "eq-1": "<strong>Equivalent phrase</strong>",
        }
        verification = reconciler.verify_publication(report, citations, published)

        self.assertTrue(verification.valid)
        self.assertEqual(verification.verified, 3)
        self.assertEqual(verification.issues, ())

    def test_publication_fails_when_text_is_not_in_licensed_source(self):
        citations = [Citation(source_id="doc-1", content="<p>Licensed text.</p>")]
        reconciler = self.build_reconciler()
        report = reconciler.reconcile(citations)

        published = {"doc-1": "<p>Text that was never licensed.</p>"}
        verification = reconciler.verify_publication(report, citations, published)

        self.assertFalse(verification.valid)
        self.assertEqual(verification.verified, 0)
        self.assertEqual(len(verification.issues), 1)
        self.assertEqual(verification.issues[0].kind, MISSING_EVIDENCE)
        self.assertEqual(verification.issues[0].source_id, "doc-1")

    def test_publication_rejects_sources_absent_from_reconciliation(self):
        citations = [Citation(source_id="doc-1", content="<p>Licensed text.</p>")]
        reconciler = self.build_reconciler()
        report = reconciler.reconcile(citations)

        published = {"unrelated": "<p>Content without a shared source.</p>"}
        verification = reconciler.verify_publication(report, citations, published)

        self.assertFalse(verification.valid)
        self.assertEqual(verification.verified, 0)
        self.assertEqual(len(verification.issues), 1)
        self.assertEqual(verification.issues[0].channel, "publication")
        self.assertEqual(verification.issues[0].source_id, "unrelated")

    def test_reconcile_with_verification_end_to_end(self):
        citations = [
            Citation(
                source_id="doc-1",
                content=(
                    "<h2>Shared heading</h2>"
                    "<p>Shared body text about the topic.</p>"
                ),
            ),
            Citation(source_id="eq-1", content="<b>Equivalent phrase</b>"),
        ]
        reconciler = self.build_reconciler()
        published = {
            "doc-1": "Shared heading<p>Shared body text about the topic.</p>",
            "eq-1": "<strong>Equivalent phrase</strong>",
        }

        report, verification = reconciler.reconcile_with_verification(
            citations, published
        )

        self.assertEqual(len(report.shared), 1)
        self.assertEqual(len(report.equivalent), 1)
        self.assertEqual(report.issues_by_kind[EQUIVALENT_EXPRESSION], 1)
        self.assertTrue(verification.valid)

    def test_configuration_validation(self):
        with self.assertRaisesRegex(TypeError, "Exactly two distinct"):
            CitationReconciler(
                {"help_center": HELP_CENTER_SETTINGS},
                channels=("help_center",),
            )

        with self.assertRaisesRegex(TypeError, "Missing sanitizer"):
            CitationReconciler(
                {"help_center": HELP_CENTER_SETTINGS},
            )

        with self.assertRaisesRegex(TypeError, "channel_order"):
            CitationReconciler(
                {
                    "help_center": HELP_CENTER_SETTINGS,
                    "reply_system": REPLY_SYSTEM_SETTINGS,
                },
                channel_order=("help_center", "help_center"),
            )
