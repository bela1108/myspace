import unittest
from types import SimpleNamespace

import version_evidence as ve

EN_LANG = "040904b0"
ZH_LANG = "080404b0"

EN_ENTRIES = {
    "ProductName": "Contoso Installer",
    "FileDescription": "Contoso security-reviewed setup",
    "OriginalFilename": "contoso-setup.exe",
}

ZH_ENTRIES = {
    "ProductName": "Contoso Installer",
    "FileDescription": "Contoso security-reviewed setup",
    "OriginalFilename": "contoso-setup.exe",
}


def make_pe(tables):
    """Build a small, ordinary version-resource tree like pefile produces.

    'tables' is an iterable of (lang_id, {key: value}) pairs, one per
    StringTable in the single StringFileInfo structure.
    """
    string_tables = [
        SimpleNamespace(
            LangID=lang.encode("ascii"),
            entries={
                key.encode("utf-8"): value.encode("utf-8")
                for key, value in entries.items()
            },
        )
        for lang, entries in tables
    ]
    string_file_info = SimpleNamespace(StringTable=string_tables)
    return SimpleNamespace(FileInfo=[[string_file_info]])


def registry_for(record_id, values):
    """Build a registry record holding evidence digests of the given values."""
    return ve.RegistryRecord(
        record_id,
        {field: ve.evidence_digest(value) for field, value in values.items()},
    )


def full_registry(record_id="REL-1"):
    return registry_for(
        record_id,
        {
            "product_identity": EN_ENTRIES["ProductName"],
            "security_review": EN_ENTRIES["FileDescription"],
            "original_resource": EN_ENTRIES["OriginalFilename"],
        },
    )


class HarvestTest(unittest.TestCase):
    def test_harvest_collects_each_language_independently(self):
        pe = make_pe([(EN_LANG, EN_ENTRIES), (ZH_LANG, ZH_ENTRIES)])
        declarations = ve.harvest_declarations(pe)
        self.assertEqual(len(declarations), 6)
        by_lang = {}
        for decl in declarations:
            by_lang.setdefault(decl.language, set()).add(decl.field)
        self.assertEqual(
            by_lang,
            {
                EN_LANG: {"product_identity", "security_review", "original_resource"},
                ZH_LANG: {"product_identity", "security_review", "original_resource"},
            },
        )

    def test_harvest_ignores_non_evidence_keys(self):
        entries = dict(EN_ENTRIES)
        entries["CompanyName"] = "Contoso Ltd."
        entries["FileVersion"] = "1.2.3.4"
        pe = make_pe([(EN_LANG, entries)])
        declarations = ve.harvest_declarations(pe)
        self.assertEqual(len(declarations), 3)


class VerifyMatchTest(unittest.TestCase):
    def test_matching_registry_yields_match_per_language(self):
        pe = make_pe([(EN_LANG, EN_ENTRIES), (ZH_LANG, ZH_ENTRIES)])
        report = ve.verify_registry(
            [full_registry()], ve.harvest_declarations(pe)
        )
        self.assertEqual(len(report.findings), 6)
        self.assertTrue(
            all(f.status is ve.Status.MATCH for f in report.findings)
        )
        self.assertEqual(report.conflicts(), [])

    def test_language_verdicts_are_independent(self):
        zh_entries = dict(ZH_ENTRIES)
        zh_entries["FileDescription"] = "tampered description"
        pe = make_pe([(EN_LANG, EN_ENTRIES), (ZH_LANG, zh_entries)])
        report = ve.verify_registry(
            [full_registry()], ve.harvest_declarations(pe)
        )
        security_findings = [
            f for f in report.findings if f.field == "security_review"
        ]
        verdicts = {f.language: f.status for f in security_findings}
        self.assertEqual(verdicts[EN_LANG], ve.Status.MATCH)
        self.assertEqual(verdicts[ZH_LANG], ve.Status.CONFLICT)


class VerifyUnknownTest(unittest.TestCase):
    def test_field_absent_from_tree_is_unknown(self):
        entries = dict(EN_ENTRIES)
        del entries["OriginalFilename"]
        pe = make_pe([(EN_LANG, entries)])
        report = ve.verify_registry(
            [full_registry()], ve.harvest_declarations(pe)
        )
        finding = self._only_finding(report, "original_resource")
        self.assertEqual(finding.status, ve.Status.UNKNOWN)
        self.assertIn("absent", finding.detail)

    def test_registry_without_digest_is_unknown(self):
        record = registry_for(
            "REL-2",
            {
                "product_identity": EN_ENTRIES["ProductName"],
                "security_review": EN_ENTRIES["FileDescription"],
            },
        )
        pe = make_pe([(EN_LANG, EN_ENTRIES)])
        report = ve.verify_registry([record], ve.harvest_declarations(pe))
        finding = self._only_finding(report, "original_resource")
        self.assertEqual(finding.status, ve.Status.UNKNOWN)
        self.assertIn("no evidence digest", finding.detail)

    def _only_finding(self, report, field):
        findings = [f for f in report.findings if f.field == field]
        self.assertEqual(len(findings), 1)
        return findings[0]


class VerifyConflictTest(unittest.TestCase):
    def test_registry_mismatch_drills_down_to_competing_declarations(self):
        entries = dict(EN_ENTRIES)
        entries["FileDescription"] = "unreviewed hobby build"
        pe = make_pe([(EN_LANG, entries)])
        report = ve.verify_registry(
            [full_registry()], ve.harvest_declarations(pe)
        )
        pairs = report.drill_down("REL-1")
        self.assertEqual(len(pairs), 1)
        registry_decl, resource_decl = pairs[0]
        self.assertEqual(registry_decl.origin, "registry:REL-1")
        self.assertEqual(
            registry_decl.digest,
            ve.evidence_digest(EN_ENTRIES["FileDescription"]),
        )
        self.assertTrue(resource_decl.origin.startswith("resource:"))
        self.assertEqual(resource_decl.value, "unreviewed hobby build")
        self.assertNotEqual(registry_decl.digest, resource_decl.digest)

    def test_duplicate_declarations_conflict_with_each_other(self):
        other = dict(EN_ENTRIES)
        other["ProductName"] = "Contoso Installer Pro"
        pe = make_pe([(EN_LANG, EN_ENTRIES), (EN_LANG, other)])
        report = ve.verify_registry(
            [full_registry()], ve.harvest_declarations(pe)
        )
        conflicts = report.conflicts()
        self.assertEqual(len(conflicts), 1)
        conflict = conflicts[0]
        self.assertEqual(conflict.reason, "duplicate declarations disagree")
        first, second = conflict.parties
        self.assertTrue(first.origin.startswith("resource:"))
        self.assertTrue(second.origin.startswith("resource:"))
        self.assertEqual(
            {first.value, second.value},
            {"Contoso Installer", "Contoso Installer Pro"},
        )

    def test_render_lists_both_competing_parties(self):
        entries = dict(EN_ENTRIES)
        entries["ProductName"] = "Imposter Installer"
        pe = make_pe([(EN_LANG, entries)])
        report = ve.verify_registry(
            [full_registry()], ve.harvest_declarations(pe)
        )
        output = report.render()
        self.assertIn("[conflict] record=REL-1 field=product_identity", output)
        self.assertIn("registry:REL-1", output)
        self.assertIn("'Imposter Installer'", output)


if __name__ == "__main__":
    unittest.main()
