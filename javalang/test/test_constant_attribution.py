"""Tests for the offline javalang constant-attribution review layer.

The fixtures under fixtures/log-attribution contain two local packages that
declare the same annotation simple name (LogRoute) and the same final
constant name (LOG_DEST) with different values.  These tests verify that an
annotation parameter can be traced to the concrete declaration and that
decidable / external / ambiguous outcomes are all handled without running any
target Java code.
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from javalang.attribution import (
    STATUS_AMBIGUOUS,
    STATUS_DECIDABLE,
    STATUS_EXTERNAL,
    STATUS_UNRESOLVABLE,
    Workspace,
    analyze_workspace,
    decode_literal,
    render_markdown,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURE_SRC = REPO_ROOT / "fixtures" / "log-attribution" / "src"


def findings_by_file(report):
    return {Path(finding["file"]).name: finding for finding in report["findings"]}


def declaration_fqns(finding):
    return [
        hop.get("fqn")
        for hop in finding["attribution"].get("trace", [])
        if hop.get("step") == "declaration"
    ]


class TwoPackageFixtureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workspace = Workspace.from_root(str(FIXTURE_SRC))
        cls.report = analyze_workspace(cls.workspace, annotation_names=["LogRoute"])
        cls.by_file = findings_by_file(cls.report)
        cls.markdown = render_markdown(cls.report)

    def test_fixture_layout_has_two_packages(self):
        java_files = sorted(FIXTURE_SRC.rglob("*.java"))
        self.assertEqual(len(java_files), 17)
        self.assertTrue((FIXTURE_SRC / "com/acme/policy/file/LogRoute.java").is_file())
        self.assertTrue((FIXTURE_SRC / "com/acme/policy/audit/LogRoute.java").is_file())
        file_constants = self.workspace.types_by_fqn["com.acme.policy.file.LogDestinations"]
        audit_constants = self.workspace.types_by_fqn["com.acme.policy.audit.LogDestinations"]
        self.assertEqual(len(file_constants), 1)
        self.assertEqual(len(audit_constants), 1)
        self.assertIn(
            ("com.acme.policy.file.LogDestinations", "LOG_DEST"),
            self.workspace.members,
        )
        self.assertIn(
            ("com.acme.policy.audit.LogDestinations", "LOG_DEST"),
            self.workspace.members,
        )

    def test_status_counts_match_design(self):
        statuses = self.report["summary"]["parameter_status"]
        self.assertEqual(
            statuses,
            {
                STATUS_DECIDABLE: 9,
                STATUS_EXTERNAL: 2,
                STATUS_AMBIGUOUS: 1,
                STATUS_UNRESOLVABLE: 1,
            },
        )
        self.assertEqual(self.report["counts"]["parameter_findings"], 13)
        self.assertEqual(self.report["counts"]["parse_errors"], 0)

    def test_file_reporter_traces_same_name_to_file_declaration(self):
        finding = self.by_file["FileSecurityReporter.java"]
        self.assertEqual(finding["status"], STATUS_DECIDABLE)
        self.assertEqual(finding["attribution"]["value"], "/var/log/acme/file-security.log")
        fqns = declaration_fqns(finding)
        self.assertEqual(fqns[0], "com.acme.policy.file.LogDestinations.LOG_DEST")
        self.assertIn("com.acme.policy.file.LogDestinations.FILE_LOG_PATH", fqns)
        first_hop = finding["attribution"]["trace"][2]
        self.assertEqual(first_hop["file"], "com/acme/policy/file/LogDestinations.java")
        self.assertEqual(first_hop["line"], 19)
        self.assertEqual(
            finding["annotation"]["candidates"][0]["fqn"],
            "com.acme.policy.file.LogRoute",
        )

    def test_audit_reporter_traces_same_name_to_audit_declaration(self):
        finding = self.by_file["AuditSecurityReporter.java"]
        self.assertEqual(finding["status"], STATUS_DECIDABLE)
        self.assertEqual(
            finding["attribution"]["value"],
            "kafka://audit-bus.acme.internal:9092/security-events",
        )
        fqns = declaration_fqns(finding)
        self.assertEqual(fqns[0], "com.acme.policy.audit.LogDestinations.LOG_DEST")
        self.assertIn("com.acme.policy.audit.LogDestinations.AUDIT_TOPIC", fqns)
        first_hop = finding["attribution"]["trace"][2]
        self.assertEqual(first_hop["file"], "com/acme/policy/audit/LogDestinations.java")
        self.assertEqual(first_hop["line"], 19)
        self.assertEqual(
            finding["annotation"]["candidates"][0]["fqn"],
            "com.acme.policy.audit.LogRoute",
        )

    def test_identical_parameter_text_resolves_to_different_sources(self):
        file_finding = self.by_file["FileSecurityReporter.java"]
        audit_finding = self.by_file["AuditSecurityReporter.java"]
        self.assertEqual(
            file_finding["parameter"]["expression"],
            audit_finding["parameter"]["expression"],
            "LogDestinations.LOG_DEST",
        )
        file_decl = declaration_fqns(file_finding)[0]
        audit_decl = declaration_fqns(audit_finding)[0]
        self.assertNotEqual(file_decl, audit_decl)
        self.assertIn(".file.", file_decl)
        self.assertIn(".audit.", audit_decl)
        self.assertNotEqual(
            file_finding["attribution"]["value"],
            audit_finding["attribution"]["value"],
        )

    def test_direct_literal_is_decidable(self):
        finding = self.by_file["DirectLiteralReporter.java"]
        self.assertEqual(finding["status"], STATUS_DECIDABLE)
        self.assertEqual(
            finding["attribution"]["value"], "/var/log/acme/direct-literal.log"
        )
        self.assertEqual(declaration_fqns(finding), [])

    def test_local_same_class_constant(self):
        finding = self.by_file["LocalConstantReporter.java"]
        self.assertEqual(finding["status"], STATUS_DECIDABLE)
        self.assertEqual(
            finding["attribution"]["value"], "/var/log/acme/local-constant.log"
        )
        self.assertEqual(
            declaration_fqns(finding),
            ["com.acme.app.LocalConstantReporter.LOCAL_LOG_DEST"],
        )
        self.assertEqual(finding["target"]["kind"], "method")

    def test_bare_static_imports_attribute_to_distinct_packages(self):
        file_finding = self.by_file["StaticImportFileReporter.java"]
        audit_finding = self.by_file["StaticImportAuditReporter.java"]
        self.assertEqual(file_finding["status"], STATUS_DECIDABLE)
        self.assertEqual(audit_finding["status"], STATUS_DECIDABLE)
        self.assertEqual(
            file_finding["attribution"]["value"], "/var/log/acme/file-security.log"
        )
        self.assertEqual(
            audit_finding["attribution"]["value"],
            "kafka://audit-bus.acme.internal:9092/security-events",
        )
        self.assertEqual(
            declaration_fqns(file_finding)[0],
            "com.acme.policy.file.LogDestinations.LOG_DEST",
        )
        self.assertEqual(
            declaration_fqns(audit_finding)[0],
            "com.acme.policy.audit.LogDestinations.LOG_DEST",
        )

    def test_annotation_defaults_trace_into_annotation_declaration(self):
        file_default = self.by_file["AnnotationDefaultFileReporter.java"]
        audit_default = self.by_file["AnnotationDefaultAuditReporter.java"]
        self.assertEqual(file_default["parameter"]["via"], "annotation_default")
        self.assertEqual(audit_default["parameter"]["via"], "annotation_default")
        self.assertEqual(
            file_default["parameter"]["file"],
            "com/acme/policy/file/LogRoute.java",
        )
        self.assertEqual(
            file_default["attribution"]["value"], "/var/log/acme/file-security.log"
        )
        self.assertEqual(
            audit_default["attribution"]["value"],
            "kafka://audit-bus.acme.internal:9092/security-events",
        )
        self.assertIn(
            "com.acme.policy.file.LogDestinations.DEFAULT_SINK",
            declaration_fqns(file_default),
        )
        self.assertIn(
            "com.acme.policy.audit.LogDestinations.DEFAULT_SINK",
            declaration_fqns(audit_default),
        )

    def test_ambiguous_static_wildcard_lists_both_declarations(self):
        finding = self.by_file["AmbiguousStaticWildcardReporter.java"]
        self.assertEqual(finding["status"], STATUS_AMBIGUOUS)
        candidates = finding["attribution"]["candidates"]
        self.assertEqual(len(candidates), 2)
        candidate_fqns = {candidate["fqn"] for candidate in candidates}
        self.assertEqual(
            candidate_fqns,
            {
                "com.acme.policy.file.LogDestinations.LOG_DEST",
                "com.acme.policy.audit.LogDestinations.LOG_DEST",
            },
        )
        values = {candidate["evaluation"]["value"] for candidate in candidates}
        self.assertEqual(
            values,
            {
                "/var/log/acme/file-security.log",
                "kafka://audit-bus.acme.internal:9092/security-events",
            },
        )
        for candidate in candidates:
            self.assertTrue(candidate["chain"])
            self.assertTrue(candidate["file"].startswith("com/acme/policy/"))

    def test_ambiguous_annotation_wildcard(self):
        finding = self.by_file["AmbiguousAnnotationWildcardReporter.java"]
        self.assertEqual(finding["annotation"]["status"], STATUS_AMBIGUOUS)
        annotation_fqns = {
            candidate["fqn"] for candidate in finding["annotation"]["candidates"]
        }
        self.assertEqual(
            annotation_fqns,
            {
                "com.acme.policy.file.LogRoute",
                "com.acme.policy.audit.LogRoute",
            },
        )
        self.assertEqual(finding["status"], STATUS_DECIDABLE)
        self.assertEqual(
            finding["attribution"]["value"],
            "/var/log/acme/wildcard-annotation.log",
        )

    def test_external_symbols_are_flagged_with_full_symbol(self):
        qualified = self.by_file["ExternalQualifiedReporter.java"]
        imported = self.by_file["ExternalImportReporter.java"]
        self.assertEqual(qualified["status"], STATUS_EXTERNAL)
        self.assertEqual(imported["status"], STATUS_EXTERNAL)
        self.assertIn(
            "com.thirdparty.observability.LogSinks.CLOUD_SECURITY",
            qualified["attribution"]["external_symbols"],
        )
        self.assertIn(
            "com.thirdparty.observability.LogSinks.CLOUD_AUDIT",
            imported["attribution"]["external_symbols"],
        )

    def test_runtime_expression_is_not_executed(self):
        finding = self.by_file["RuntimeExpressionReporter.java"]
        self.assertEqual(finding["status"], STATUS_UNRESOLVABLE)
        self.assertEqual(
            finding["attribution"]["reason"], "runtime_expression_not_constant"
        )
        self.assertIn("System.getProperty", finding["parameter"]["expression"])

    def test_collisions_section_documents_same_name_sources(self):
        collisions = self.report["collisions"]
        annotation_groups = {
            group["simple_name"]: group
            for group in collisions["same_name_annotations"]
        }
        self.assertIn("LogRoute", annotation_groups)
        self.assertEqual(
            {d["fqn"] for d in annotation_groups["LogRoute"]["declarations"]},
            {
                "com.acme.policy.file.LogRoute",
                "com.acme.policy.audit.LogRoute",
            },
        )
        member_groups = {group["name"]: group for group in collisions["same_name_members"]}
        self.assertIn("LOG_DEST", member_groups)
        declarations = member_groups["LOG_DEST"]["declarations"]
        self.assertEqual(len(declarations), 2)
        values = {item["resolved_value"] for item in declarations}
        self.assertEqual(
            values,
            {
                "/var/log/acme/file-security.log",
                "kafka://audit-bus.acme.internal:9092/security-events",
            },
        )

    def test_markdown_report_traces_parameters_to_declarations(self):
        markdown = self.markdown
        self.assertIn("离线常量归属审查报告", markdown)
        self.assertIn("com/acme/policy/file/LogDestinations.java:19", markdown)
        self.assertIn("com/acme/policy/audit/LogDestinations.java:19", markdown)
        self.assertIn("/var/log/acme/file-security.log", markdown)
        self.assertIn("kafka://audit-bus.acme.internal:9092/security-events", markdown)
        self.assertIn("导入歧义", markdown)
        self.assertIn("外部未决符号", markdown)
        self.assertIn("追踪链", markdown)

    def test_report_is_json_serializable(self):
        encoded = json.dumps(self.report, ensure_ascii=False)
        self.assertIn("FileSecurityReporter", encoded)
        self.assertIn("CLOUD_SECURITY", encoded)


class InMemoryResolutionTests(unittest.TestCase):
    def test_java_literal_escapes_are_decoded(self):
        backslash = chr(92)
        raw = '"a' + backslash + 'nb' + backslash + 't' + backslash + '"c"'
        value, value_type = decode_literal(raw)
        self.assertEqual(value, "a" + chr(10) + "b" + chr(9) + '"c')
        self.assertEqual(value_type, "string")
        self.assertEqual(decode_literal("true"), (True, "boolean"))
        self.assertEqual(decode_literal("42L")[0], 42)
        self.assertEqual(decode_literal("0x1F")[0], 31)

    def test_string_concatenation_constant_folds_across_chain(self):
        sources = [
            ("p/Ann.java", """package p;
public @interface Ann {
    String dest();
}
"""),
            ("p/Base.java", """package p;
public final class Base {
    public static final String ROOT = "/var";
}
"""),
            ("p/Use.java", """package p;
@Ann(dest = Base.ROOT + "/log")
public class Use {
}
"""),
        ]
        workspace = Workspace.from_sources(sources)
        report = analyze_workspace(workspace, annotation_names=["Ann"])
        self.assertEqual(len(report["findings"]), 1)
        finding = report["findings"][0]
        self.assertEqual(finding["status"], STATUS_DECIDABLE)
        self.assertEqual(finding["attribution"]["value"], "/var/log")

    def test_wildcard_import_collision_is_ambiguous(self):
        sources = [
            ("a/Ann.java", """package a;
public @interface Ann {
    String dest();
}
"""),
            ("a/K.java", """package a;
public final class K {
    public static final String X = "a-value";
}
"""),
            ("b/K.java", """package b;
public final class K {
    public static final String X = "b-value";
}
"""),
            ("u/Use.java", """package u;
import a.*;
import b.*;
@Ann(dest = K.X)
public class Use {
}
"""),
        ]
        workspace = Workspace.from_sources(sources)
        report = analyze_workspace(workspace, annotation_names=["Ann"])
        self.assertEqual(len(report["findings"]), 1)
        finding = report["findings"][0]
        self.assertEqual(finding["status"], STATUS_AMBIGUOUS)
        candidate_fqns = {
            candidate["fqn"] for candidate in finding["attribution"]["candidates"]
        }
        self.assertEqual(candidate_fqns, {"a.K.X", "b.K.X"})

    def test_parse_error_is_collected_without_aborting_review(self):
        sources = [
            ("good/Good.java", """package good;
public class Good {
}
"""),
            ("broken/Broken.java", """package broken;
public class Broken {
"""),
        ]
        workspace = Workspace.from_sources(sources)
        self.assertEqual(len(workspace.parse_errors), 1)
        report = analyze_workspace(workspace)
        self.assertEqual(report["counts"]["parsed_files"], 1)
        self.assertEqual(report["counts"]["parse_errors"], 1)
        self.assertTrue(
            any(error["file"] == "broken/Broken.java"
                for error in report["parse_errors"])
        )


class CliTests(unittest.TestCase):
    def test_cli_writes_json_and_markdown(self):
        with tempfile.TemporaryDirectory(prefix="javalang-attr-") as tmp:
            json_path = Path(tmp) / "report.json"
            md_path = Path(tmp) / "report.md"
            env = dict(os.environ)
            env["PYTHONPATH"] = str(REPO_ROOT)
            result = subprocess.run(
                [
                    sys.executable, "-m", "javalang.attribution",
                    str(FIXTURE_SRC),
                    "--annotation", "LogRoute",
                    "--json", str(json_path),
                    "--md", str(md_path),
                ],
                cwd=str(REPO_ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=60,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(json_path.is_file())
            self.assertTrue(md_path.is_file())
            report = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(report["counts"]["parameter_findings"], 13)
            markdown = md_path.read_text(encoding="utf-8")
            self.assertIn("离线常量归属审查报告", markdown)

    def test_cli_strict_fails_on_ambiguous_and_external(self):
        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT)
        result = subprocess.run(
            [
                sys.executable, "-m", "javalang.attribution",
                str(FIXTURE_SRC),
                "--annotation", "LogRoute",
                "--strict",
            ],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
