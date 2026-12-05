import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from javalang.approval_audit import audit_sources, check_project, main


PROJECT_SOURCES = {
    "approval/Approval.java": """
package demo.approval;

public @interface Approval {
    String party() default "unknown";
    int threshold() default 1;
}
""",
    "approval/ApprovalThreshold.java": """
package demo.approval;

public @interface ApprovalThreshold {
    int value() default 1;
}
""",
    "other/Approval.java": """
package demo.other;

public @interface Approval {
    String party() default "other-package";
}
""",
    "template/ManagerTemplate.java": """
package demo.template;

import demo.approval.Approval;

@Approval(party = "manager", threshold = 2)
public @interface ManagerTemplate {
    String region() default "cn";
}
""",
    "form/package-info.java": """
@demo.approval.ApprovalThreshold(1)
package demo.form;
""",
    "form/FormFields.java": """
package demo.form;

import demo.template.ManagerTemplate;
import demo.other.Approval;

public class FormFields {
    @ManagerTemplate
    private String managerField;

    @ManagerTemplate(region = "eu")
    private String managerRegionalField;

    @Approval(party = "finance")
    private String otherPackageField;
}
""",
    "gate/package-info.java": """
@demo.approval.ApprovalThreshold(2)
package demo.gate;
""",
    "gate/GateForm.java": """
package demo.gate;

import demo.approval.Approval;

public class GateForm {
    @Approval(party = {"manager", "finance"})
    private String twoParties;

    @Approval(party = "solo")
    private String oneParty;
}
""",
    "cycle/CycleA.java": """
package demo.cycle;

import demo.cycle.CycleB;

@CycleB
public @interface CycleA {
}
""",
    "cycle/CycleB.java": """
package demo.cycle;

import demo.cycle.CycleA;

@CycleA
public @interface CycleB {
}
""",
    "cycle/ExitA.java": """
package demo.cycle;

import demo.cycle.ExitB;

@ExitB
public @interface ExitA {
}
""",
    "cycle/ExitB.java": """
package demo.cycle;

import demo.cycle.ExitA;
import demo.approval.Approval;

@ExitA
@Approval(party = "cycle-exit")
public @interface ExitB {
}
""",
    "cycle/CycleForm.java": """
package demo.cycle;

import demo.cycle.CycleA;
import demo.approval.Approval;

public class CycleForm {
    @CycleA
    private String cyclicOnly;

    @CycleA
    @Approval(party = "explicit")
    private String explicitDespiteCycle;

    @ExitA
    private String cycleWithExit;
}
""",
    "missing/MissingForm.java": """
package demo.missing;

import demo.template.DoesNotExist;

public class MissingForm {
    @DoesNotExist
    private String missing;
}
""",
}


class ApprovalAuditTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = audit_sources(PROJECT_SOURCES, root="fixture-project")

    def field(self, class_name, field_name):
        matches = [
            field
            for field in self.report["fields"]
            if field["class_name"] == class_name and field["field_name"] == field_name
        ]
        self.assertEqual(len(matches), 1)
        return matches[0]

    def annotation_record(self, canonical_name):
        matches = [
            annotation
            for annotation in self.report["annotations"]
            if annotation["id"] == canonical_name
        ]
        self.assertEqual(len(matches), 1)
        return matches[0]

    def test_template_traces_cross_package_source_and_defaults(self):
        manager = self.field("demo.form.FormFields", "managerField")
        self.assertEqual(manager["status"], "authorization_resolved")
        self.assertEqual(manager["allowed_parties"], ["manager"])
        self.assertEqual(manager["gate_satisfied"], True)

        grant = manager["approval_grants"][0]
        self.assertEqual(
            grant["path"],
            ["demo.template.ManagerTemplate", "demo.approval.Approval"],
        )
        self.assertEqual(grant["direct_annotation"], "demo.approval.Approval")
        self.assertEqual(grant["parties"], ["manager"])
        self.assertEqual(grant["threshold"], 2)
        self.assertEqual(
            grant["arguments"],
            {"party": "manager", "threshold": 2},
        )
        self.assertEqual(
            grant["argument_sources"],
            {"party": "explicit", "threshold": "explicit"},
        )

        plain_reference = manager["annotations"][0]["arguments"]["region"]
        self.assertEqual(plain_reference["value"], "cn")
        self.assertEqual(plain_reference["source"], "default")

        regional = self.field("demo.form.FormFields", "managerRegionalField")
        regional_reference = regional["annotations"][0]["arguments"]["region"]
        self.assertEqual(regional_reference["value"], "eu")
        self.assertEqual(regional_reference["source"], "explicit")
        self.assertEqual(regional["approval_grants"][0]["threshold"], 2)

        manager_template = self.annotation_record("demo.template.ManagerTemplate")
        self.assertEqual(manager_template["reference_count"], 2)
        self.assertEqual(
            {reference["context"] for reference in manager_template["registered_references"]},
            {"field"},
        )

        approval = self.annotation_record("demo.approval.Approval")
        self.assertEqual(approval["reference_count"], 5)
        self.assertEqual(
            approval["default_arguments"],
            {"party": "unknown", "threshold": 1},
        )

    def test_same_simple_name_uses_real_declaration_and_import(self):
        same_named = [
            annotation["id"]
            for annotation in self.report["annotations"]
            if annotation["simple_name"] == "Approval"
        ]
        self.assertEqual(
            set(same_named),
            {"demo.approval.Approval", "demo.other.Approval"},
        )

        other_field = self.field("demo.form.FormFields", "otherPackageField")
        self.assertEqual(other_field["allowed_parties"], ["finance"])
        self.assertEqual(
            other_field["approval_grants"][0]["direct_annotation"],
            "demo.other.Approval",
        )
        self.assertEqual(
            other_field["annotations"][0]["resolved_name"],
            "demo.other.Approval",
        )

        other_record = self.annotation_record("demo.other.Approval")
        self.assertEqual(other_record["reference_count"], 1)
        self.assertEqual(other_record["registered_references"][0]["owner"],
                         "demo.form.FormFields#otherPackageField")

    def test_package_threshold_counts_distinct_parties(self):
        two_parties = self.field("demo.gate.GateForm", "twoParties")
        one_party = self.field("demo.gate.GateForm", "oneParty")

        self.assertEqual(two_parties["package_gate"]["threshold"], 2)
        self.assertEqual(two_parties["allowed_parties"], ["manager", "finance"])
        self.assertEqual(two_parties["gate_actual"], 2)
        self.assertTrue(two_parties["gate_satisfied"])
        self.assertEqual(two_parties["status"], "authorization_resolved")

        self.assertEqual(one_party["package_gate"]["threshold"], 2)
        self.assertEqual(one_party["gate_actual"], 1)
        self.assertFalse(one_party["gate_satisfied"])
        self.assertEqual(one_party["status"], "below_package_threshold")
        self.assertTrue(
            any(
                item["code"] == "PACKAGE_THRESHOLD_NOT_MET"
                and item["field"] == one_party["id"]
                for item in self.report["diagnostics"]
            )
        )

        form_field = self.field("demo.form.FormFields", "managerField")
        self.assertEqual(form_field["package_gate"]["package"], "demo.form")
        self.assertEqual(form_field["package_gate"]["threshold"], 1)

    def test_cycle_only_does_not_delegate_but_explicit_and_exit_grants_remain(self):
        cyclic_only = self.field("demo.cycle.CycleForm", "cyclicOnly")
        self.assertEqual(cyclic_only["status"], "cyclic_without_direct_approval")
        self.assertEqual(cyclic_only["approval_grants"], [])
        self.assertTrue(
            any(
                item["code"] == "ANNOTATION_CYCLE_BLOCKED"
                and item.get("field") is None
                for item in cyclic_only["diagnostics"]
            )
        )
        self.assertTrue(
            any(
                item["code"] == "CYCLE_ONLY_NO_DIRECT_APPROVAL"
                for item in cyclic_only["diagnostics"]
            )
        )

        explicit = self.field("demo.cycle.CycleForm", "explicitDespiteCycle")
        self.assertEqual(explicit["status"], "authorization_resolved")
        self.assertEqual(len(explicit["approval_grants"]), 1)
        self.assertEqual(explicit["allowed_parties"], ["explicit"])
        self.assertEqual(
            explicit["approval_grants"][0]["direct_annotation"],
            "demo.approval.Approval",
        )

        with_exit = self.field("demo.cycle.CycleForm", "cycleWithExit")
        self.assertEqual(with_exit["status"], "authorization_resolved")
        grant = with_exit["approval_grants"][0]
        self.assertEqual(
            grant["path"],
            [
                "demo.cycle.ExitA",
                "demo.cycle.ExitB",
                "demo.approval.Approval",
            ],
        )
        self.assertEqual(grant["parties"], ["cycle-exit"])

        self.assertEqual(self.report["summary"]["cycles"], 2)
        self.assertEqual(self.report["summary"]["cyclic_annotations"], 4)
        self.assertEqual(self.report["summary"]["independent_annotations"], 4)
        self.assertEqual(
            {item["id"] for item in self.report["independent_annotations"]},
            {
                "demo.approval.Approval",
                "demo.approval.ApprovalThreshold",
                "demo.other.Approval",
                "demo.template.ManagerTemplate",
            },
        )
        cycle_node_sets = [set(cycle["nodes"]) for cycle in self.report["cycles"]]
        self.assertIn({"demo.cycle.CycleA", "demo.cycle.CycleB"}, cycle_node_sets)
        self.assertIn({"demo.cycle.ExitA", "demo.cycle.ExitB"}, cycle_node_sets)

    def test_unresolved_reference_and_parse_error_are_reported(self):
        missing = self.field("demo.missing.MissingForm", "missing")
        self.assertEqual(missing["annotations"][0]["resolution"], "unresolved")
        self.assertTrue(
            any(
                item["code"] == "UNRESOLVED_ANNOTATION"
                and item.get("raw_name") == "DoesNotExist"
                for item in self.report["diagnostics"]
            )
        )

        broken = audit_sources({"broken.java": "package x; @@@ class Broken {}"})
        self.assertEqual(broken["summary"]["source_files"], 1)
        self.assertEqual(broken["summary"]["parse_errors"], 1)
        self.assertTrue(
            any(item["code"] == "PARSE_ERROR" for item in broken["diagnostics"])
        )

    def test_project_loader_and_json_cli(self):
        with tempfile.TemporaryDirectory(dir=Path(tempfile.gettempdir())) as temporary:
            root = Path(temporary) / "approval-project"
            for relative_path, source in PROJECT_SOURCES.items():
                target = root / relative_path
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(source, encoding="utf-8")

            project_report = check_project(root)
            self.assertEqual(project_report["summary"]["fields"], 9)
            self.assertEqual(project_report["summary"]["annotation_declarations"], 8)

            output = Path(temporary) / "report.json"
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                exit_code = main(["--json", "--output", str(output), str(root)])
            self.assertEqual(exit_code, 0)
            self.assertEqual(stdout.getvalue(), "")
            written = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(written["summary"]["fields"], 9)

            human_stdout = io.StringIO()
            with contextlib.redirect_stdout(human_stdout):
                exit_code = main([str(root)])
            self.assertEqual(exit_code, 0)
            self.assertIn("Approval annotation audit", human_stdout.getvalue())
            self.assertIn("cyclic_without_direct_approval", human_stdout.getvalue())


if __name__ == "__main__":
    unittest.main()
