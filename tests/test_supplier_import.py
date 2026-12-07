import csv
import json
import sys
import tempfile
import unittest
from os import path
from pathlib import Path

sys.path.insert(0, path.dirname(path.dirname(path.abspath(__file__))))

from cvss import CVSS3
from cvss.supplier_import import (
    DISPOSITION_ADOPTED_ENVIRONMENT,
    DISPOSITION_EXTERNAL_CLAIM_INHERITED_BASE,
    DISPOSITION_EXTERNAL_CLAIM_NOT_ADOPTED,
    DISPOSITION_LOCKED_OVERRIDE,
    InvalidSupplierScoreError,
    LockedEnvironmentRegistry,
    LockedFieldConflictError,
    OfflineSupplierImporter,
    SupplierImportError,
    import_supplier_batch,
    import_supplier_score,
    main,
    read_supplier_records,
)

SUBJECT_ID = "checkout-service"
LOCKED_ENVIRONMENT = {
    "CR": "H",
    "IR": "H",
    "MAV": "N",
    "MS": "U",
}
SIGN_OFF = "2026-12-08T07:30:00+08:00"

SUPPLIER_A = {
    "record_id": "weekly-077-acme",
    "batch_id": "weekly-2026-12-08",
    "subject_id": SUBJECT_ID,
    "supplier_id": "acme-security",
    "source": "supplier:acme-security",
    "signoff_status": "signed_off",
    "signed_by": "Acme PSIRT",
    "received_at": "2026-12-08T08:00:00+08:00",
    "vector": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/"
        "CR:L/IR:L/AR:L/MAV:P/MAC:H/MPR:H/MUI:R/MS:C/"
        "MC:N/MI:N/MA:N"
    ),
}

SUPPLIER_B = {
    "record_id": "weekly-077-borealis",
    "batch_id": "weekly-2026-12-08",
    "subject_id": SUBJECT_ID,
    "supplier_id": "borealis-risk",
    "source": "supplier:borealis-risk",
    "signoff_status": "signed_off",
    "signed_by": "Borealis Security",
    "received_at": "2026-12-08T08:05:00+08:00",
    "vector": (
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L/"
        "CR:M/IR:M/AR:M/MAV:A/MAC:L/MPR:L/MUI:R/MS:C/"
        "MC:L/MI:L/MA:L"
    ),
}


def make_registry():
    registry = LockedEnvironmentRegistry(source="customer-security-owner")
    registry.lock_many(
        SUBJECT_ID,
        LOCKED_ENVIRONMENT,
        signed_by="customer-security-lead",
        locked_at=SIGN_OFF,
        reason="Weekly customer environment baseline",
    )
    return registry


class TestSupplierLayeredImport(unittest.TestCase):
    def test_bare_cvss_vectors_remain_directly_scorable(self):
        vector_31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        self.assertEqual((9.8, 9.8, 9.8), CVSS3(vector_31).scores())

        vector_30 = vector_31.replace("CVSS:3.1", "CVSS:3.0")
        self.assertEqual(9.8, CVSS3(vector_30).scores()[0])

    def test_two_suppliers_never_overwrite_locked_fields_and_base_updates_count(self):
        registry = make_registry()
        result_a, result_b = import_supplier_batch([SUPPLIER_A, SUPPLIER_B], registry)

        self.assertEqual("acme-security", result_a.submission["supplier_id"])
        self.assertEqual("borealis-risk", result_b.submission["supplier_id"])
        self.assertEqual((9.8, 9.8, 9.8), result_a.scores)
        self.assertEqual(("Critical", "Critical", "Critical"), result_a.severities)
        self.assertEqual((7.3, 7.3, 8.1), result_b.scores)
        self.assertEqual(("High", "High", "High"), result_b.severities)

        self.assertEqual(LOCKED_ENVIRONMENT, registry.fields(SUBJECT_ID))
        snapshot = registry.snapshot()
        locked_subject = snapshot["subjects"][SUBJECT_ID]
        self.assertEqual("H", locked_subject["CR"]["value"])
        self.assertEqual("customer-security-lead", locked_subject["CR"]["signed_by"])

        clean_a = result_a.cvss.clean_vector()
        clean_b = result_b.cvss.clean_vector()
        self.assertIn("CR:H/IR:H/MAV:N/MS:U", clean_a)
        self.assertIn("CR:H/IR:H/MAV:N/MS:U", clean_b)
        for forbidden in (
            "CR:L",
            "CR:M",
            "IR:L",
            "IR:M",
            "MAV:P",
            "MAV:A",
            "MS:C",
        ):
            self.assertNotIn(forbidden, clean_a)
            self.assertNotIn(forbidden, clean_b)

        overrides_a = {item["metric"]: item for item in result_a.locked_overrides}
        overrides_b = {item["metric"]: item for item in result_b.locked_overrides}
        self.assertEqual({"CR", "IR", "MAV", "MS"}, set(overrides_a))
        self.assertEqual({"CR", "IR", "MAV", "MS"}, set(overrides_b))
        self.assertEqual("L", overrides_a["CR"]["supplier_claim"])
        self.assertEqual("M", overrides_b["CR"]["supplier_claim"])
        self.assertEqual("P", overrides_a["MAV"]["supplier_claim"])
        self.assertEqual("A", overrides_b["MAV"]["supplier_claim"])

        cr_a = result_a.resolution("CR")
        self.assertEqual("H", cr_a.effective_value)
        self.assertEqual(DISPOSITION_LOCKED_OVERRIDE, cr_a.disposition)
        self.assertEqual("customer-security-owner", cr_a.source)
        self.assertEqual("L", cr_a.requested_value)
        self.assertTrue(
            any(
                candidate["source"] == "supplier:acme-security"
                and candidate["value"] == "L"
                and candidate["adopted"] is False
                for candidate in cr_a.candidates
            )
        )
        self.assertTrue(any(candidate["adopted"] is True for candidate in cr_a.candidates))

        ar_a = result_a.resolution("AR")
        self.assertEqual("X", ar_a.effective_value)
        self.assertEqual(DISPOSITION_EXTERNAL_CLAIM_NOT_ADOPTED, ar_a.disposition)
        self.assertEqual(1.0, ar_a.kernel_weight)
        self.assertIn("Not Defined", ar_a.explanation)

        mac_a = result_a.resolution("MAC")
        self.assertEqual("L", mac_a.effective_value)
        self.assertEqual(DISPOSITION_EXTERNAL_CLAIM_INHERITED_BASE, mac_a.disposition)
        self.assertEqual(0.77, mac_a.kernel_weight)
        self.assertEqual("L", result_a.cvss.metrics["MAC"])

        mc_a = result_a.resolution("MC")
        self.assertEqual("H", mc_a.effective_value)
        self.assertEqual(DISPOSITION_EXTERNAL_CLAIM_INHERITED_BASE, mc_a.disposition)
        self.assertEqual(0.56, mc_a.kernel_weight)
        self.assertEqual("H", result_a.cvss.metrics["MC"])

        ar_b = result_b.resolution("AR")
        self.assertEqual("X", ar_b.effective_value)
        self.assertEqual(DISPOSITION_EXTERNAL_CLAIM_NOT_ADOPTED, ar_b.disposition)
        self.assertEqual(1.0, ar_b.kernel_weight)

        roles_a = [layer.role for layer in result_a.layers]
        self.assertIn("base", roles_a)
        self.assertIn("supplier_environment", roles_a)
        self.assertIn("local_environment", roles_a)
        supplier_env_layer = next(
            layer for layer in result_a.layers if layer.role == "supplier_environment"
        )
        self.assertEqual("signed_off", supplier_env_layer.signoff_status)
        self.assertEqual("L", supplier_env_layer.metrics["CR"])
        self.assertEqual("N", supplier_env_layer.metrics["MC"])
        local_layer = next(layer for layer in result_a.layers if layer.role == "local_environment")
        self.assertEqual("locked", local_layer.signoff_status)
        self.assertEqual(LOCKED_ENVIRONMENT, local_layer.metrics)

        serialized = json.dumps(result_a.as_dict(), ensure_ascii=False)
        self.assertIn(DISPOSITION_LOCKED_OVERRIDE, serialized)
        self.assertIn("external_environment_claim_recorded_only", serialized)
        reparsed = CVSS3(result_a.vector)
        self.assertEqual(result_a.scores, reparsed.scores())

        report = result_a.report()
        self.assertIn("CVSS 3.1 supplier score import report", report)
        self.assertIn("locked H from customer-security-owner", report)
        self.assertIn("[environment_requirement] effective=X", report)
        self.assertIn("No customer lock or adoption covers modified metric MAC", report)
        self.assertIn("CR:L", report)

    def test_registry_lock_is_immutable_to_imports_and_owner_can_replace(self):
        registry = LockedEnvironmentRegistry()
        registry.lock("asset-1", "CR", "H", signed_by="owner-one")
        with self.assertRaises(LockedFieldConflictError):
            registry.lock("asset-1", "CR", "L")
        self.assertEqual("H", registry.get("asset-1", "CR").value)

        replaced = registry.lock("asset-1", "CR", "L", signed_by="owner-two", replace=True)
        self.assertEqual("L", replaced.value)
        with self.assertRaises(LockedFieldConflictError):
            registry.lock("asset-1", "AV", "N")

    def test_plain_lock_mapping_and_snapshot_roundtrip_are_supported(self):
        result = import_supplier_score(SUPPLIER_A, LOCKED_ENVIRONMENT)
        self.assertEqual((9.8, 9.8, 9.8), result.scores)
        self.assertEqual(DISPOSITION_LOCKED_OVERRIDE, result.resolution("CR").disposition)

        registry = make_registry()
        with tempfile.TemporaryDirectory() as temporary_directory:
            lock_path = path.join(temporary_directory, "locks-snapshot.json")
            registry.save(lock_path)
            loaded = LockedEnvironmentRegistry.load(lock_path)
            self.assertEqual(LOCKED_ENVIRONMENT, loaded.fields(SUBJECT_ID))
            reloaded_result = import_supplier_score(SUPPLIER_B, loaded)
            self.assertEqual((7.3, 7.3, 8.1), reloaded_result.scores)

    def test_structured_layers_use_temporal_metrics_and_keep_environment_claims_external(self):
        record = {
            "record_id": "structured-001",
            "subject_id": "structured-asset",
            "supplier_id": "vendor-x",
            "signoff": {
                "status": "signed_off",
                "signed_by": "Vendor Signer",
                "received_at": "2026-12-08T09:00:00+08:00",
            },
            "base_metrics": {
                "attackVector": "N",
                "attackComplexity": "L",
                "privilegesRequired": "N",
                "userInteraction": "N",
                "scope": "U",
                "confidentialityImpact": "H",
                "integrityImpact": "H",
                "availabilityImpact": "H",
            },
            "temporal_metrics": {"E": "H", "RL": "O", "RC": "C"},
            "environment_metrics": {
                "CR": "L",
                "IR": "L",
                "AR": "L",
                "MC": "N",
                "MI": "N",
                "MA": "N",
            },
        }

        result = import_supplier_score(record)
        self.assertEqual("signed_off", result.submission["signoff_status"])
        self.assertEqual("Vendor Signer", result.submission["signed_by"])
        self.assertEqual((9.8, 9.4, 9.4), result.scores)
        self.assertIn("E:H/RL:O/RC:C", result.cvss.clean_vector())
        self.assertNotIn("CR:L", result.cvss.clean_vector())
        self.assertEqual("X", result.resolution("CR").effective_value)
        self.assertEqual("H", result.resolution("MC").effective_value)

        adopted = import_supplier_score(
            record,
            adopt_unlocked_environment=True,
            adoption_authority="security-lead",
        )
        self.assertEqual((9.8, 9.4, 0.0), adopted.scores)
        self.assertEqual(DISPOSITION_ADOPTED_ENVIRONMENT, adopted.resolution("CR").disposition)
        self.assertTrue(adopted.resolution("CR").candidates[0]["adopted"])

    def test_offline_json_cli_batch_and_repeated_import_share_locks(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            suppliers_path = path.join(temporary_directory, "suppliers.json")
            locks_path = path.join(temporary_directory, "locks.json")
            report_path = path.join(temporary_directory, "report.json")
            locks_payload = {
                "subject_id": SUBJECT_ID,
                "source": "customer-security-owner",
                "signed_by": "customer-security-lead",
                "locked_at": SIGN_OFF,
                "metrics": LOCKED_ENVIRONMENT,
            }
            with open(suppliers_path, "w", encoding="utf-8") as handle:
                json.dump({"batch_id": "weekly", "records": [SUPPLIER_A, SUPPLIER_B]}, handle)
            with open(locks_path, "w", encoding="utf-8") as handle:
                json.dump(locks_payload, handle)
            locks_before = Path(locks_path).read_text(encoding="utf-8")

            return_code = main(
                [
                    "import",
                    suppliers_path,
                    "--local-locks",
                    locks_path,
                    "--output",
                    report_path,
                ]
            )
            self.assertEqual(0, return_code)
            with open(report_path, encoding="utf-8") as handle:
                report = json.load(handle)
            self.assertEqual("completed", report["status"])
            self.assertEqual(2, report["imported"])
            self.assertEqual(0, report["failed"])
            self.assertEqual([9.8, 7.3], [item["scores"]["base"] for item in report["results"]])
            self.assertEqual(
                [9.8, 8.1],
                [item["scores"]["environmental"] for item in report["results"]],
            )
            self.assertEqual(locks_before, Path(locks_path).read_text(encoding="utf-8"))

            second_return = main(
                [
                    "import",
                    suppliers_path,
                    "--local-locks",
                    locks_path,
                    "--output",
                    path.join(temporary_directory, "report-2.json"),
                ]
            )
            self.assertEqual(0, second_return)
            self.assertEqual(locks_before, Path(locks_path).read_text(encoding="utf-8"))

            registry = LockedEnvironmentRegistry.load(locks_path)
            importer = OfflineSupplierImporter(registry)
            first_report = importer.import_file(suppliers_path)
            second_report = importer.import_file(suppliers_path)
            self.assertEqual(2, len(first_report.results))
            self.assertEqual(2, len(second_report.results))
            self.assertEqual(LOCKED_ENVIRONMENT, registry.fields(SUBJECT_ID))

    def test_csv_batch_reads_flat_metric_columns(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            csv_path = path.join(temporary_directory, "suppliers.csv")
            fieldnames = [
                "record_id",
                "subject_id",
                "supplier_id",
                "signoff_status",
                "AV",
                "AC",
                "PR",
                "UI",
                "S",
                "C",
                "I",
                "A",
                "CR",
                "IR",
                "MAV",
                "MS",
            ]
            with open(csv_path, "w", encoding="utf-8", newline="") as handle:
                writer = csv.DictWriter(handle, fieldnames=fieldnames)
                writer.writeheader()
                writer.writerow(
                    {
                        "record_id": "csv-a",
                        "subject_id": SUBJECT_ID,
                        "supplier_id": "csv-acme",
                        "signoff_status": "signed_off",
                        "AV": "N",
                        "AC": "L",
                        "PR": "N",
                        "UI": "N",
                        "S": "U",
                        "C": "H",
                        "I": "H",
                        "A": "H",
                        "CR": "L",
                        "IR": "L",
                        "MAV": "P",
                        "MS": "C",
                    }
                )
            records = read_supplier_records(csv_path)
            self.assertEqual(1, len(records))
            self.assertEqual("L", records[0]["metrics"]["CR"])
            self.assertEqual("P", records[0]["metrics"]["MAV"])

            registry = make_registry()
            report = OfflineSupplierImporter(registry).import_records(records)
            self.assertTrue(report.ok)
            result = report.results[0]
            self.assertEqual((9.8, 9.8, 9.8), result.scores)
            self.assertEqual("H", result.resolution("CR").effective_value)
            self.assertEqual(DISPOSITION_LOCKED_OVERRIDE, result.resolution("CR").disposition)

    def test_invalid_records_are_isolated_and_strict_mode_raises(self):
        registry = make_registry()
        importer = OfflineSupplierImporter(registry)
        invalid_unknown_metric = {
            "record_id": "invalid-unknown",
            "subject_id": SUBJECT_ID,
            "supplier_id": "bad-supplier",
            "vector": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/XX:H"),
        }
        report = importer.import_records([SUPPLIER_A, invalid_unknown_metric])
        self.assertEqual(1, len(report.results))
        self.assertEqual(1, len(report.failures))
        self.assertEqual("InvalidSupplierScoreError", report.failures[0].error_type)
        self.assertEqual(LOCKED_ENVIRONMENT, registry.fields(SUBJECT_ID))

        with self.assertRaises(InvalidSupplierScoreError):
            import_supplier_score(
                {
                    "supplier_id": "legacy",
                    "vector": "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                }
            )
        with self.assertRaises(InvalidSupplierScoreError):
            import_supplier_score({"supplier_id": "missing-base"})
        with self.assertRaises(InvalidSupplierScoreError):
            import_supplier_score(
                {
                    "supplier_id": "bad-value",
                    "vector": "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                }
            )
        with self.assertRaises(SupplierImportError):
            importer.import_records([invalid_unknown_metric], continue_on_error=False)


if __name__ == "__main__":
    unittest.main()
