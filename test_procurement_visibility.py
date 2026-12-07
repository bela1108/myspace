"""Tests for the procurement review visibility-domain query construction.

The fixture mirrors the task brief exactly: two departments and three
temporary tables (public projects, contacts including hidden ones, and a
project-contact junction carrying duplicate connection rows).
"""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

from peewee import fn

import procurement_visibility as pv

ROOT = Path(__file__).resolve().parent
HIDDEN_CONTACT_NAMES = ("钱联络", "孙商务", "周合规", "吴外部", "郑隐秘", "王保密")
HIDDEN_SECRETS = (
    "13900000005",
    "13900000006",
    "13900000007",
    "13900000008",
    "13900000009",
    "13900000010",
    "c5@example.test",
    "c9@example.test",
)

EXPECTED_REVIEW_CODES = ["P1", "P2", "P3", "P5", "P6"]
EXPECTED_SORT_ORDER = ["P1", "P2", "P3", "P5", "P6"]
EXPECTED_VISIBLE_COUNT_ORDER = ["P1", "P3", "P2", "P5", "P6"]


class StandardWorldTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.schema = pv.install_temp_schema()
        self.fixture = pv.seed_fixture(self.schema)
        self.reviewer_a = pv.Reviewer(
            department_code=pv.DEPARTMENT_REVIEW,
            reviewer_id="R-001",
            display_name="采购复核员",
        )
        self.reviewer_b = pv.Reviewer(
            department_code=pv.DEPARTMENT_OTHER,
            reviewer_id="R-002",
            display_name="供应商联络复核",
        )
        self.svc_a = pv.ProjectReportService(self.schema, self.reviewer_a)
        self.svc_b = pv.ProjectReportService(self.schema, self.reviewer_b)

    def tearDown(self) -> None:
        self.schema.db.close()

    def codes(self, entries) -> list[str]:
        return [entry.code for entry in entries]

    def test_three_tables_are_created_as_temporary_tables(self) -> None:
        temp_rows = self.schema.db.execute_sql(
            "SELECT name, sql FROM sqlite_temp_master "
            "WHERE type = 'table' ORDER BY name"
        ).fetchall()
        names = [row[0] for row in temp_rows]
        self.assertEqual(
            names,
            [
                pv.TABLE_CONTACT,
                pv.TABLE_PROJECT,
                pv.TABLE_PROJECT_CONTACT,
            ],
        )
        main_tables = self.schema.db.execute_sql(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        ).fetchall()
        self.assertEqual(main_tables, [])
        self.assertTrue(self.schema.Project._meta.temporary)
        self.assertTrue(self.schema.Contact._meta.temporary)
        self.assertTrue(self.schema.ProjectContact._meta.temporary)
        create_db = pv.SqliteDatabase(":memory:")
        fresh = pv.install_temp_schema(create_db, create=False)
        recorded_sql: list[str] = []
        create_db.query_hooks.append(lambda event: recorded_sql.append(event.sql))
        create_db.create_tables(
            [fresh.Project, fresh.Contact, fresh.ProjectContact], safe=True
        )
        create_ddl = [
            sql.upper()
            for sql in recorded_sql
            if "CREATE TEMPORARY TABLE" in sql
            or "CREATE TEMP TABLE" in sql
        ]
        self.assertEqual(len(create_ddl), 3, msg=recorded_sql)
        create_db.close()

    def test_fixture_covers_two_departments_and_duplicate_connections(self) -> None:
        self.assertEqual(self.schema.Project.select().count(), 6)
        self.assertEqual(self.schema.Contact.select().count(), 8)
        self.assertEqual(self.schema.ProjectContact.select().count(), 25)
        self.assertEqual(self.fixture.raw_link_rows, 25)
        self.assertEqual(self.fixture.distinct_link_pairs, 13)
        departments = {
            row.department_code
            for row in self.schema.Contact.select(self.schema.Contact.department_code).distinct()
        }
        self.assertEqual(
            departments, {pv.DEPARTMENT_REVIEW, pv.DEPARTMENT_OTHER}
        )
        duplicate_pair = (
            self.schema.ProjectContact.select(
                self.schema.ProjectContact.project_id,
                self.schema.ProjectContact.contact_id,
                fn.COUNT(self.schema.ProjectContact.id).alias("n"),
            )
            .group_by(
                self.schema.ProjectContact.project_id,
                self.schema.ProjectContact.contact_id,
            )
            .having(fn.COUNT(self.schema.ProjectContact.id) > 1)
            .order_by(fn.COUNT(self.schema.ProjectContact.id).desc())
        )
        duplicated = [row.n for row in duplicate_pair]
        self.assertIn(5, duplicated)
        self.assertGreaterEqual(len(duplicated), 5)

    def test_visible_domain_excludes_hidden_only_project(self) -> None:
        reports = self.svc_a.export_reports()
        self.assertEqual(self.codes(reports), EXPECTED_REVIEW_CODES)
        self.assertEqual(self.svc_a.count_projects(), 5)
        p4 = self.schema.Project.get(
            self.schema.Project.code == "P4"
        )
        self.assertEqual(
            p4.id,
            self.fixture.project_ids["P4"],
        )
        self.assertNotIn(p4.id, {entry.project_id for entry in reports})

    def test_report_contains_only_own_department_minimal_contacts(self) -> None:
        report = self.svc_a.fetch_page(1, 10)
        all_contact_ids: list[int] = []
        for entry in report.items:
            for contact in entry.contacts:
                self.assertEqual(contact.department_code, pv.DEPARTMENT_REVIEW)
                self.assertIsNone(getattr(contact, "phone", None))
                self.assertIsNone(getattr(contact, "email", None))
                all_contact_ids.append(contact.contact_id)
        self.assertEqual(sorted(set(all_contact_ids)), [1, 2, 3, 4])
        blob = json.dumps(
            report.to_report_dict(self.reviewer_a, self.svc_a.ordering),
            ensure_ascii=False,
        )
        for secret in HIDDEN_CONTACT_NAMES + HIDDEN_SECRETS:
            self.assertNotIn(secret, blob)
        for forbidden_key in ("phone", "email"):
            self.assertNotIn(forbidden_key, blob)

    def test_pagination_total_counts_visible_projects_only(self) -> None:
        page_size = 2
        collected: list[str] = []
        totals: list[int] = []
        pages = []
        for page_no in range(1, 5):
            result = self.svc_a.fetch_page(page_no, page_size)
            pages.append(result)
            totals.append(result.total)
            collected.extend(self.codes(result.items))
            if not result.items:
                break
        self.assertEqual(totals[:3], [5, 5, 5])
        self.assertEqual(collected, EXPECTED_SORT_ORDER)
        self.assertEqual([len(page.items) for page in pages[:3]], [2, 2, 1])
        self.assertEqual(pages[0].total_pages, 3)
        self.assertTrue(pages[0].has_next)
        self.assertTrue(pages[1].has_next)
        self.assertFalse(pages[2].has_next)
        self.assertFalse(pages[3].items)
        self.assertNotEqual(
            self.svc_a.count_projects(), self.schema.ProjectContact.select().count()
        )

    def test_duplicate_connections_do_not_fan_out_rows_or_counts(self) -> None:
        page_rows = list(self.svc_a.build_page_query(1, 10).dicts())
        self.assertEqual(len(page_rows), 5)
        by_code = {row["code"]: row for row in page_rows}
        p2 = self.svc_a.fetch_page(1, 10)
        p2_entry = next(entry for entry in p2.items if entry.code == "P2")
        self.assertEqual(p2_entry.visible_contact_count, 1)
        self.assertEqual(len(p2_entry.contacts), 1)
        self.assertEqual(
            p2_entry.contacts[0].contact_id,
            self.fixture.contact_ids["C3"],
        )
        p1_entry = next(entry for entry in p2.items if entry.code == "P1")
        self.assertEqual(p1_entry.visible_contact_count, 2)
        self.assertEqual(
            sorted(contact.contact_id for contact in p1_entry.contacts),
            sorted([self.fixture.contact_ids["C1"], self.fixture.contact_ids["C2"]]),
        )
        related_p1 = list(
            self.svc_a.build_related_query([self.fixture.project_ids["P1"]]).dicts()
        )
        self.assertEqual(len(related_p1), 2)
        self.assertEqual(
            {row["contact_id"] for row in related_p1},
            {self.fixture.contact_ids["C1"], self.fixture.contact_ids["C2"]},
        )
        self.assertEqual(by_code["P2"]["visible_contact_count"], 1)

    def test_default_ordering_follows_visible_domain_main_keys(self) -> None:
        codes = self.codes(self.svc_a.export_reports())
        self.assertEqual(codes, EXPECTED_SORT_ORDER)

    def test_visible_contact_ordering_is_immune_to_hidden_and_duplicates(self) -> None:
        svc_by_contacts = pv.ProjectReportService(
            self.schema, self.reviewer_a, ordering=pv.ORDER_VISIBLE_CONTACTS
        )
        ordered = self.codes(svc_by_contacts.export_reports())
        self.assertEqual(ordered, EXPECTED_VISIBLE_COUNT_ORDER)
        counts = {
            entry.code: entry.visible_contact_count
            for entry in svc_by_contacts.export_reports()
        }
        self.assertEqual(
            [counts[code] for code in ordered], [2, 2, 1, 1, 1]
        )

        project = self.schema.Project
        contact = self.schema.Contact
        link = self.schema.ProjectContact
        naive = (
            project.select(
                project.code.alias("code"),
                fn.COUNT(link.id).alias("raw_rows"),
            )
            .join(link, on=(link.project_id == project.id))
            .join(contact, on=(contact.id == link.contact_id))
            .group_by(project.id)
            .order_by(fn.COUNT(link.id).desc(), project.id.asc())
        )
        naive_order = [row["code"] for row in naive.dicts()]
        self.assertEqual(
            naive_order, ["P1", "P2", "P3", "P4", "P6", "P5"]
        )
        self.assertNotEqual(naive_order, ordered)
        self.assertIn("P4", naive_order)
        self.assertLess(naive_order.index("P2"), naive_order.index("P3"))
        self.assertLess(ordered.index("P3"), ordered.index("P2"))

    def test_query_plan_is_inspectable_and_shares_domain(self) -> None:
        plan = self.svc_a.build_plan(page=1, page_size=3)
        self.assertEqual(
            [statement.name for statement in plan.statements],
            ["page", "count", "visible_pairs"],
        )
        by_name = {statement.name: statement for statement in plan.statements}
        page_stmt = by_name["page"]
        count_stmt = by_name["count"]
        pairs_stmt = by_name["visible_pairs"]
        rendered_page = page_stmt.rendered_sql()
        self.assertIn("LIMIT 3", rendered_page)
        self.assertIn("OFFSET 0", rendered_page)
        self.assertIn(3, page_stmt.params)
        self.assertIn(0, page_stmt.params)
        self.assertIn("visible_projects", page_stmt.sql)
        self.assertIn("visible_counts", page_stmt.sql)
        self.assertIn('COUNT(DISTINCT(', count_stmt.sql)
        self.assertIn("visible_projects", count_stmt.sql)
        self.assertIn("SELECT DISTINCT", pairs_stmt.sql)
        for statement in plan.statements:
            self.assertIn(pv.DEPARTMENT_REVIEW, statement.params)
            rendered = statement.rendered_sql()
            self.assertIn(pv.DEPARTMENT_REVIEW, rendered)
        self.assertEqual(count_stmt.params, (pv.DEPARTMENT_REVIEW,))
        self.assertEqual(pairs_stmt.params, (pv.DEPARTMENT_REVIEW,))
        json.dumps(plan.as_dict(), ensure_ascii=False)
        rendered_plan = plan.rendered()
        self.assertIn("-- page", rendered_plan)
        self.assertIn("-- count", rendered_plan)

    def test_batch_export_uses_same_construction_and_minimal_rows(self) -> None:
        reports = self.svc_a.export_reports(batch_size=2)
        self.assertEqual(len(reports), 5)
        self.assertEqual(self.codes(reports), EXPECTED_SORT_ORDER)
        one_by_one = list(self.svc_a.iter_export(batch_size=1))
        self.assertEqual(
            sorted(entry.project_id for entry in one_by_one),
            sorted(entry.project_id for entry in reports),
        )
        rows = self.svc_a.export_rows(batch_size=2)
        self.assertEqual(len(rows), 5)
        expected_keys = {
            "project_id",
            "project_code",
            "project_name",
            "sort_no",
            "visible_contact_count",
            "contact_ids",
            "contact_names",
            "contact_departments",
            "contact_roles",
        }
        for row in rows:
            self.assertEqual(set(row.keys()), expected_keys)
            self.assertNotIn("phone", row)
            self.assertNotIn("email", row)
        p2_row = next(row for row in rows if row["project_code"] == "P2")
        self.assertEqual(p2_row["contact_ids"], str(self.fixture.contact_ids["C3"]))
        self.assertEqual(p2_row["contact_names"], "张审计")

    def test_legacy_interface_keeps_contract_and_parity(self) -> None:
        legacy = pv.legacy_project_page(
            self.schema, pv.DEPARTMENT_REVIEW, page=1, page_size=3
        )
        self.assertEqual(
            set(legacy.keys()),
            {"api_version", "page", "page_size", "total", "items"},
        )
        self.assertEqual(legacy["api_version"], pv.LEGACY_API_VERSION)
        self.assertEqual(legacy["total"], 5)
        self.assertEqual(legacy["page"], 1)
        self.assertEqual(legacy["page_size"], 3)
        self.assertEqual(
            [item["project_code"] for item in legacy["items"]],
            ["P1", "P2", "P3"],
        )
        for item in legacy["items"]:
            self.assertEqual(
                set(item.keys()),
                {"project_id", "project_code", "project_name", "contacts"},
            )
            for contact in item["contacts"]:
                self.assertEqual(set(contact.keys()), {"contact_id", "contact_name"})
        current = self.svc_a.fetch_page(1, 3)
        self.assertEqual(
            [(item["project_code"], [c["contact_id"] for c in item["contacts"]])
             for item in legacy["items"]],
            [(entry.code, [c.contact_id for c in entry.contacts])
             for entry in current.items],
        )
        alias_result = pv.list_projects_legacy(
            self.schema, pv.DEPARTMENT_REVIEW, 1, 3
        )
        self.assertEqual(alias_result, legacy)
        beyond = pv.legacy_project_page(
            self.schema, pv.DEPARTMENT_REVIEW, page=9, page_size=3
        )
        self.assertEqual(beyond["items"], [])
        self.assertEqual(beyond["total"], 5)

    def test_other_department_view_is_scoped_to_its_own_contacts(self) -> None:
        legacy_b = pv.legacy_project_page(
            self.schema, pv.DEPARTMENT_OTHER, page=1, page_size=10
        )
        self.assertEqual(legacy_b["total"], 6)
        self.assertEqual(
            [item["project_code"] for item in legacy_b["items"]],
            ["P1", "P2", "P3", "P4", "P5", "P6"],
        )
        p4 = next(item for item in legacy_b["items"] if item["project_code"] == "P4")
        self.assertEqual(
            p4["contacts"],
            [{"contact_id": self.fixture.contact_ids["C8"], "contact_name": "吴外部"}],
        )
        for entry in self.svc_b.export_reports():
            for contact in entry.contacts:
                self.assertEqual(contact.department_code, pv.DEPARTMENT_OTHER)

    def test_contact_detail_enforces_department_boundary(self) -> None:
        own = pv.get_contact_detail(
            self.schema, self.reviewer_a, self.fixture.contact_ids["C1"]
        )
        self.assertEqual(own.department_code, pv.DEPARTMENT_REVIEW)
        self.assertEqual(own.phone, "13800000001")
        with self.assertRaises(pv.ContactAccessError):
            pv.get_contact_detail(
                self.schema, self.reviewer_a, self.fixture.contact_ids["C5"]
            )
        with self.assertRaises(PermissionError):
            pv.get_contact_detail(
                self.schema, self.reviewer_a, self.fixture.contact_ids["C6"]
            )
        with self.assertRaises(self.schema.Contact.DoesNotExist):
            pv.get_contact_detail(self.schema, self.reviewer_a, 99999)

    def test_internal_audit_reports_real_hidden_counts_separately(self) -> None:
        audit = {row["department_code"]: row for row in pv.internal_department_audit(self.schema)}
        self.assertEqual(
            audit[pv.DEPARTMENT_REVIEW],
            {
                "department_code": pv.DEPARTMENT_REVIEW,
                "contact_count": 4,
                "linked_project_count": 5,
                "raw_link_rows": 12,
            },
        )
        self.assertEqual(
            audit[pv.DEPARTMENT_OTHER],
            {
                "department_code": pv.DEPARTMENT_OTHER,
                "contact_count": 4,
                "linked_project_count": 6,
                "raw_link_rows": 13,
            },
        )
        directory = pv.internal_contact_directory(self.schema)
        self.assertEqual(len(directory), 8)
        self.assertTrue(any(row["phone"] == "13900000005" for row in directory))

    def test_invalid_ordering_rejected(self) -> None:
        with self.assertRaises(ValueError):
            pv.ProjectReportService(self.schema, self.reviewer_a, ordering="by_secret")


class HiddenIncrementInvarianceTestCase(unittest.TestCase):
    def test_adding_hidden_contacts_links_and_projects_changes_nothing_external(self) -> None:
        base_schema = pv.install_temp_schema()
        base_fixture = pv.seed_fixture(base_schema)
        augmented_schema = pv.install_temp_schema()
        augmented_fixture = pv.seed_augmented_hidden(augmented_schema)
        reviewer = pv.Reviewer(department_code=pv.DEPARTMENT_REVIEW)
        base_svc = pv.ProjectReportService(base_schema, reviewer)
        aug_svc = pv.ProjectReportService(augmented_schema, reviewer)

        def signature(service, batch_size: int):
            return [
                (
                    entry.code,
                    entry.visible_contact_count,
                    tuple(contact.contact_id for contact in entry.contacts),
                    tuple(contact.name for contact in entry.contacts),
                )
                for entry in service.export_reports(batch_size=batch_size)
            ]

        for batch_size in (1, 2, 3, 5, 10):
            self.assertEqual(
                signature(base_svc, batch_size),
                signature(aug_svc, batch_size),
            )
        self.assertEqual(base_svc.count_projects(), 5)
        self.assertEqual(aug_svc.count_projects(), 5)

        for page_no in range(1, 4):
            base_page = base_svc.fetch_page(page_no, 2).to_report_dict(
                reviewer, pv.ORDER_SORT
            )
            aug_page = aug_svc.fetch_page(page_no, 2).to_report_dict(
                reviewer, pv.ORDER_SORT
            )
            self.assertEqual(base_page["total_projects"], aug_page["total_projects"])
            self.assertEqual(
                [p["code"] for p in base_page["projects"]],
                [p["code"] for p in aug_page["projects"]],
            )
            self.assertEqual(base_page["projects"], aug_page["projects"])

        base_audit = {
            row["department_code"]: row
            for row in pv.internal_department_audit(base_schema)
        }
        aug_audit = {
            row["department_code"]: row
            for row in pv.internal_department_audit(augmented_schema)
        }
        self.assertEqual(base_audit[pv.DEPARTMENT_OTHER]["contact_count"], 4)
        self.assertEqual(base_audit[pv.DEPARTMENT_OTHER]["raw_link_rows"], 13)
        self.assertEqual(aug_audit[pv.DEPARTMENT_OTHER]["contact_count"], 6)
        self.assertEqual(aug_audit[pv.DEPARTMENT_OTHER]["raw_link_rows"], 28)
        self.assertEqual(augmented_fixture.raw_link_rows, 40)

        external_blob = json.dumps(
            aug_svc.fetch_page(1, 10).to_report_dict(reviewer, pv.ORDER_SORT),
            ensure_ascii=False,
        )
        for secret in HIDDEN_CONTACT_NAMES + HIDDEN_SECRETS + ("P7",):
            self.assertNotIn(secret, external_blob)

        base_schema.db.close()
        augmented_schema.db.close()


class DemoScriptTestCase(unittest.TestCase):
    def test_demo_script_runs_and_self_checks(self) -> None:
        result = subprocess.run(
            [sys.executable, str(ROOT / "demo_procurement_visibility.py")],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=60,
            check=False,
        )
        self.assertEqual(result.returncode, 0, msg=result.stderr)
        self.assertIn("DEMO OK", result.stdout)
        self.assertIn("visible_projects", result.stdout)
        self.assertIn("legacy", result.stdout.lower())


if __name__ == "__main__":
    unittest.main(verbosity=2)
