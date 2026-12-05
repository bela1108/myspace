# Copyright Amethyst Reese
# Licensed under the MIT license

import asyncio
import json
import sqlite3
import unittest
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import IsolatedAsyncioTestCase

from aiosqlite.replay import (
    BaselineChangedError,
    EvidenceKind,
    EvidenceStatus,
    JsonlCaptureWriter,
    capture_source_read,
    compare_replays,
    main,
)

SCHEMA = {
    "database_id": "investigation-case",
    "tables": {
        "contacts": {
            "primary_key": ["id"],
            "columns": ["id", "status", "customer_name", "private_note"],
        }
    },
    "views": {
        "v_contacts": {
            "sql": (
                "SELECT id, customer_name, status, private_note "
                "FROM contacts ORDER BY id"
            ),
            "depends_on": ["contacts"],
            "columns": ["id", "customer_name", "status", "private_note"],
        }
    },
}

MIGRATIONS = {
    "migrations": [
        {
            "id": "m-rename-customer",
            "kind": "rename_column",
            "table": "contacts",
            "old_column": "customer_name",
            "new_column": "display_name",
            "view_dependencies": ["v_contacts"],
        },
        {
            "id": "m-revoke-private-note",
            "kind": "revoke_column_read",
            "table": "contacts",
            "column": "private_note",
            "before": "reader",
            "after": "denied",
            "view_dependencies": ["v_contacts"],
        },
    ]
}

BASELINE_ROWS = [
    {"id": 1, "status": "active", "customer_name": "Ada", "private_note": "secret-1"},
    {"id": 2, "status": "active", "customer_name": "Bob", "private_note": "secret-2"},
    {"id": 3, "status": "active", "customer_name": "Cleo", "private_note": "secret-3"},
    {"id": 4, "status": "active", "customer_name": "Dan", "private_note": "secret-4"},
]

CANDIDATE_ROWS = [
    {
        "id": 1,
        "status": "active",
        "display_name": "Ada",
        "private_note": "secret-1",
    },
    {
        "id": 2,
        "status": "inactive",
        "display_name": "Bob",
        "private_note": "secret-2",
    },
    {
        "id": 4,
        "status": "active",
        "display_name": "Dan",
        "private_note": None,
        "_access": {
            "private_note": {
                "status": "denied",
                "error": "SQLITE_AUTHORIZATION: controlled column denial",
            }
        },
    },
]


def write_capture(
    path: Path,
    *,
    read_id: str,
    transaction_id: str,
    rows: list[dict],
    select_columns: list[str],
    table: str = "contacts",
) -> None:
    header = {
        "type": "read_header",
        "read_id": read_id,
        "label": read_id,
        "captured_at": "2026-12-06T00:00:00+08:00",
        "database": {"path": "investigation.db", "database_id": "investigation-case"},
        "transaction": {
            "id": transaction_id,
            "mode": "READ ONLY",
            "schema_version": 1 if read_id == "read-before" else 2,
        },
        "query": {
            "sql": (f"SELECT {', '.join(select_columns)} FROM {table} ORDER BY id"),
            "parameters": [],
            "row_key": ["id"],
            "object": table,
        },
    }
    with JsonlCaptureWriter(path, header) as writer:
        for row in rows:
            access = row.get("_access", {})
            values = {
                key: value for key, value in row.items() if not key.startswith("_")
            }
            writer.write_row([row["id"]], values, access)


def write_case_files(root: Path) -> tuple[Path, Path, Path, Path]:
    baseline = root / "read-before.jsonl"
    candidate = root / "read-after.jsonl"
    schema_path = root / "schema.json"
    migrations_path = root / "migrations.json"
    write_capture(
        baseline,
        read_id="read-before",
        transaction_id="txn-source-before",
        rows=BASELINE_ROWS,
        select_columns=["id", "status", "customer_name", "private_note"],
    )
    write_capture(
        candidate,
        read_id="read-after",
        transaction_id="txn-migrated-after",
        rows=CANDIDATE_ROWS,
        select_columns=["id", "status", "display_name", "private_note"],
    )
    schema_path.write_text(json.dumps(SCHEMA, ensure_ascii=False), encoding="utf-8")
    migrations_path.write_text(
        json.dumps(MIGRATIONS, ensure_ascii=False), encoding="utf-8"
    )
    return baseline, candidate, schema_path, migrations_path


def read_jsonl(path: Path) -> list[dict]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


class ReplayCompareTests(IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.temporary_directory = TemporaryDirectory()
        self.addCleanup(self.temporary_directory.cleanup)
        self.root = Path(self.temporary_directory.name)
        self.baseline, self.candidate, self.schema, self.migrations = write_case_files(
            self.root
        )

    async def test_required_evidence_categories_and_difference_count(self) -> None:
        report = await compare_replays(
            self.baseline,
            self.candidate,
            schema=self.schema,
            migrations=self.migrations,
        )

        self.assertEqual(report.status, "completed")
        self.assertEqual(report.difference_count, 2)
        self.assertEqual(report.pending_count, 1)

        by_kind: dict[str, list] = {}
        for evidence in report.evidence:
            by_kind.setdefault(evidence.kind.value, []).append(evidence)

        same_name = by_kind[EvidenceKind.SAME_NAME_CHANGED.value]
        self.assertEqual(len(same_name), 1)
        self.assertEqual(same_name[0].table, "contacts")
        self.assertEqual(same_name[0].column, "status")
        self.assertEqual(same_name[0].row_key, {"id": 2})
        self.assertEqual(same_name[0].baseline_value, "active")
        self.assertEqual(same_name[0].candidate_value, "inactive")
        self.assertEqual(same_name[0].transaction_id, "txn-source-before")
        self.assertTrue(same_name[0].counted)
        self.assertEqual(
            same_name[0].details["candidate_transaction_id"], "txn-migrated-after"
        )

        deleted = by_kind[EvidenceKind.ROW_DELETED.value]
        self.assertEqual(len(deleted), 1)
        self.assertEqual(deleted[0].row_key, {"id": 3})
        self.assertTrue(deleted[0].counted)
        self.assertEqual(deleted[0].transaction_id, "txn-source-before")

        denied = by_kind[EvidenceKind.PERMISSION_DENIED.value]
        self.assertEqual(len(denied), 1)
        self.assertEqual(denied[0].column, "private_note")
        self.assertEqual(denied[0].row_key, {"id": 4})
        self.assertEqual(denied[0].status, EvidenceStatus.PENDING)
        self.assertFalse(denied[0].counted)
        self.assertEqual(denied[0].migration_id, "m-revoke-private-note")
        self.assertEqual(denied[0].view, "v_contacts")
        self.assertIn("authorization", denied[0].error.lower())

        renamed = by_kind[EvidenceKind.RENAME_MAPPED.value]
        self.assertEqual([item.row_key["id"] for item in renamed], [1, 2, 4])
        self.assertTrue(all(not item.counted for item in renamed))
        self.assertTrue(
            all(item.migration_id == "m-rename-customer" for item in renamed)
        )
        self.assertTrue(all(item.view == "v_contacts" for item in renamed))
        self.assertEqual(renamed[0].baseline_value, "Ada")
        self.assertEqual(renamed[0].candidate_value, "Ada")

        self.assertNotIn(EvidenceKind.COLUMN_MAPPING_UNRESOLVED.value, by_kind)
        self.assertEqual(
            {item["kind"] for item in report.excluded_items},
            {EvidenceKind.PERMISSION_DENIED.value},
        )
        self.assertTrue(all(item.evidence_id for item in report.evidence))

        correlations = report.correlations
        self.assertEqual(
            correlations["baseline_read"]["transaction"]["id"], "txn-source-before"
        )
        self.assertEqual(
            correlations["candidate_read"]["transaction"]["id"], "txn-migrated-after"
        )
        self.assertEqual(correlations["rename_links"][0]["old_column"], "customer_name")
        self.assertEqual(correlations["rename_links"][0]["new_column"], "display_name")
        self.assertEqual(correlations["rename_links"][0]["views"], ["v_contacts"])
        self.assertEqual(
            correlations["view_dependencies"][0]["depends_on_tables"],
            ["contacts"],
        )

    async def test_checkpoint_resume_avoids_duplicate_evidence(self) -> None:
        state = self.root / "comparison.state.json"
        evidence = self.root / "comparison.state.evidence.jsonl"
        report_path = self.root / "comparison.state.report.json"

        first = await compare_replays(
            self.baseline,
            self.candidate,
            schema=self.schema,
            migrations=self.migrations,
            checkpoint_path=state,
            max_keys=2,
        )
        self.assertEqual(first.status, "paused")
        first_checkpoint = json.loads(state.read_text(encoding="utf-8"))
        self.assertEqual(first_checkpoint["status"], "paused")
        self.assertEqual(first_checkpoint["keys_processed"], 2)
        self.assertTrue(evidence.exists())

        second = await compare_replays(
            self.baseline,
            self.candidate,
            schema=self.schema,
            migrations=self.migrations,
            checkpoint_path=state,
        )
        self.assertEqual(second.status, "completed")
        self.assertEqual(second.difference_count, 2)
        self.assertEqual(second.pending_count, 1)

        checkpoint = json.loads(state.read_text(encoding="utf-8"))
        self.assertEqual(checkpoint["status"], "completed")
        self.assertEqual(checkpoint["keys_processed"], 4)

        events = read_jsonl(evidence)
        counts = Counter(event["kind"] for event in events)
        self.assertEqual(counts[EvidenceKind.SAME_NAME_CHANGED.value], 1)
        self.assertEqual(counts[EvidenceKind.ROW_DELETED.value], 1)
        self.assertEqual(counts[EvidenceKind.PERMISSION_DENIED.value], 1)
        self.assertEqual(counts[EvidenceKind.RENAME_MAPPED.value], 3)
        self.assertEqual(counts[EvidenceKind.CHECKPOINT_RESUMED.value], 1)

        saved_report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertEqual(saved_report["difference_count"], 2)
        self.assertEqual(saved_report["pending_count"], 1)

        third = await compare_replays(
            self.baseline,
            self.candidate,
            schema=self.schema,
            migrations=self.migrations,
            checkpoint_path=state,
        )
        self.assertEqual(third.status, "completed")
        self.assertEqual(third.counts[EvidenceKind.CHECKPOINT_RESUMED.value], 1)

    async def test_resume_detects_changed_baseline(self) -> None:
        state = self.root / "drift.state.json"
        await compare_replays(
            self.baseline,
            self.candidate,
            schema=self.schema,
            migrations=self.migrations,
            checkpoint_path=state,
            max_keys=1,
        )

        lines = self.baseline.read_text(encoding="utf-8").splitlines()
        header = json.loads(lines[0])
        header["transaction"]["id"] = "txn-source-changed-during-resume"
        lines[0] = json.dumps(header, ensure_ascii=False)
        self.baseline.write_text("\n".join(lines) + "\n", encoding="utf-8")

        with self.assertRaises(BaselineChangedError):
            await compare_replays(
                self.baseline,
                self.candidate,
                schema=self.schema,
                migrations=self.migrations,
                checkpoint_path=state,
            )

        checkpoint = json.loads(state.read_text(encoding="utf-8"))
        self.assertEqual(checkpoint["status"], "baseline_drift")

    async def test_drift_policy_can_record_instead_of_raise(self) -> None:
        state = self.root / "drift-record.state.json"
        await compare_replays(
            self.baseline,
            self.candidate,
            schema=self.schema,
            migrations=self.migrations,
            checkpoint_path=state,
            max_keys=1,
        )
        lines = self.candidate.read_text(encoding="utf-8").splitlines()
        header = json.loads(lines[0])
        header["read_id"] = "read-after-replaced"
        lines[0] = json.dumps(header, ensure_ascii=False)
        self.candidate.write_text("\n".join(lines) + "\n", encoding="utf-8")

        report = await compare_replays(
            self.baseline,
            self.candidate,
            schema=self.schema,
            migrations=self.migrations,
            checkpoint_path=state,
            drift_policy="record",
        )
        self.assertEqual(report.status, "baseline_drift")
        self.assertIn(EvidenceKind.BASELINE_DRIFT.value, report.counts)
        self.assertTrue(
            any(
                evidence.kind == EvidenceKind.BASELINE_DRIFT
                for evidence in report.evidence
            )
        )

    async def test_cli_compare_writes_report(self) -> None:
        report_path = self.root / "cli-report.json"
        argv = [
            "compare",
            "--baseline",
            str(self.baseline),
            "--candidate",
            str(self.candidate),
            "--schema",
            str(self.schema),
            "--migrations",
            str(self.migrations),
            "--report",
            str(report_path),
        ]
        exit_code = await asyncio.to_thread(main, argv)
        self.assertEqual(exit_code, 0)
        report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertEqual(report["status"], "completed")
        self.assertEqual(report["difference_count"], 2)
        self.assertEqual(report["pending_count"], 1)

    async def test_live_aiosqlite_capture_migration_and_permission(self) -> None:
        database = self.root / "live-investigation.db"

        def create_source() -> None:
            connection = sqlite3.connect(database)
            try:
                connection.execute(
                    "CREATE TABLE contacts ("
                    "id INTEGER PRIMARY KEY, customer_name TEXT, private_note TEXT)"
                )
                connection.executemany(
                    "INSERT INTO contacts VALUES (?, ?, ?)",
                    [(1, "Ada", "secret-1"), (2, "Bob", "secret-2")],
                )
                connection.execute(
                    "CREATE VIEW v_contacts AS "
                    "SELECT id, customer_name, private_note FROM contacts ORDER BY id"
                )
                connection.commit()
            finally:
                connection.close()

        create_source()
        before = self.root / "live-before.jsonl"
        before_summary = await capture_source_read(
            database,
            "SELECT id, customer_name, private_note FROM contacts ORDER BY id",
            before,
            label="before",
            read_id="live-before",
            transaction_id="txn-live-before",
            row_key=["id"],
        )
        self.assertEqual(before_summary["row_count"], 2)

        connection = sqlite3.connect(database)
        try:
            connection.execute(
                "ALTER TABLE contacts RENAME COLUMN customer_name TO display_name"
            )
            connection.execute("DROP VIEW v_contacts")
            connection.execute(
                "CREATE VIEW v_contacts AS "
                "SELECT id, display_name, private_note FROM contacts ORDER BY id"
            )
            connection.commit()
        finally:
            connection.close()

        after = self.root / "live-after.jsonl"
        after_summary = await capture_source_read(
            database,
            "SELECT id, display_name, private_note FROM contacts ORDER BY id",
            after,
            label="after",
            read_id="live-after",
            transaction_id="txn-live-after",
            row_key=["id"],
            denied_columns=["contacts.private_note"],
            permission_mode="ignore",
        )
        self.assertEqual(after_summary["row_count"], 2)
        self.assertTrue(
            any(
                event["column"] == "private_note"
                for event in after_summary["authorizer_events"]
            )
        )

        after_rows = [
            event for event in read_jsonl(after) if event.get("type") == "row"
        ]
        self.assertEqual(len(after_rows), 2)
        self.assertTrue(
            all(
                row["access"]["private_note"]["status"] == "denied"
                for row in after_rows
            )
        )

        live_schema = {
            "tables": {
                "contacts": {
                    "primary_key": ["id"],
                    "columns": ["id", "display_name", "private_note"],
                }
            },
            "views": {
                "v_contacts": {
                    "sql": (
                        "SELECT id, display_name, private_note FROM contacts ORDER BY id"
                    ),
                    "depends_on": ["contacts"],
                }
            },
        }
        live_migrations = {
            "migrations": [
                {
                    "id": "live-rename",
                    "kind": "rename_column",
                    "table": "contacts",
                    "old_column": "customer_name",
                    "new_column": "display_name",
                    "view_dependencies": ["v_contacts"],
                },
                {
                    "id": "live-permission",
                    "kind": "revoke_column_read",
                    "table": "contacts",
                    "column": "private_note",
                    "before": "read",
                    "after": "denied",
                },
            ]
        }
        report = await compare_replays(
            before,
            after,
            schema=live_schema,
            migrations=live_migrations,
        )
        self.assertEqual(report.status, "completed")
        self.assertEqual(report.difference_count, 0)
        self.assertEqual(report.pending_count, 2)
        kinds = Counter(evidence.kind for evidence in report.evidence)
        self.assertEqual(kinds[EvidenceKind.RENAME_MAPPED], 2)
        self.assertEqual(kinds[EvidenceKind.PERMISSION_DENIED], 2)
        self.assertEqual(kinds[EvidenceKind.SAME_NAME_CHANGED], 0)


if __name__ == "__main__":
    unittest.main()
