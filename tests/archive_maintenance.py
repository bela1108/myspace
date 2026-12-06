import os
import tempfile
import unittest

import peewee as pw

from archive_maintenance import (
    DEFAULT_QUALIFICATION,
    PendingArchive,
    ArchiveWriteGuard,
    MigrationContext,
    MigrationGrant,
    ProtectedFingerprintWriteError,
    apply_legacy_column_updates,
    assess_query,
    build_conflict_import_query,
    correct_batch_status,
    bulk_correct_records,
    execute_guarded,
    import_archives,
    assert_query_allowed,
    migration_context,
    run_demo,
)


class ArchiveMaintenanceTest(unittest.TestCase):
    def setUp(self):
        self.temp_directory = tempfile.TemporaryDirectory(
            prefix="archive-tests-",
            dir=os.environ.get("TMPDIR"),
        )
        self.database_path = os.path.join(
            self.temp_directory.name,
            "pending_archive.sqlite",
        )
        self.db = pw.SqliteDatabase(self.database_path)
        PendingArchive.bind(self.db)
        PendingArchive.create_table()
        self.addCleanup(self._cleanup_database)

    def _cleanup_database(self):
        try:
            self.db.close()
        finally:
            self.temp_directory.cleanup()

    def seed_archive(self, archive_key, *, fingerprint, status="pending", note="old note"):
        return PendingArchive.create(
            archive_key=archive_key,
            case_title="Case " + archive_key,
            review_status=status,
            correction_note=note,
            witness_fingerprint=fingerprint,
        )

    def get_archive(self, archive_key):
        return PendingArchive.get(PendingArchive.archive_key == archive_key)

    def test_resolves_field_alias_model_alias_and_compat_column(self):
        query = PendingArchive.update(
            witness_fingerprint="new-fingerprint"
        ).where(PendingArchive.archive_key == "A-001")
        assessment = assess_query(query)
        self.assertEqual(
            assessment.protected_targets[0].column.identity,
            "PendingArchive.witness_fingerprint",
        )

        aliased_model = PendingArchive.alias("archive_alias")
        aliased_query = PendingArchive.update(
            {aliased_model.witness_fingerprint: "aliased-fingerprint"}
        ).where(PendingArchive.archive_key == "A-001")
        aliased_assessment = assess_query(aliased_query)
        target = aliased_assessment.protected_targets[0]
        self.assertEqual(target.column.model, "PendingArchive")
        self.assertEqual(target.column.field, "witness_fingerprint")
        self.assertEqual(target.column.alias, "archive_alias")

        legacy_query = pw.Update(
            PendingArchive._meta.table,
            update={"witness_hash": "legacy-fingerprint"},
        )
        legacy_assessment = assess_query(legacy_query)
        legacy_target = legacy_assessment.protected_targets[0]
        self.assertEqual(legacy_target.column.legacy_name, "witness_hash")
        self.assertEqual(legacy_target.column.column, "witness_fingerprint")

    def test_three_maintenance_tasks_correct_pending_archive_data(self):
        self.seed_archive("A-001", fingerprint="fp-old-1")
        self.seed_archive("A-002", fingerprint="fp-old-2")

        batch_result = correct_batch_status(
            ["A-001", "A-002"],
            status="batch-reviewed",
            note="batch correction",
            database=self.db,
        )
        self.assertEqual(batch_result["affected"], 2)

        bulk_result = bulk_correct_records(
            [
                {
                    "archive_key": "A-001",
                    "review_status": "bulk-reviewed",
                    "correction_note": "bulk note A-001",
                },
                {
                    "archive_key": "A-002",
                    "review_status": "bulk-reviewed",
                    "correction_note": "bulk note A-002",
                },
            ],
            database=self.db,
        )
        self.assertEqual(bulk_result["affected"], 2)
        self.assertTrue(bulk_result["assessments"])

        legacy_result = apply_legacy_column_updates(
            [
                {
                    "archive_key": "A-002",
                    "status": "legacy-reviewed",
                    "note": "legacy compatible note",
                }
            ],
            database=self.db,
        )
        self.assertEqual(legacy_result[0]["affected"], 1)
        self.assertIn("status", legacy_result[0]["requested_aliases"])
        self.assertIn("note", legacy_result[0]["requested_aliases"])

        with ArchiveWriteGuard(self.db):
            PendingArchive.update(
                status="direct-legacy-status",
                note="direct-legacy-note",
            ).where(PendingArchive.archive_key == "A-002").execute()

        direct_legacy = self.get_archive("A-002")
        self.assertEqual(direct_legacy.review_status, "direct-legacy-status")
        self.assertEqual(direct_legacy.correction_note, "direct-legacy-note")

        first = self.get_archive("A-001")
        second = self.get_archive("A-002")
        self.assertEqual(first.review_status, "bulk-reviewed")
        self.assertEqual(first.correction_note, "bulk note A-001")
        self.assertEqual(first.witness_fingerprint, "fp-old-1")
        self.assertEqual(second.review_status, "direct-legacy-status")
        self.assertEqual(second.correction_note, "direct-legacy-note")
        self.assertEqual(second.witness_fingerprint, "fp-old-2")

    def test_compatible_fingerprint_update_needs_matching_qualification(self):
        self.seed_archive("A-001", fingerprint="original-fp")
        query = PendingArchive.update(
            witness_hash="unqualified-legacy-fp"
        ).where(PendingArchive.archive_key == "A-001")

        with ArchiveWriteGuard(self.db):
            with self.assertRaises(ProtectedFingerprintWriteError) as context:
                query.execute()

        self.assertEqual(
            context.exception.report["code"],
            "protected_fingerprint_requires_migration_qualification",
        )
        self.assertEqual(
            self.get_archive("A-001").witness_fingerprint,
            "original-fp",
        )

        wrong_context = MigrationContext(
            grants=(
                MigrationGrant(
                    qualification_id="other-migration",
                    fields=("other_sensitive_column",),
                ),
            )
        )
        with self.assertRaises(ProtectedFingerprintWriteError):
            assert_query_allowed(query, context=wrong_context)

        with migration_context(DEFAULT_QUALIFICATION), ArchiveWriteGuard(self.db):
            direct_legacy_query = PendingArchive.update(
                witness_hash="approved-direct-legacy-fp"
            ).where(PendingArchive.archive_key == "A-001")
            direct_legacy_query.execute()

        self.assertEqual(
            self.get_archive("A-001").witness_fingerprint,
            "approved-direct-legacy-fp",
        )

        with migration_context(DEFAULT_QUALIFICATION):
            reports = apply_legacy_column_updates(
                [{"archive_key": "A-001", "witness_hash": "approved-legacy-fp"}],
                database=self.db,
            )

        self.assertEqual(reports[0]["affected"], 1)
        self.assertEqual(
            self.get_archive("A-001").witness_fingerprint,
            "approved-legacy-fp",
        )

    def test_plain_incremental_import_inserts_new_archive(self):
        result = import_archives(
            [
                {
                    "archive_key": "A-003",
                    "case_title": "Incremental case",
                    "review_status": "imported",
                    "correction_note": "new archive",
                    "witness_fingerprint": "new-fp-a003",
                }
            ],
            database=self.db,
        )

        self.assertEqual(result["mode"], "incremental")
        self.assertEqual(result["row_count"], 1)
        self.assertFalse(result["assessment"]["protected_targets"])
        self.assertEqual(
            result["assessment"]["protected_insert_columns"][0]["column"]["identity"],
            "PendingArchive.witness_fingerprint",
        )
        record = self.get_archive("A-003")
        self.assertEqual(record.review_status, "imported")
        self.assertEqual(record.witness_fingerprint, "new-fp-a003")

    def test_conflict_import_without_qualification_preserves_fingerprint(self):
        self.seed_archive(
            "A-001",
            fingerprint="original-fp",
            status="pending",
            note="original note",
        )

        with self.assertRaises(ProtectedFingerprintWriteError) as context:
            import_archives(
                [
                    {
                        "archive_key": "A-001",
                        "case_title": "Case A-001",
                        "review_status": "conflict-unqualified",
                        "correction_note": "rollback note",
                        "witness_fingerprint": "conflict-new-fp",
                    }
                ],
                conflict=True,
                database=self.db,
            )

        report = context.exception.report
        self.assertEqual(
            report["code"],
            "protected_fingerprint_requires_migration_qualification",
        )
        self.assertEqual(report["branches"], ["conflict_update"])
        record = self.get_archive("A-001")
        self.assertEqual(record.witness_fingerprint, "original-fp")
        self.assertEqual(record.review_status, "pending")
        self.assertEqual(record.correction_note, "original note")

    def test_nested_savepoint_rolls_back_inner_change_and_keeps_outer_commit(self):
        self.seed_archive("A-001", fingerprint="outer-fp", note="outer-old")

        with self.db.atomic():
            PendingArchive.update(
                correction_note="outer-committed"
            ).where(PendingArchive.archive_key == "A-001").execute()

            try:
                with self.db.atomic():
                    PendingArchive.update(
                        correction_note="inner-temporary"
                    ).where(PendingArchive.archive_key == "A-001").execute()
                    protected_query = PendingArchive.update(
                        witness_fingerprint="inner-denied-fp"
                    ).where(PendingArchive.archive_key == "A-001")
                    execute_guarded(protected_query)
            except ProtectedFingerprintWriteError:
                pass

        record = self.get_archive("A-001")
        self.assertEqual(record.correction_note, "outer-committed")
        self.assertEqual(record.witness_fingerprint, "outer-fp")

    def test_conflict_update_without_protected_target_is_precise(self):
        self.seed_archive(
            "A-001",
            fingerprint="stable-fp",
            status="pending",
            note="old note",
        )
        payload = [
            {
                "archive_key": "A-001",
                "review_status": "conflict-corrected",
                "correction_note": "conflict note",
                "witness_fingerprint": "stable-fp",
            }
        ]
        query = build_conflict_import_query(
            payload,
            update_fields=["review_status", "correction_note"],
        )
        assessment = assess_query(query)
        self.assertEqual(assessment.protected_targets, [])

        result = import_archives(
            payload,
            conflict=True,
            update_fields=["review_status", "correction_note"],
            database=self.db,
        )
        self.assertEqual(result["assessment"]["protected_targets"], [])
        record = self.get_archive("A-001")
        self.assertEqual(record.review_status, "conflict-corrected")
        self.assertEqual(record.correction_note, "conflict note")
        self.assertEqual(record.witness_fingerprint, "stable-fp")

    def test_on_conflict_preserve_and_alias_update_are_classified(self):
        aliased_model = PendingArchive.alias("conflict_alias")
        alias_query = PendingArchive.insert(
            {
                "archive_key": "A-001",
                "witness_fingerprint": "insert-fp",
            }
        ).on_conflict(
            conflict_target=[PendingArchive.archive_key],
            update={
                aliased_model.witness_fingerprint: pw.EXCLUDED.witness_fingerprint,
            },
        )
        alias_assessment = assess_query(alias_query)
        self.assertEqual(len(alias_assessment.protected_targets), 1)
        self.assertEqual(
            alias_assessment.protected_targets[0].branch,
            "conflict_update",
        )
        self.assertEqual(
            alias_assessment.protected_targets[0].column.alias,
            "conflict_alias",
        )

        preserve_query = PendingArchive.insert(
            {
                "archive_key": "A-002",
                "witness_fingerprint": "insert-fp-2",
            }
        ).on_conflict(
            conflict_target=[PendingArchive.archive_key],
            preserve=[PendingArchive.witness_fingerprint],
        )
        preserve_assessment = assess_query(preserve_query)
        self.assertEqual(len(preserve_assessment.protected_targets), 1)
        self.assertEqual(
            preserve_assessment.protected_targets[0].branch,
            "conflict_preserve",
        )

    def test_qualified_compat_conflict_import_updates_fingerprint(self):
        self.seed_archive("A-001", fingerprint="original-fp")

        with migration_context(DEFAULT_QUALIFICATION):
            result = import_archives(
                [
                    {
                        "archive_key": "A-001",
                        "case_title": "Case A-001",
                        "review_status": "migration-approved",
                        "correction_note": "approved compatibility semantics",
                        "witness_hash": "approved-compat-fp",
                    }
                ],
                conflict=True,
                database=self.db,
            )

        self.assertEqual(result["mode"], "conflict")
        self.assertTrue(result["assessment"]["protected_targets"])
        record = self.get_archive("A-001")
        self.assertEqual(record.review_status, "migration-approved")
        self.assertEqual(record.correction_note, "approved compatibility semantics")
        self.assertEqual(record.witness_fingerprint, "approved-compat-fp")

    def test_demo_report_covers_required_sqlite_paths(self):
        report = run_demo()
        self.assertIsNotNone(report["unqualified_conflict_denied"])
        self.assertEqual(
            report["unqualified_conflict_denied"]["code"],
            "protected_fingerprint_requires_migration_qualification",
        )
        records = {row["archive_key"]: row for row in report["final_records"]}
        self.assertEqual(
            records["A-001"]["witness_fingerprint"],
            "fp-approved-legacy-a001",
        )
        self.assertEqual(
            records["A-003"]["witness_fingerprint"],
            "fp-new-a003",
        )


if __name__ == "__main__":
    unittest.main()
