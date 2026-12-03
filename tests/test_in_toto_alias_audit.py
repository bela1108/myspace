# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""CLI tests for read-only material alias auditing."""

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from in_toto.evidence_aliases import CONFLICT, CONTENT_EQUIVALENT
from in_toto.in_toto_alias_audit import create_parser, run_cli
from in_toto.in_toto_alias_audit import main as cli_main
from tests.common import PEMS, SignerStore
from tests.test_evidence_aliases import (
    CONFLICT_CONTENT,
    PATH_A,
    PATH_B,
    SOURCE_CONTENT,
    WORKDIR_A,
    WORKDIR_B,
    alias_document,
    digest,
    write_alias_file,
    write_signed_link,
)


class TestInTotoAliasAuditCli(unittest.TestCase):
    """Run the alias audit CLI against two signed offline links."""

    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary_directory.cleanup)
        self.directory = Path(self.temporary_directory.name)
        self.public_key_args = [
            "--public-key",
            str(PEMS / "ed25519_public.pem"),
            "--public-key",
            str(PEMS / "ecdsa_public.pem"),
        ]

    def _write_link_pair(self, *, conflict: bool = False) -> tuple[Path, Path]:
        link_a = write_signed_link(
            self.directory,
            "build-a.alias-test.link",
            PATH_A,
            {"sha256": digest(SOURCE_CONTENT)},
            signer=SignerStore.ed25519,
            workdir=WORKDIR_A,
        )
        link_b = write_signed_link(
            self.directory,
            "build-b.alias-test.link",
            PATH_B,
            {
                "sha256": digest(
                    CONFLICT_CONTENT if conflict else SOURCE_CONTENT
                )
            },
            signer=SignerStore.ecdsa,
            workdir=WORKDIR_B,
        )
        return link_a, link_b

    def test_json_merge_pair_returns_zero_and_writes_report(self):
        """Two legal links with matching content are merged by the CLI."""

        link_a, link_b = self._write_link_pair()
        alias_path = write_alias_file(
            self.directory, alias_document(PATH_A, PATH_B)
        )
        report_path = self.directory / "alias-report.json"
        stdout = io.StringIO()

        exit_code = run_cli(
            [
                "--link",
                str(link_a),
                "--link",
                str(link_b),
                "--alias-file",
                str(alias_path),
                *self.public_key_args,
                "--format",
                "json",
                "--output",
                str(report_path),
            ],
            stdout=stdout,
        )

        report = json.loads(stdout.getvalue())
        self.assertEqual(exit_code, 0)
        self.assertTrue(report["ok"])
        self.assertEqual(
            report["groups"][0]["classification"], CONTENT_EQUIVALENT
        )
        self.assertEqual(report["summary"]["signature"]["status"], "valid")
        self.assertEqual(
            json.loads(report_path.read_text())["schema"], report["schema"]
        )

    def test_text_conflict_pair_returns_one_for_manual_review(self):
        """Two legal links with incompatible hashes stay for manual review."""

        link_a, link_b = self._write_link_pair(conflict=True)
        alias_path = write_alias_file(
            self.directory, alias_document(PATH_A, PATH_B)
        )
        stdout = io.StringIO()

        exit_code = run_cli(
            [
                "--link",
                str(link_a),
                "--link",
                str(link_b),
                "--alias-file",
                str(alias_path),
                *self.public_key_args,
                "--format",
                "text",
            ],
            stdout=stdout,
        )

        output = stdout.getvalue()
        self.assertEqual(exit_code, 1)
        self.assertIn(f"[{CONFLICT}]", output)
        self.assertIn("hash_conflict", output)
        self.assertIn(PATH_A, output)
        self.assertIn(PATH_B, output)

    def test_main_reads_argv_and_exits_with_report_code(self):
        """The console main entry point uses argparse and SystemExit."""

        link_a, link_b = self._write_link_pair()
        alias_path = write_alias_file(
            self.directory, alias_document(PATH_A, PATH_B)
        )
        argv = [
            "in-toto-alias-audit",
            "--link",
            str(link_a),
            "--link",
            str(link_b),
            "--alias-file",
            str(alias_path),
            *self.public_key_args,
        ]
        stdout = io.StringIO()
        with (
            patch.object(sys, "argv", argv),
            contextlib.redirect_stdout(stdout),
            self.assertRaises(SystemExit) as exit_context,
        ):
            cli_main()

        self.assertEqual(exit_context.exception.code, 0)
        report = json.loads(stdout.getvalue())
        self.assertEqual(
            report["groups"][0]["classification"], CONTENT_EQUIVALENT
        )

    def test_main_exits_one_for_invalid_alias_input(self):
        """CLI boundary converts audit/input failures to exit code 1."""

        missing_alias = self.directory / "missing-aliases.json"
        argv = [
            "in-toto-alias-audit",
            "--link",
            str(self.directory / "missing.link"),
            "--alias-file",
            str(missing_alias),
        ]
        with (
            patch.object(sys, "argv", argv),
            self.assertRaises(SystemExit) as exit_context,
        ):
            cli_main()

        self.assertEqual(exit_context.exception.code, 1)

    def test_parser_requires_link_and_alias_file(self):
        """The CLI cannot audit without evidence and alias input."""

        with self.assertRaises(SystemExit):
            create_parser().parse_args([])


if __name__ == "__main__":
    unittest.main()
