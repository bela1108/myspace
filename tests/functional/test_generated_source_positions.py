# SPDX-License-Identifier: Apache-2.0
import ast
import os
import random
import re
import shutil
import tempfile

import testtools

from bandit.core import config as b_config
from bandit.core import manager as b_manager
from bandit.core import test_set as b_test_set


SEED = 20261130
VARIANT_COUNT = 9
MARKER_RE = re.compile(r"# statement-marker: (?P<marker>[A-Z]\d+)")


def build_source():
    statements = [
        ("A1", "B101", "assert first_check", 4, 0),
        ("A2", "B108", "temporary_path = \"/tmp/first.txt\"", 4, 17),
        ("B1", "B101", "assert second_check", 4, 0),
        ("B2", "B108", "other_path = \"/tmp/second.txt\"", 4, 13),
        ("C1", "B101", "assert third_check", 4, 0),
        ("C2", "B108", "final_path = \"/tmp/third.txt\"", 4, 13),
    ]
    lines = ["def process_batch():"]
    for marker, _test_id, statement, statement_column, _column in (
        statements[:4]
    ):
        lines.append(
            f"{' ' * statement_column}{statement}"
            f"  # statement-marker: {marker}"
        )
    lines.append("")
    for marker, _test_id, statement, statement_column, _column in (
        statements[4:]
    ):
        lines.append(
            f"{' ' * statement_column}{statement}"
            f"  # statement-marker: {marker}"
        )
    lines.append("")
    lines.append("process_batch()")
    return "\n".join(lines) + "\n", {
        marker: {
            "test_id": test_id,
            "statement_column": statement_column,
            "column": statement_column + target_offset,
        }
        for marker, test_id, _statement, statement_column, target_offset in (
            statements
        )
    }


def marker_locations(source):
    locations = {}
    for line_number, line in enumerate(source.splitlines(), start=1):
        match = MARKER_RE.search(line)
        if match:
            locations[match.group("marker")] = line_number
    return locations


def statement_text(source, marker):
    for line in source.splitlines():
        if f"# statement-marker: {marker}" in line:
            return MARKER_RE.sub("", line).strip().rstrip("#").strip()
    raise KeyError(marker)


def marker_indent(source, marker):
    for line in source.splitlines():
        if f"# statement-marker: {marker}" in line:
            return line[: len(line) - len(line.lstrip())]
    raise KeyError(marker)


def expected_diagnostics(source, generated_locations):
    ast.parse(source)
    diagnostics = {}
    for marker, line_number in marker_locations(source).items():
        generated_location = generated_locations[marker]
        diagnostics[marker] = {
            "test_id": generated_location["test_id"],
            "line": line_number,
            "column": generated_location["column"],
            "statement": statement_text(source, marker),
        }
    return diagnostics


def actual_diagnostics(issues):
    return sorted(
        (
            issue.test_id,
            issue.lineno,
            issue.col_offset,
            issue.get_code().strip(),
        )
        for issue in issues
    )


def insert_blank_line(source, marker, rng):
    line_number = marker_locations(source)[marker]
    lines = source.splitlines(keepends=True)
    lines.insert(line_number + 1, "\n" * rng.randint(1, 2))
    return "".join(lines)


def insert_comment(source, marker, rng):
    line_number = marker_locations(source)[marker]
    indent = marker_indent(source, marker)
    comment = f"{indent}# Formatting comment {rng.randint(100, 999)}\n"
    lines = source.splitlines(keepends=True)
    lines.insert(line_number + 1, comment)
    return "".join(lines)


def regroup_source(source, marker, rng):
    line_number = marker_locations(source)[marker]
    lines = source.splitlines(keepends=True)
    indent = marker_indent(source, marker)
    lines.insert(
        line_number + 1,
        f"{indent}# Group boundary {rng.randint(100, 999)}\n\n",
    )
    return "".join(lines)


class GeneratedSourcePositionTests(testtools.TestCase):
    def setUp(self):
        super().setUp()
        self.tempdir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tempdir)
        config = b_config.BanditConfig()
        self.manager = b_manager.BanditManager(
            config,
            "file",
            profile={"include": ["B101", "B108"]},
        )
        plugin_path = os.path.join(os.getcwd(), "bandit", "plugins")
        self.manager.b_conf._settings["plugins_dir"] = plugin_path
        self.manager.b_ts = b_test_set.BanditTestSet(
            config, {"include": ["B101", "B108"]}
        )

    def scan_source(self, source, variant):
        filename = os.path.join(self.tempdir, f"generated_{variant}.py")
        with open(filename, "w", encoding="utf-8") as source_file:
            source_file.write(source)

        self.manager.files_list = []
        self.manager.results = []
        self.manager.scores = []
        self.manager.skipped = []
        self.manager.discover_files([filename], True)
        self.manager.run_tests()
        return self.manager.get_issue_list()

    def test_rewrites_preserve_diagnostic_positions(self):
        rng = random.Random(SEED)
        current_source, generated_locations = build_source()
        markers = list(generated_locations)
        mutations = [
            ("blank-line", insert_blank_line),
            ("comment-adjustment", insert_comment),
            ("grouping", regroup_source),
        ]
        variants = [
            {
                "index": 0,
                "name": "baseline",
                "marker": None,
                "before": marker_locations(current_source),
                "after": marker_locations(current_source),
                "source": current_source,
                "expected": expected_diagnostics(
                    current_source, generated_locations
                ),
            }
        ]

        for index in range(1, VARIANT_COUNT + 1):
            mutation_name, mutate = mutations[index % len(mutations)]
            marker = markers[rng.randrange(len(markers))]
            before = marker_locations(current_source)
            rewritten = mutate(current_source, marker, rng)
            after = marker_locations(rewritten)
            variants.append(
                {
                    "index": index,
                    "name": mutation_name,
                    "marker": marker,
                    "before": before,
                    "after": after,
                    "source": rewritten,
                    "expected": expected_diagnostics(
                        rewritten, generated_locations
                    ),
                }
            )
            current_source = rewritten

        self.assertEqual(
            {"blank-line", "comment-adjustment", "grouping"},
            {
                variant["name"]
                for variant in variants
                if variant["name"] != "baseline"
            },
        )

        for variant in variants:
            issues = self.scan_source(variant["source"], variant["index"])
            self.assertThat(
                self.manager.skipped,
                testtools.matchers.HasLength(0),
                f"Rewrite {variant['index']} ({variant['name']}) produced "
                "a file that Bandit could not parse",
            )
            actual = {
                (issue.test_id, issue.lineno, issue.col_offset): issue
                for issue in issues
            }
            self.assertEqual(
                len(variant["expected"]),
                len(issues),
                f"Unexpected issue count after rewrite {variant['index']} "
                f"({variant['name']})",
            )
            actual_locations = actual_diagnostics(issues)

            for marker, expected in variant["expected"].items():
                issue = actual.get(
                    (
                        expected["test_id"],
                        expected["line"],
                        expected["column"],
                    )
                )
                self.assertIsNotNone(
                    issue,
                    f"Rewrite {variant['index']} ({variant['name']}) moved "
                    f"{expected['test_id']} for marker {marker} from "
                    f"line {variant['before'][marker]} to a diagnostic "
                    f"outside line {expected['line']}, column "
                    f"{expected['column']}; actual diagnostics: "
                    f"{actual_locations}",
                )
                source_lines = variant["source"].splitlines()
                self.assertEqual(
                    expected["statement"],
                    source_lines[issue.lineno - 1]
                    .split("# statement-marker:", 1)[0]
                    .strip(),
                    f"Rewrite {variant['index']} ({variant['name']}) "
                    f"attached {issue.test_id} to the wrong statement",
                )
                self.assertEqual(
                    variant["after"][marker],
                    issue.lineno,
                    f"Rewrite {variant['index']} ({variant['name']}) caused "
                    f"diagnostic position drift for marker {marker}",
                )
