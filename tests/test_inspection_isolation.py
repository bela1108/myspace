# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""Tests for isolated inspection execution, acceptance, and diagnostics."""

import json
import os
import tempfile
import unittest
from unittest.mock import patch

from in_toto.exceptions import BadReturnValueError, RuleVerificationError
from in_toto.models.layout import Layout
from in_toto.verifylib import (
    get_inspection_diagnostics_path,
    run_all_inspections,
)
from tests.common import TmpDirMixin, VersionedPython

SCRIPTS_DIR = os.path.join(
    os.path.dirname(os.path.realpath(__file__)), "scripts"
)
TOUCH = os.path.join(SCRIPTS_DIR, "touch")


class TestInspectionIsolation(unittest.TestCase, TmpDirMixin):
    """Run inspections in staging directories and publish only accepted results."""

    @classmethod
    def setUpClass(cls):
        cls.set_up_test_dir()

    @classmethod
    def tearDownClass(cls):
        cls.tear_down_test_dir()

    def setUp(self):
        self.remove_known_outputs()
        with open("foo", "w", encoding="utf8") as file_object:
            file_object.write("foo")

    def remove_known_outputs(self):
        for path in [
            "foo",
            "bar",
            "partial",
            "rejected",
            "one",
            "two",
            "touch-bar.link",
            "partial-inspection.link",
            "rejected-inspection.link",
            get_inspection_diagnostics_path("partial-inspection"),
            get_inspection_diagnostics_path("rejected-inspection"),
            get_inspection_diagnostics_path("touch-bar"),
        ]:
            if os.path.lexists(path):
                os.remove(path)

    @staticmethod
    def make_layout(name, run, expected_products=None):
        return Layout.read(
            {
                "_type": "layout",
                "steps": [],
                "inspect": [
                    {
                        "_type": "inspection",
                        "name": name,
                        "run": run,
                        "expected_materials": [],
                        "expected_products": expected_products or [],
                    }
                ],
            }
        )

    def test_success_publishes_accepted_product_and_link(self):
        layout = self.make_layout(
            "touch-bar",
            [VersionedPython, TOUCH, "bar"],
            [["CREATE", "bar"]],
        )

        links = run_all_inspections(layout, True)

        self.assertIn("touch-bar", links)
        self.assertTrue(os.path.exists("bar"))
        self.assertTrue(os.path.exists("touch-bar.link"))
        self.assertFalse(
            os.path.exists(get_inspection_diagnostics_path("touch-bar"))
        )

    def test_mid_step_failure_keeps_diagnostics_without_products(self):
        run = [
            VersionedPython,
            "-c",
            (
                "import sys\n"
                "open('partial', 'w').write('partial')\n"
                "print('partial failure', file=sys.stderr)\n"
                "sys.exit(3)\n"
            ),
        ]
        layout = self.make_layout("partial-inspection", run)

        with self.assertRaises(BadReturnValueError):
            run_all_inspections(layout, True)

        self.assertFalse(os.path.exists("partial"))
        self.assertFalse(os.path.exists("partial-inspection.link"))
        diagnostics_path = get_inspection_diagnostics_path("partial-inspection")
        self.assertTrue(os.path.exists(diagnostics_path))

        with open(diagnostics_path, encoding="utf8") as file_object:
            diagnostics = json.load(file_object)
        self.assertEqual(diagnostics["error"]["type"], "BadReturnValueError")
        self.assertIn("partial", diagnostics["products"])
        self.assertIn("partial failure", diagnostics["byproducts"]["stderr"])

    def test_rejected_products_are_not_published(self):
        layout = self.make_layout(
            "rejected-inspection",
            [VersionedPython, TOUCH, "rejected"],
            [["DISALLOW", "rejected"]],
        )

        with self.assertRaises(RuleVerificationError):
            run_all_inspections(layout, True)

        self.assertFalse(os.path.exists("rejected"))
        self.assertFalse(os.path.exists("rejected-inspection.link"))
        self.assertTrue(
            os.path.exists(
                get_inspection_diagnostics_path("rejected-inspection")
            )
        )

    def test_accepted_inspection_is_attached_to_next_inspection(self):
        layout = Layout.read(
            {
                "_type": "layout",
                "steps": [],
                "inspect": [
                    {
                        "_type": "inspection",
                        "name": "first-inspection",
                        "run": [VersionedPython, TOUCH, "one"],
                        "expected_products": [["CREATE", "one"]],
                    },
                    {
                        "_type": "inspection",
                        "name": "second-inspection",
                        "run": [VersionedPython, TOUCH, "two"],
                        "expected_materials": [
                            [
                                "MATCH",
                                "one",
                                "WITH",
                                "PRODUCTS",
                                "FROM",
                                "first-inspection",
                            ]
                        ],
                        "expected_products": [["CREATE", "two"]],
                    },
                ],
            }
        )

        links = run_all_inspections(layout, False)

        self.assertIn("first-inspection", links)
        self.assertIn("second-inspection", links)
        self.assertTrue(os.path.exists("one"))
        self.assertTrue(os.path.exists("two"))

    def test_cancellation_removes_workspace(self):
        layout = self.make_layout(
            "partial-inspection",
            [VersionedPython, TOUCH, "partial"],
        )
        workspaces = []
        real_mkdtemp = tempfile.mkdtemp

        def record_workspace(*args, **kwargs):
            workspace = real_mkdtemp(*args, **kwargs)
            workspaces.append(workspace)
            return workspace

        with (
            patch(
                "in_toto.verifylib.tempfile.mkdtemp",
                side_effect=record_workspace,
            ),
            patch(
                "in_toto.verifylib.in_toto.runlib.in_toto_run",
                side_effect=KeyboardInterrupt,
            ),
            self.assertRaises(KeyboardInterrupt),
        ):
            run_all_inspections(layout, True)

        self.assertEqual(len(workspaces), 1)
        self.assertFalse(os.path.lexists(workspaces[0]))

    def test_cleanup_failure_does_not_mask_success(self):
        layout = self.make_layout(
            "touch-bar",
            [VersionedPython, TOUCH, "bar"],
        )

        with patch(
            "in_toto.verifylib.shutil.rmtree",
            side_effect=OSError("cannot remove workspace"),
        ):
            links = run_all_inspections(layout, True)

        self.assertIn("touch-bar", links)
        self.assertTrue(os.path.exists("bar"))

        diagnostics_path = get_inspection_diagnostics_path("touch-bar")
        self.assertTrue(os.path.exists(diagnostics_path))
        with open(diagnostics_path, encoding="utf8") as file_object:
            diagnostics = json.load(file_object)
        self.assertEqual(diagnostics["error"]["type"], "OSError")

    def test_cleanup_failure_does_not_mask_inspection_failure(self):
        run = [
            VersionedPython,
            "-c",
            (
                "import sys\n"
                "open('partial', 'w').write('partial')\n"
                "sys.exit(3)\n"
            ),
        ]
        layout = self.make_layout("partial-inspection", run)

        with (
            patch(
                "in_toto.verifylib.shutil.rmtree",
                side_effect=OSError("cannot remove workspace"),
            ),
            self.assertRaises(BadReturnValueError),
        ):
            run_all_inspections(layout, True)

        self.assertFalse(os.path.exists("partial"))
        diagnostics_path = get_inspection_diagnostics_path("partial-inspection")
        with open(diagnostics_path, encoding="utf8") as file_object:
            diagnostics = json.load(file_object)
        self.assertEqual(diagnostics["error"]["type"], "BadReturnValueError")


if __name__ == "__main__":
    unittest.main()
