# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""Tests for read-only retention previews and offline re-verification."""

import json
import os
import shutil
import unittest
from unittest.mock import patch

from in_toto.models.layout import Layout, Step
from in_toto.models.link import Link
from in_toto.models.metadata import Metablock
from in_toto.verifylib import (
    get_retention_preview,
    in_toto_offline_verify,
)
from tests.common import SignerStore, TmpDirMixin


class TestRetentionPreview(unittest.TestCase, TmpDirMixin):
    """Derive and independently replay minimal offline verification evidence."""

    @classmethod
    def setUpClass(cls):
        cls.set_up_test_dir()
        cls.owner = SignerStore.rsa
        cls.owner_pub = SignerStore.rsa_pub
        cls.alice = SignerStore.ecdsa
        cls.alice_pub = SignerStore.ecdsa_pub
        cls.bob = SignerStore.ed25519
        cls.bob_pub = SignerStore.ed25519_pub

        cls.source_hash = "a" * 64
        cls.bundle_hash = "b" * 64
        cls.alt_hash = "c" * 64

    @classmethod
    def tearDownClass(cls):
        cls.tear_down_test_dir()

    def setUp(self):
        self.case_dir = f"case-{self._testMethodName}"
        os.makedirs(self.case_dir)

    def _link_path(self, step_name, signer):
        return os.path.join(
            self.case_dir,
            f"{step_name}.{signer.public_key.keyid[:8]}.link",
        )

    def _write_link(self, step_name, signer, materials=None, products=None):
        metadata = Metablock(
            signed=Link(
                name=step_name,
                materials=materials or {},
                products=products or {},
            )
        )
        metadata.create_signature(signer)
        path = self._link_path(step_name, signer)
        metadata.dump(path)
        return path

    def _write_layout(self, name, steps, keys):
        layout = Layout(keys=keys, steps=steps)
        metadata = Metablock(signed=layout)
        metadata.create_signature(self.owner)
        path = os.path.join(self.case_dir, name)
        metadata.dump(path)
        return path

    def _retained_and_alternative_paths(self, preview):
        retained = []
        alternatives = []
        for link in preview["links"]:
            if link["selection_reason"].startswith("selected:"):
                retained.append(link["path"])
            else:
                alternatives.append(link["path"])
        return retained, alternatives

    def _prune_to_retained_files(self, layout_path, preview):
        retained, alternatives = self._retained_and_alternative_paths(preview)
        for path in alternatives:
            os.remove(path)
        for filename in os.listdir(self.case_dir):
            path = os.path.join(self.case_dir, filename)
            if path != layout_path and path not in retained:
                if os.path.isdir(path):
                    shutil.rmtree(path)
                else:
                    os.remove(path)

    def test_chained_layout_keeps_cross_step_material_evidence(self):
        source_path = self._write_link(
            "source",
            self.alice,
            products={"source.txt": {"sha256": self.source_hash}},
        )
        build_path = self._write_link(
            "build",
            self.bob,
            materials={"source.txt": {"sha256": self.source_hash}},
            products={"bundle.txt": {"sha256": self.bundle_hash}},
        )
        layout_path = self._write_layout(
            "chained.layout",
            [
                Step(
                    name="source",
                    pubkeys=[self.alice.public_key.keyid],
                    expected_products=[
                        ["CREATE", "source.txt"],
                        ["DISALLOW", "*"],
                    ],
                ),
                Step(
                    name="build",
                    pubkeys=[self.bob.public_key.keyid],
                    expected_materials=[
                        [
                            "MATCH",
                            "source.txt",
                            "WITH",
                            "PRODUCTS",
                            "FROM",
                            "source",
                        ],
                        ["DISALLOW", "*"],
                    ],
                    expected_products=[
                        ["CREATE", "bundle.txt"],
                        ["DISALLOW", "*"],
                    ],
                ),
            ],
            {
                self.alice_pub["keyid"]: self.alice_pub,
                self.bob_pub["keyid"]: self.bob_pub,
            },
        )
        metadata = Metablock.load(layout_path)

        with patch(
            "in_toto.verifylib.run_all_inspections",
            side_effect=AssertionError("inspections must not run"),
        ):
            preview = get_retention_preview(
                metadata,
                {self.owner_pub["keyid"]: self.owner_pub},
                self.case_dir,
            )

        self.assertEqual(
            preview["retained_link_paths"], [source_path, build_path]
        )
        self.assertEqual(len(preview["matches"]), 1)
        match = preview["matches"][0]
        self.assertEqual(match["source_item"], "build")
        self.assertEqual(match["source_path"], "source.txt")
        self.assertEqual(match["destination_item"], "source")
        self.assertEqual(match["destination_path"], "source.txt")
        self.assertEqual(
            preview["artifact_summaries"][0]["hashes"],
            {"sha256": self.source_hash},
        )

        self._prune_to_retained_files(layout_path, preview)
        in_toto_offline_verify(
            Metablock.load(layout_path),
            {self.owner_pub["keyid"]: self.owner_pub},
            self.case_dir,
        )

    def test_alternative_path_and_multiple_valid_evidences(self):
        chosen_hash = self.alt_hash
        first_path = self._write_link(
            "first-path",
            self.alice,
            products={"artifact.txt": {"sha256": chosen_hash}},
        )
        first_path_alternative = self._write_link(
            "first-path",
            self.bob,
            products={"artifact.txt": {"sha256": chosen_hash}},
        )
        second_path = self._write_link(
            "second-path",
            self.bob,
            products={"artifact.txt": {"sha256": chosen_hash}},
        )
        finish_path = self._write_link(
            "finish",
            self.alice,
            materials={"artifact.txt": {"sha256": chosen_hash}},
        )
        layout_path = self._write_layout(
            "alternatives.layout",
            [
                Step(
                    name="first-path",
                    pubkeys=[
                        self.alice.public_key.keyid,
                        self.bob.public_key.keyid,
                    ],
                    expected_products=[
                        ["CREATE", "artifact.txt"],
                        ["DISALLOW", "*"],
                    ],
                ),
                Step(
                    name="second-path",
                    pubkeys=[self.bob.public_key.keyid],
                    expected_products=[
                        ["CREATE", "artifact.txt"],
                        ["DISALLOW", "*"],
                    ],
                ),
                Step(
                    name="finish",
                    pubkeys=[self.alice.public_key.keyid],
                    expected_materials=[
                        [
                            "MATCH",
                            "artifact.txt",
                            "WITH",
                            "PRODUCTS",
                            "FROM",
                            "first-path",
                        ],
                        [
                            "MATCH",
                            "artifact.txt",
                            "WITH",
                            "PRODUCTS",
                            "FROM",
                            "second-path",
                        ],
                        ["DISALLOW", "*"],
                    ],
                ),
            ],
            {
                self.alice_pub["keyid"]: self.alice_pub,
                self.bob_pub["keyid"]: self.bob_pub,
            },
        )
        metadata = Metablock.load(layout_path)

        with patch(
            "in_toto.verifylib.run_all_inspections",
            side_effect=AssertionError("inspections must not run"),
        ):
            preview = get_retention_preview(
                metadata,
                {self.owner_pub["keyid"]: self.owner_pub},
                self.case_dir,
            )

        retained, alternatives = self._retained_and_alternative_paths(preview)
        self.assertEqual(
            retained, [first_path, second_path, finish_path]
        )
        self.assertEqual(alternatives, [first_path_alternative])
        alternative = next(
            link
            for link in preview["links"]
            if link["path"] == first_path_alternative
        )
        self.assertIn("alternative:", alternative["selection_reason"])
        self.assertEqual(len(preview["matches"]), 1)
        self.assertEqual(
            preview["matches"][0]["destination_item"], "first-path"
        )
        self.assertEqual(
            preview["retained_link_paths"],
            [first_path, second_path, finish_path],
        )

        self._prune_to_retained_files(layout_path, preview)
        in_toto_offline_verify(
            Metablock.load(layout_path),
            {self.owner_pub["keyid"]: self.owner_pub},
            self.case_dir,
        )
        self.assertFalse(os.path.exists(first_path_alternative))
        self.assertTrue(preview["inspections_executed"] is False)
        json.dumps(preview)

    def test_threshold_requires_distinct_valid_evidences(self):
        first_link = self._write_link(
            "threshold-step",
            self.alice,
            products={"artifact.txt": {"sha256": self.alt_hash}},
        )
        second_link = self._write_link(
            "threshold-step",
            self.bob,
            products={"artifact.txt": {"sha256": self.alt_hash}},
        )
        layout_path = self._write_layout(
            "threshold.layout",
            [
                Step(
                    name="threshold-step",
                    pubkeys=[
                        self.alice.public_key.keyid,
                        self.bob.public_key.keyid,
                    ],
                    threshold=2,
                    expected_products=[
                        ["CREATE", "artifact.txt"],
                        ["DISALLOW", "*"],
                    ],
                )
            ],
            {
                self.alice_pub["keyid"]: self.alice_pub,
                self.bob_pub["keyid"]: self.bob_pub,
            },
        )

        preview = get_retention_preview(
            Metablock.load(layout_path),
            {self.owner_pub["keyid"]: self.owner_pub},
            self.case_dir,
        )

        self.assertEqual(
            preview["retained_link_paths"], [first_link, second_link]
        )
        self.assertEqual(
            sum(
                1
                for link in preview["links"]
                if link["selection_reason"].startswith("selected:")
            ),
            2,
        )
