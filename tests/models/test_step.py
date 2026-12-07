# Copyright New York University and the in-toto contributors
# SPDX-License-Identifier: Apache-2.0

"""
<Program Name>
  test_step.py

<Author>
  Santiago Torres-Arias <santiago@nyu.edu>

<Started>
  Nov 18, 2016

<Copyright>
  See LICENSE for licensing information.

<Purpose>
  Test step class functions.

"""

import unittest

import attr
import securesystemslib.exceptions

from in_toto.models.layout import Step


class TestStepValidator(unittest.TestCase):
    """Test verifylib.verify_delete_rule(rule, artifact_queue)"""

    def setUp(self):
        """Populate a base layout that we can use."""
        self.step = Step(name="this-step")

    def test_wrong_type(self):
        """Test the type field within Validate()."""

        self.step._type = "wrong"
        with self.assertRaises(securesystemslib.exceptions.FormatError):
            self.step._validate_type()

        with self.assertRaises(securesystemslib.exceptions.FormatError):
            self.step.validate()

        self.step._type = "step"
        self.step._validate_type()

    def test_wrong_threshold(self):
        """Test that the threshold value is correctly checked."""

        # no, python is not *this* smart
        self.step.threshold = "Ten"
        with self.assertRaises(securesystemslib.exceptions.FormatError):
            self.step._validate_threshold()

        with self.assertRaises(securesystemslib.exceptions.FormatError):
            self.step.validate()

        self.step.threshold = 10
        self.step._validate_threshold()
        self.step.validate()

    def test_wrong_pubkeys(self):
        self.step.pubkeys = ["bad-keyid"]

        with self.assertRaises(securesystemslib.exceptions.FormatError):
            self.step._validate_pubkeys()

        with self.assertRaises(securesystemslib.exceptions.FormatError):
            self.step.validate()

        self.step.pubkeys = ["abc", "def"]
        self.step._validate_pubkeys()
        self.step.validate()

    def test_wrong_expected_command(self):
        """Test that the expected command validator catches malformed ones."""

        self.step.expected_command = -1
        with self.assertRaises(securesystemslib.exceptions.FormatError):
            self.step._validate_expected_command()

        with self.assertRaises(securesystemslib.exceptions.FormatError):
            self.step.validate()

        self.step.expected_command = ["somecommand"]
        self.step._validate_expected_command()
        self.step.validate()

    def test_set_expected_command_from_string(self):
        """Test shelx parse command string to list."""
        step = Step()
        step.set_expected_command_from_string("echo 'foo bar'")
        self.assertListEqual(step.expected_command, ["echo", "foo bar"])

    def test_wrong_signer_constraints(self):
        """Test that the signer constraints validator catches malformed
        policies."""
        keyid = "a" * 64

        # Policy must be a dict
        self.step.signer_constraints = ["not-a-dict"]
        with self.assertRaises(securesystemslib.exceptions.FormatError):
            self.step._validate_signer_constraints()

        # Policy keys must be keyids
        self.step.signer_constraints = {"bad-keyid": {}}
        with self.assertRaises(securesystemslib.exceptions.FormatError):
            self.step._validate_signer_constraints()

        # Policy entries must be dicts
        self.step.signer_constraints = {keyid: ["*.md"]}
        with self.assertRaises(securesystemslib.exceptions.FormatError):
            self.step._validate_signer_constraints()

        # Policy entries may only have 'materials'/'products' categories
        self.step.signer_constraints = {keyid: {"binaries": ["*"]}}
        with self.assertRaises(securesystemslib.exceptions.FormatError):
            self.step._validate_signer_constraints()

        # Category values must be lists of pattern strings
        self.step.signer_constraints = {keyid: {"materials": "*.md"}}
        with self.assertRaises(securesystemslib.exceptions.FormatError):
            self.step._validate_signer_constraints()

        # A well formed policy validates
        self.step.signer_constraints = {
            keyid: {"materials": ["*.md"], "products": ["docs/*"]}
        }
        self.step._validate_signer_constraints()
        self.step.validate()

    def test_signer_constraints_default_and_roundtrip(self):
        """Test that signer constraints default to no policy and survive a
        dict roundtrip."""
        step = Step(name="this-step")
        self.assertEqual(step.signer_constraints, {})

        keyid = "b" * 64
        constraints = {keyid: {"products": ["*.md"]}}
        step = Step(name="this-step", signer_constraints=constraints)
        self.assertEqual(
            Step.read(attr.asdict(step)).signer_constraints, constraints
        )


if __name__ == "__main__":
    unittest.main()
