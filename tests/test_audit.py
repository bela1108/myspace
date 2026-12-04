# -*- coding: utf-8 -*-

# Copyright 2026 The Matrix.org Foundation C.I.C
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import copy
import unittest

from signedjson.audit import (
    KeyArchive,
    KeyRecord,
    RejectionReason,
    SignatureVerdict,
    VerificationPolicy,
    verify_json_at,
)
from signedjson.key import generate_signing_key, get_verify_key
from signedjson.sign import sign_json

DAY_MS = 24 * 60 * 60 * 1000
OBSERVED_AT = 1700000000000


def make_record(identity, version, source, purpose, **kwargs):
    signing_key = generate_signing_key(version)
    record = KeyRecord(
        identity,
        "%s:%s" % (signing_key.alg, signing_key.version),
        get_verify_key(signing_key),
        source,
        purpose,
        **kwargs
    )
    return signing_key, record


class VerifyAtTestCase(unittest.TestCase):
    """Fixture: the same signed material is checked once before and once
    after a policy revision, at a fixed observation time."""

    def setUp(self):
        self.material = {"content": "evidence", "review_day": "2026-12-05"}

        alice_key, self.alice_record = make_record(
            "alice", "1", source="local", purpose="event"
        )
        bob_key, self.bob_record = make_record(
            "bob", "2", source="fetched", purpose="event"
        )
        carol_key, self.carol_record = make_record(
            "carol", "3", source="local", purpose="identity"
        )
        dave_key, self.dave_record = make_record(
            "dave", "4", source="local", purpose="event"
        )
        # A key that only becomes valid after the observation time.
        erin_key, self.erin_record = make_record(
            "erin",
            "5",
            source="local",
            purpose="event",
            valid_from=OBSERVED_AT + DAY_MS,
        )
        # A key disabled in the archive configuration itself.
        frank_key, self.frank_record = make_record(
            "frank",
            "6",
            source="local",
            purpose="event",
            enabled=False,
        )

        for name, key in [
            ("alice", alice_key),
            ("bob", bob_key),
            ("carol", carol_key),
            ("dave", dave_key),
            ("erin", erin_key),
            ("frank", frank_key),
        ]:
            sign_json(self.material, name, key)

        # Corrupt dave's signature: the key is fine, the digest is not.
        self.material["signatures"]["dave"][self.dave_record.key_id] = (
            self.material["signatures"]["alice"][self.alice_record.key_id]
        )

        # mallory signs with a key the archive has never seen.
        mallory_key = generate_signing_key("1")
        sign_json(self.material, "mallory", mallory_key)

        self.archive = KeyArchive(
            [
                self.alice_record,
                self.bob_record,
                self.carol_record,
                self.dave_record,
                self.erin_record,
                self.frank_record,
            ]
        )

        # Policy before the revision: fetched keys and identity-purpose
        # signatures are still accepted.
        self.policy_before = VerificationPolicy(
            allowed_sources={"local", "fetched"},
            allowed_purposes={"event", "identity"},
        )
        # Policy after the revision: only local event-signing keys count.
        self.policy_after = VerificationPolicy(
            allowed_sources={"local"},
            allowed_purposes={"event"},
        )

    def reasons_by_identity(self, report):
        return {
            v.identity: v.reason for v in report.verdicts if not v.accepted
        }

    def test_confirmed_list_before_revision(self):
        report = verify_json_at(
            self.material, self.archive, self.policy_before, OBSERVED_AT
        )
        self.assertEqual(report.confirmed_names(), ["alice", "bob", "carol"])
        self.assertEqual(
            self.reasons_by_identity(report),
            {
                "dave": RejectionReason.DIGEST_MISMATCH,
                "erin": RejectionReason.DISABLED_BY_CONFIG,
                "frank": RejectionReason.DISABLED_BY_CONFIG,
                "mallory": RejectionReason.UNKNOWN_IDENTITY,
            },
        )

    def test_confirmed_list_after_revision(self):
        report = verify_json_at(
            self.material, self.archive, self.policy_after, OBSERVED_AT
        )
        # Only alice survives the revision: bob's key source and carol's
        # signature purpose are no longer permitted.
        self.assertEqual(report.confirmed_names(), ["alice"])
        self.assertEqual(
            self.reasons_by_identity(report),
            {
                "bob": RejectionReason.DISABLED_BY_CONFIG,
                "carol": RejectionReason.DISABLED_BY_CONFIG,
                "dave": RejectionReason.DIGEST_MISMATCH,
                "erin": RejectionReason.DISABLED_BY_CONFIG,
                "frank": RejectionReason.DISABLED_BY_CONFIG,
                "mallory": RejectionReason.UNKNOWN_IDENTITY,
            },
        )

    def test_observation_time_selects_key_validity(self):
        later = OBSERVED_AT + 2 * DAY_MS
        report = verify_json_at(
            self.material, self.archive, self.policy_after, later
        )
        # erin's key is valid by then, so she joins the confirmed list.
        self.assertEqual(report.confirmed_names(), ["alice", "erin"])

    def test_changes_between_revisions_are_explainable(self):
        before = verify_json_at(
            self.material, self.archive, self.policy_before, OBSERVED_AT
        )
        after = verify_json_at(
            self.material, self.archive, self.policy_after, OBSERVED_AT
        )
        self.assertEqual(
            before.explain_changes(after),
            [
                "bob ed25519:2: accepted -> rejected(disabled_by_config)",
                "carol ed25519:3: accepted -> rejected(disabled_by_config)",
            ],
        )
        # The explanation is symmetric and recomputable in both directions.
        self.assertEqual(
            after.explain_changes(before),
            [
                "bob ed25519:2: rejected(disabled_by_config) -> accepted",
                "carol ed25519:3: rejected(disabled_by_config) -> accepted",
            ],
        )

    def test_report_is_recomputable(self):
        first = verify_json_at(
            self.material, self.archive, self.policy_after, OBSERVED_AT
        )
        second = verify_json_at(
            copy.deepcopy(self.material),
            self.archive,
            self.policy_after,
            OBSERVED_AT,
        )
        self.assertEqual(first.confirmed_names(), second.confirmed_names())
        self.assertEqual(
            [
                (v.identity, v.key_id, v.accepted, v.reason)
                for v in first.verdicts
            ],
            [
                (v.identity, v.key_id, v.accepted, v.reason)
                for v in second.verdicts
            ],
        )
        self.assertEqual(first.explain_changes(second), [])

    def test_explicitly_disabled_key_id(self):
        policy = VerificationPolicy(
            allowed_sources={"local", "fetched"},
            allowed_purposes={"event", "identity"},
            disabled_key_ids={self.alice_record.key_id},
        )
        report = verify_json_at(
            self.material, self.archive, policy, OBSERVED_AT
        )
        self.assertEqual(report.confirmed_names(), ["bob", "carol"])
        self.assertEqual(
            self.reasons_by_identity(report)["alice"],
            RejectionReason.DISABLED_BY_CONFIG,
        )

    def test_verdict_invariants(self):
        with self.assertRaises(ValueError):
            SignatureVerdict(
                "a", "k", True, reason=RejectionReason.DIGEST_MISMATCH
            )
        with self.assertRaises(ValueError):
            SignatureVerdict("a", "k", False)


if __name__ == "__main__":
    unittest.main()
