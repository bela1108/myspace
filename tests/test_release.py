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

import json
import unittest

from signedjson.key import generate_signing_key, get_verify_key
from signedjson.release import (
    DECISION_AUTHORIZED,
    DECISION_INVALID_SIGNATURE,
    DECISION_UNOWNED,
    ReleaseLedger,
    ReleaseLedgerError,
    RoleConfig,
)
from signedjson.sign import sign_json

ROLE = "release-manager"


def key_id(key):
    return "%s:%s" % (key.alg, key.version)


class ReleaseLedgerTestCase(unittest.TestCase):
    def setUp(self):
        # Alice owns the release-manager role until the handover to Bob.
        self.alice_signing_key = generate_signing_key("alice-1")
        self.alice_verify_key = get_verify_key(self.alice_signing_key)
        self.bob_signing_key = generate_signing_key("bob-1")
        self.bob_verify_key = get_verify_key(self.bob_signing_key)

        self.ledger = ReleaseLedger()
        self.ledger.add_role_config(
            RoleConfig(
                version="role-v1",
                effective_from="2026-01-01",
                roles={ROLE: [key_id(self.alice_verify_key)]},
                keys={key_id(self.alice_verify_key): "alice-key"},
            )
        )
        self.ledger.add_role_config(
            RoleConfig(
                version="role-v2",
                effective_from="2026-06-01",
                roles={ROLE: [key_id(self.bob_verify_key)]},
                keys={key_id(self.bob_verify_key): "bob-key"},
            )
        )

        # A release signed by Alice while role-v1 was in force.
        self.signed_release = sign_json(
            {"product": "widget", "version": "1.2.3"},
            "alice@example.com",
            self.alice_signing_key,
        )
        self.record = self.ledger.record_release(
            release_id="widget-1.2.3",
            role=ROLE,
            signed_json=self.signed_release,
            entities={"alice@example.com": [self.alice_verify_key]},
            released_at="2026-03-01T10:00:00+00:00",
        )

    def test_record_binds_key_role_version_and_release_time(self):
        self.assertEqual(self.record.role_version, "role-v1")
        self.assertEqual(self.record.released_at, "2026-03-01T10:00:00+00:00")
        self.assertEqual(len(self.record.observations), 1)
        observation = self.record.observations[0]
        self.assertTrue(observation.signature_valid)
        self.assertEqual(observation.key_id, key_id(self.alice_verify_key))
        self.assertEqual(observation.payload_digest, self.record.payload_digest)

    def test_historical_determination_is_authorized(self):
        determination = self.ledger.determine_responsibility(
            "widget-1.2.3", as_of="2026-03-15"
        )
        self.assertEqual(determination.decision, DECISION_AUTHORIZED)
        self.assertEqual(determination.config_version, "role-v1")
        self.assertEqual(
            determination.responsible,
            [
                {
                    "entity": "alice@example.com",
                    "key_id": key_id(self.alice_verify_key),
                    "role": ROLE,
                }
            ],
        )

    def test_current_determination_is_unowned_after_transfer(self):
        determination = self.ledger.determine_responsibility(
            "widget-1.2.3", as_of="2026-11-29"
        )
        self.assertEqual(determination.decision, DECISION_UNOWNED)
        self.assertEqual(determination.config_version, "role-v2")
        self.assertEqual(determination.responsible, [])
        # The signature fact itself is still valid.
        self.assertTrue(determination.observations[0].signature_valid)

    def test_latest_config_used_when_no_date_given(self):
        determination = self.ledger.determine_responsibility("widget-1.2.3")
        self.assertEqual(determination.decision, DECISION_UNOWNED)
        self.assertEqual(determination.config_version, "role-v2")

    def test_export_two_dates_gives_two_determinations_same_data(self):
        report = self.ledger.export_determinations(
            "widget-1.2.3", ["2026-03-15", "2026-11-29"]
        )
        # The report must be JSON serialisable for export.
        report = json.loads(json.dumps(report))

        past, present = report["determinations"]
        self.assertEqual(past["decision"], DECISION_AUTHORIZED)
        self.assertEqual(present["decision"], DECISION_UNOWNED)
        self.assertEqual(past["config_version"], "role-v1")
        self.assertEqual(present["config_version"], "role-v2")

        # Both determinations map back to the same signed data and the same
        # signature observation.
        self.assertEqual(past["payload_digest"], report["payload_digest"])
        self.assertEqual(present["payload_digest"], report["payload_digest"])
        self.assertEqual(
            past["observations"][0]["observation_digest"],
            present["observations"][0]["observation_digest"],
        )
        self.assertTrue(past["observations"][0]["signature_valid"])
        self.assertTrue(present["observations"][0]["signature_valid"])

    def test_invalid_signature_fact_preserved_across_configs(self):
        tampered = dict(self.signed_release)
        tampered["version"] = "9.9.9"
        self.ledger.record_release(
            release_id="widget-9.9.9",
            role=ROLE,
            signed_json=tampered,
            entities={"alice@example.com": [self.alice_verify_key]},
            released_at="2026-03-01",
        )
        for as_of in ("2026-03-15", "2026-11-29"):
            determination = self.ledger.determine_responsibility(
                "widget-9.9.9", as_of=as_of
            )
            self.assertEqual(determination.decision, DECISION_INVALID_SIGNATURE)
            self.assertFalse(determination.observations[0].signature_valid)

    def test_ledger_roundtrip_keeps_determinations(self):
        restored = ReleaseLedger.from_json(
            json.loads(json.dumps(self.ledger.to_json()))
        )
        past = restored.determine_responsibility(
            "widget-1.2.3", as_of="2026-03-15"
        )
        present = restored.determine_responsibility("widget-1.2.3")
        self.assertEqual(past.decision, DECISION_AUTHORIZED)
        self.assertEqual(present.decision, DECISION_UNOWNED)
        self.assertEqual(past.payload_digest, self.record.payload_digest)

    def test_unknown_release_raises(self):
        with self.assertRaises(ReleaseLedgerError):
            self.ledger.determine_responsibility("nope")

    def test_date_before_any_config_raises(self):
        with self.assertRaises(ReleaseLedgerError):
            self.ledger.determine_responsibility(
                "widget-1.2.3", as_of="2025-01-01"
            )

    def test_duplicate_release_id_raises(self):
        with self.assertRaises(ReleaseLedgerError):
            self.ledger.record_release(
                release_id="widget-1.2.3",
                role=ROLE,
                signed_json=self.signed_release,
                entities={"alice@example.com": [self.alice_verify_key]},
                released_at="2026-03-01",
            )
