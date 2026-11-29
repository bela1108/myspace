#!/usr/bin/env python3
"""Tests for the offline shift handover audit."""

import json
import unittest

from dfdatetime import handover_audit
from dfdatetime import time_elements
from dfdatetime import time_interval


class HandoverAuditTest(unittest.TestCase):
    """Tests for the handover audit."""

    def _CreateHandoverInterval(self):
        """Creates the handover interval used by the regression scenarios.

        Returns:
          TimeInterval: handover interval from 10:00:00 until 10:02:00.
        """
        return time_interval.TimeInterval(
            time_elements.TimeElements(
                time_elements_tuple=(2026, 11, 30, 10, 0, 0)
            ),
            time_elements.TimeElements(
                time_elements_tuple=(2026, 11, 30, 10, 2, 0)
            ),
        )

    def _CreateEvents(self):
        """Creates three cross-boundary events and one precise event.

        Returns:
          dict[str, TimeInterval]: regression events keyed by identifier.
        """
        precise_event = time_interval.TimeInterval(
            handover_audit.SecondPrecisionDateTime(
                2026, 11, 30, 10, 3, 30
            ),
            handover_audit.SecondPrecisionDateTime(
                2026, 11, 30, 10, 3, 30
            ),
        )

        return {
            "E1": handover_audit.MinutePrecisionInterval(
                2026, 11, 30, 9, 59
            ),
            "E2": handover_audit.MinutePrecisionInterval(
                2026, 11, 30, 10, 0
            ),
            "E3": handover_audit.MinutePrecisionInterval(
                2026, 11, 30, 10, 1
            ),
            "E4": precise_event,
        }

    def testMinutePrecisionInterval(self):
        """Tests the minute precision interval helper."""
        interval = handover_audit.MinutePrecisionInterval(
            2026, 11, 30, 10, 0
        )

        self.assertEqual(
            interval.start.CopyToDateTimeString(), "2026-11-30 10:00:00"
        )
        self.assertEqual(
            interval.end.CopyToDateTimeString(), "2026-11-30 10:00:59.999999"
        )
        self.assertTrue(
            interval.Contains(
                handover_audit.SecondPrecisionDateTime(
                    2026, 11, 30, 10, 0, 0
                )
            )
        )
        self.assertTrue(
            interval.Contains(
                handover_audit.SecondPrecisionDateTime(
                    2026, 11, 30, 10, 0, 59
                )
            )
        )
        self.assertFalse(
            interval.Contains(
                handover_audit.SecondPrecisionDateTime(
                    2026, 11, 30, 10, 1, 0
                )
            )
        )

    def testReconcileFeasibleBatch(self):
        """Tests reconciliation of a batch with a joint handover point."""
        claims = [
            handover_audit.HandoverClaim("E1", "A"),
            handover_audit.HandoverClaim("E2", "A"),
            handover_audit.HandoverClaim("E3", "B"),
            handover_audit.HandoverClaim("E4", "B"),
        ]

        result = handover_audit.HandoverAudit(
            self._CreateHandoverInterval()
        ).Reconcile(self._CreateEvents(), claims)

        self.assertTrue(result.is_batch_verified)
        self.assertEqual(result.conflicting_identifiers, [])

        for claim_result in result.claim_results.values():
            self.assertTrue(claim_result.individually_feasible)
            self.assertIsNotNone(claim_result.support_interval)

        self.assertEqual(
            result.handover_support["A"].start.CopyToDateTimeString(),
            "2026-11-30 10:00:59.999999",
        )
        self.assertEqual(
            result.handover_support["A"].end.CopyToDateTimeString(),
            "2026-11-30 10:02:00",
        )
        self.assertEqual(
            result.handover_support["B"].start.CopyToDateTimeString(),
            "2026-11-30 10:00:00",
        )
        self.assertEqual(
            result.handover_support["B"].end.CopyToDateTimeString(),
            "2026-11-30 10:01:00",
        )
        self.assertIsNotNone(result.joint_handover_support)
        self.assertEqual(
            result.joint_handover_support.start.CopyToDateTimeString(),
            "2026-11-30 10:00:59.999999",
        )
        self.assertEqual(
            result.joint_handover_support.end.CopyToDateTimeString(),
            "2026-11-30 10:01:00",
        )

        # A handover point inside both supports makes every statement hold.
        handover_point = time_elements.TimeElements(
            time_elements_tuple=(2026, 11, 30, 10, 1, 0)
        )
        self.assertTrue(
            result.handover_support["A"].Contains(handover_point)
        )
        self.assertTrue(
            result.handover_support["B"].Contains(handover_point)
        )

    def testReconcileInfeasibleBatchKeepsIndividualSupport(self):
        """Tests that individually plausible claims do not verify the batch."""
        claims = [
            handover_audit.HandoverClaim("E1", "A"),
            handover_audit.HandoverClaim("E2", "B"),
            handover_audit.HandoverClaim("E3", "A"),
            handover_audit.HandoverClaim("E4", "B"),
        ]

        result = handover_audit.HandoverAudit(
            self._CreateHandoverInterval()
        ).Reconcile(self._CreateEvents(), claims)

        # Every claim remains plausible in isolation, so its support interval
        # is retained even though the batch cannot be verified.
        for claim_result in result.claim_results.values():
            self.assertTrue(claim_result.individually_feasible)
            self.assertIsNotNone(claim_result.support_interval)

        self.assertFalse(result.is_batch_verified)
        # Shift A requires a handover point at or after 10:01:59.999999,
        # while shift B requires 10:00:00 exactly; all four claims are
        # involved in the statements that cannot hold simultaneously.
        self.assertEqual(
            result.conflicting_identifiers, ["E1", "E2", "E3", "E4"]
        )
        # Both shifts keep an internally consistent support interval, but no
        # handover point belongs to both, so the joint support is empty.
        self.assertIsNotNone(result.handover_support["A"])
        self.assertIsNotNone(result.handover_support["B"])
        self.assertIsNone(result.joint_handover_support)

    def testReconcileIndividuallyInfeasibleClaim(self):
        """Tests a claim that no handover point inside the interval supports."""
        events = self._CreateEvents()
        claims = [
            handover_audit.HandoverClaim("E1", "B"),
            handover_audit.HandoverClaim("E2", "A"),
            handover_audit.HandoverClaim("E3", "B"),
            handover_audit.HandoverClaim("E4", "B"),
        ]

        result = handover_audit.HandoverAudit(
            self._CreateHandoverInterval()
        ).Reconcile(events, claims)

        self.assertFalse(result.is_batch_verified)
        self.assertFalse(result.claim_results["E1"].individually_feasible)
        self.assertIsNone(result.claim_results["E1"].support_interval)
        # B still has a shared support interval for its remaining claims.
        self.assertIsNotNone(result.handover_support["B"])

    def testReconcileRejectsInconsistentPartition(self):
        """Tests that each event must be claimed by exactly one shift."""
        audit = handover_audit.HandoverAudit(self._CreateHandoverInterval())
        events = self._CreateEvents()

        with self.assertRaises(ValueError):
            audit.Reconcile(
                events,
                [
                    handover_audit.HandoverClaim("E1", "A"),
                    handover_audit.HandoverClaim("E2", "A"),
                    handover_audit.HandoverClaim("E3", "B"),
                ],
            )

        with self.assertRaises(ValueError):
            audit.Reconcile(
                events,
                [
                    handover_audit.HandoverClaim("E1", "A"),
                    handover_audit.HandoverClaim("E1", "B"),
                    handover_audit.HandoverClaim("E2", "A"),
                    handover_audit.HandoverClaim("E3", "B"),
                    handover_audit.HandoverClaim("E4", "B"),
                ],
            )

        with self.assertRaises(ValueError):
            audit.Reconcile(
                events,
                [
                    handover_audit.HandoverClaim("E1", "C"),
                    handover_audit.HandoverClaim("E2", "A"),
                    handover_audit.HandoverClaim("E3", "B"),
                    handover_audit.HandoverClaim("E4", "B"),
                ],
            )

        with self.assertRaises(ValueError):
            audit.Reconcile(
                events,
                [
                    handover_audit.HandoverClaim("E0", "A"),
                    handover_audit.HandoverClaim("E2", "A"),
                    handover_audit.HandoverClaim("E3", "B"),
                    handover_audit.HandoverClaim("E4", "B"),
                ],
            )

    def testRejectsInvalidHandoverInterval(self):
        """Tests that the handover interval must be a TimeInterval."""
        with self.assertRaises(ValueError):
            handover_audit.HandoverAudit(None)

    def testReconcileSingleShiftBatch(self):
        """Tests a batch claimed entirely by one shift."""
        precise_event = time_interval.TimeInterval(
            handover_audit.SecondPrecisionDateTime(
                2026, 11, 30, 10, 1, 0
            ),
            handover_audit.SecondPrecisionDateTime(
                2026, 11, 30, 10, 1, 0
            ),
        )

        result = handover_audit.HandoverAudit(
            self._CreateHandoverInterval()
        ).Reconcile(
            {"E1": precise_event},
            [handover_audit.HandoverClaim("E1", "A")],
        )

        self.assertTrue(result.is_batch_verified)
        self.assertIsNone(result.handover_support["B"])
        self.assertEqual(
            result.joint_handover_support,
            result.handover_support["A"],
        )

    def testAuditFromJSON(self):
        """Tests the JSON-compatible offline audit entry."""
        json_data = {
            "handover_interval": {
                "start": "2026-11-30 10:00:00",
                "end": "2026-11-30 10:02:00",
            },
            "events": {
                "E1": {
                    "start": "2026-11-30 09:59:00",
                    "end": "2026-11-30 09:59:59.999999",
                },
                "E2": {
                    "start": "2026-11-30 10:00:00",
                    "end": "2026-11-30 10:00:59.999999",
                },
                "E3": {
                    "start": "2026-11-30 10:01:00",
                    "end": "2026-11-30 10:01:59.999999",
                },
                "E4": {
                    "start": "2026-11-30 10:03:30",
                    "end": "2026-11-30 10:03:30",
                },
            },
            "claims": [
                {"event": "E1", "shift": "A"},
                {"event": "E2", "shift": "B"},
                {"event": "E3", "shift": "A"},
                {"event": "E4", "shift": "B"},
            ],
        }

        output = handover_audit.AuditFromJSON(json_data)

        self.assertFalse(output["is_batch_verified"])
        self.assertEqual(
            output["conflicting_identifiers"], ["E1", "E2", "E3", "E4"]
        )
        self.assertIsNone(output["joint_handover_support"])
        self.assertEqual(len(output["claims"]), 4)
        self.assertTrue(
            all(claim["individually_feasible"] for claim in output["claims"])
        )

        # The output must be JSON serializable for the offline entry point.
        json.dumps(output)

    def testAuditFromJSONRejectsMalformedInput(self):
        """Tests that malformed JSON input is rejected."""
        with self.assertRaises(ValueError):
            handover_audit.AuditFromJSON(None)

        with self.assertRaises(ValueError):
            handover_audit.AuditFromJSON({})

        with self.assertRaises(ValueError):
            handover_audit.AuditFromJSON(
                {
                    "handover_interval": {
                        "start": "2026-11-30 10:00:00",
                        "end": "not-a-date",
                    },
                    "events": {
                        "E1": {
                            "start": "2026-11-30 09:59:00",
                            "end": "2026-11-30 09:59:59",
                        }
                    },
                    "claims": [{"event": "E1", "shift": "A"}],
                }
            )


if __name__ == "__main__":
    unittest.main()
