import json
import unittest

from taxii2client.forensics import (
    INSUFFICIENT,
    NEW_VERSION,
    PAGINATION,
    RETRY,
    finding_to_dict,
    load_records,
    replay,
)

OBJECT_ID = "indicator--252c7c11-daf2-42bd-843b-be65edca9f61"
URL = "https://example.com/api1/collections/collection/objects/"


def record(
    sequence,
    timestamp,
    request_id,
    connection_id,
    version,
    params=None,
    range_header=None,
    status=200,
):
    headers = {"X-Request-ID": request_id}
    if range_header:
        headers["Range"] = range_header
    return {
        "sequence": sequence,
        "timestamp": timestamp,
        "method": "GET",
        "url": URL,
        "request_headers": headers,
        "connection_id": connection_id,
        "params": params or {},
        "status": status,
        "response": {
            "objects": [
                {
                    "id": OBJECT_ID,
                    "modified": version,
                }
            ]
        },
    }


class ForensicsTests(unittest.TestCase):
    def test_accepts_wrapped_json_and_ignores_single_occurrence(self):
        records = [
            record(
                1,
                "2026-11-30T09:00:00Z",
                "req-once",
                "conn-1",
                "2026-11-29T00:00:00Z",
                params={"limit": "50", "next": "page-0"},
            )
        ]

        loaded = load_records(json.dumps({"records": records}))

        self.assertEqual(loaded, records)
        self.assertEqual(replay(loaded), [])

    def test_reused_request_id_with_different_connection_remains_ambiguous(self):
        records = [
            record(
                1,
                "2026-11-30T11:00:00Z",
                "req-shared",
                "conn-1",
                "2026-11-29T00:00:00Z",
                params={"limit": "50", "next": "page-1"},
            ),
            record(
                2,
                "2026-11-30T11:01:00Z",
                "req-shared",
                "conn-2",
                "2026-11-29T00:00:00Z",
                params={"limit": "50", "next": "page-1"},
            ),
        ]

        findings = replay(records)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].classification, INSUFFICIENT)
        self.assertIn(
            "client retry after connection re-establishment remains possible",
            findings[0].alternatives,
        )
        self.assertIn(
            "independent server-side request carrying a propagated correlation ID remains possible",
            findings[0].alternatives,
        )

    def test_reused_request_id_with_different_page_remains_ambiguous(self):
        records = [
            record(
                1,
                "2026-11-30T12:00:00Z",
                "req-shared",
                "conn-1",
                "2026-11-29T00:00:00Z",
                params={"limit": "50", "next": "page-1"},
            ),
            record(
                2,
                "2026-11-30T12:01:00Z",
                "req-shared",
                "conn-1",
                "2026-11-29T00:00:00Z",
                params={"limit": "50", "next": "page-2"},
            ),
        ]

        findings = replay(records)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].classification, INSUFFICIENT)
        self.assertEqual(
            findings[0].alternatives,
            [
                "client retry after connection re-establishment remains possible",
                "independent server-side request carrying a propagated correlation ID remains possible",
            ],
        )

    def test_replays_three_distinct_causes_and_one_truncated_observation(self):
        records = [
            record(
                1,
                "2026-11-30T10:00:00Z",
                "req-retry",
                "conn-1",
                "2026-11-29T00:00:00Z",
                params={"limit": "50", "next": "page-1"},
                status=503,
            ),
            record(
                2,
                "2026-11-30T10:00:01Z",
                "req-retry",
                "conn-1",
                "2026-11-29T00:00:00Z",
                params={"limit": "50", "next": "page-1"},
            ),
            record(
                3,
                "2026-11-30T10:01:00Z",
                "req-page-a",
                "conn-1",
                "2026-11-29T00:00:00Z",
                params={"limit": "50", "next": "page-2"},
            ),
            record(
                4,
                "2026-11-30T10:02:00Z",
                "req-page-b",
                "conn-1",
                "2026-11-29T00:00:00Z",
                params={"limit": "50", "next": "page-2"},
            ),
            record(
                5,
                "2026-11-30T10:03:00Z",
                "req-version-old",
                "conn-1",
                "2026-11-29T00:00:00Z",
                params={"limit": "50", "next": "page-3"},
            ),
            record(
                6,
                "2026-11-30T10:04:00Z",
                "req-version-new",
                "conn-2",
                "2026-11-30T09:00:00Z",
                params={"limit": "50", "next": "page-4"},
            ),
            {
                "sequence": 7,
                "timestamp": "2026-11-30T10:05:00Z",
                "request_headers": {"X-Request-ID": "req-truncated"},
                "response": {
                    "objects": [
                        {
                            "id": OBJECT_ID,
                        }
                    ]
                },
            },
        ]

        findings = replay(load_records(json.dumps(records)))
        classifications = [finding.classification for finding in findings]
        serialized = [finding_to_dict(finding) for finding in findings]

        self.assertEqual(
            classifications,
            [RETRY, PAGINATION, NEW_VERSION, INSUFFICIENT],
        )
        self.assertEqual(
            [finding.object_id for finding in findings],
            [OBJECT_ID] * 4,
        )
        self.assertEqual(len(serialized[0]["time_chain"]), 2)
        self.assertEqual(len(serialized[1]["time_chain"]), 2)
        self.assertEqual(len(serialized[2]["time_chain"]), 2)
        self.assertTrue(findings[3].alternatives)

    def test_v20_range_header_identifies_retry_window(self):
        records = [
            record(
                1,
                "2026-11-30T13:00:00Z",
                "req-v20",
                "conn-1",
                "2026-11-29T00:00:00Z",
                range_header="items=0-49",
                status=406,
            ),
            record(
                2,
                "2026-11-30T13:00:01Z",
                "req-v20",
                "conn-1",
                "2026-11-29T00:00:00Z",
                range_header="items=0-49",
            ),
        ]

        findings = replay(records)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].classification, RETRY)
        self.assertIn(
            "page marker or Range window is unchanged",
            findings[0].evidence,
        )


if __name__ == "__main__":
    unittest.main()
