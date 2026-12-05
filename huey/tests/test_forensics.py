import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import timedelta, timezone
from pathlib import Path

from huey.forensics import ReviewSession, build_review
from huey.forensics.case_data import (
    CASE_ID,
    DIGEST_T1_ALTERNATIVE,
    DIGEST_T1_CORROBORATED,
    ITEM_CONFIDENTIAL,
    ITEM_OTHER,
    T1_CONFIDENTIAL,
    T2_REQUEUE,
    T3_REVOKE,
    T4_CHAIN_PARENT,
    T5_CHAIN_CHILD,
    T6_PROXIMITY,
    T7_RETRY,
    T9_SAME_NAME_OTHER,
    WORKER_LONG,
    WORKER_SHORT,
    materialize,
)
from huey.forensics.cli import main as cli_main
from huey.forensics.evidence import (
    load_paths_into_bundle,
    map_phase,
    parse_text_log_line,
)
from huey.forensics.model import EvidenceBundle, parse_timestamp
from huey.forensics.render import render_markdown

REPO_ROOT = Path(__file__).resolve().parents[2]


def finding_map(report):
    return {finding.id: finding for finding in report.findings}


def case_map(report):
    return {case["case_id"]: case for case in report.cases}


class TimestampAndParserTests(unittest.TestCase):
    def test_parse_timestamp_forms(self):
        self.assertEqual(
            parse_timestamp("2026-12-04T08:05:00+08:00").isoformat(),
            "2026-12-04T08:05:00+08:00",
        )
        self.assertEqual(
            parse_timestamp("2026-12-04T00:00:00Z").utcoffset(),
            timezone.utc.utcoffset(None),
        )
        naive = parse_timestamp("2026-12-04 08:05:00")
        self.assertEqual(naive.utcoffset(), timedelta(hours=8))
        epoch = int(parse_timestamp("2026-12-04T00:00:00+08:00").timestamp())
        self.assertEqual(
            parse_timestamp(epoch).isoformat(), "2026-12-04T00:00:00+08:00"
        )
        self.assertEqual(
            parse_timestamp(epoch * 1000).isoformat(), "2026-12-04T00:00:00+08:00"
        )
        self.assertIsNone(parse_timestamp("not-a-timestamp"))
        self.assertIsNone(parse_timestamp(None))

    def test_text_log_line_parser(self):
        line = (
            "2026-12-04T08:06:38.902+08:00 INFO huey.consumer complete "
            "task_id=11111111-1111-4111-8111-111111111101 "
            "name=process_confidential_brief "
            "result_digest=sha256:abc item_id=CONF-2026-1204-007"
        )
        record = parse_text_log_line(line)
        self.assertEqual(record["event"], "complete")
        self.assertEqual(record["task_id"], T1_CONFIDENTIAL)
        self.assertEqual(record["name"], "process_confidential_brief")
        self.assertEqual(record["item_id"], ITEM_CONFIDENTIAL)

        banner = (
            "2026-12-04T08:04:50.113+08:00 INFO huey.consumer Worker "
            "worker-short-7f3a (pid=8123) on worker-node-3 starting"
        )
        banner_record = parse_text_log_line(banner)
        self.assertEqual(banner_record["worker_id"], WORKER_SHORT)
        self.assertEqual(banner_record["pid"], 8123)
        self.assertEqual(banner_record["host"], "worker-node-3")

    def test_phase_aliases(self):
        self.assertEqual(map_phase("executed"), "complete")
        self.assertEqual(map_phase("cancelled"), "canceled")
        self.assertEqual(map_phase("rate-limited"), "rate_limited")
        self.assertEqual(map_phase("re-queued"), "requeued")
        self.assertIsNone(map_phase("something-unknown"))


class CanonicalCaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.roots = materialize(Path(self.tmp.name) / "evidence")
        self.session = ReviewSession.start(
            [self.roots["batch-1"]], batch_id="batch-1", case_id=CASE_ID
        )
        self.report1 = self.session.report
        self.assertIsNotNone(self.report1)

    def stage_batch2(self):
        self.delta2 = self.session.ingest_paths(
            [self.roots["batch-2"]], batch_id="batch-2"
        )
        self.report2 = self.session.report
        self.assertIsNotNone(self.report2)

    def stage_batch3(self):
        self.stage_batch2()
        self.delta3 = self.session.ingest_paths(
            [self.roots["batch-3"]], batch_id="batch-3"
        )
        self.report3 = self.session.report
        self.assertIsNotNone(self.report3)

    def test_batch1_statuses_and_pending_rule(self):
        cases = case_map(self.report1)
        self.assertEqual(cases[T1_CONFIDENTIAL]["status"], "execution_pending")
        self.assertEqual(
            cases[T1_CONFIDENTIAL]["status_reason"],
            "dequeue_without_execution_evidence",
        )
        self.assertIsNone(cases[T1_CONFIDENTIAL]["completed_at"])

        self.assertEqual(cases[T2_REQUEUE]["status"], "execution_pending")
        self.assertEqual(
            cases[T2_REQUEUE]["status_reason"], "dequeue_and_requeue_without_execution"
        )
        self.assertIsNone(cases[T2_REQUEUE]["completed_at"])

        self.assertEqual(cases[T3_REVOKE]["status"], "revoked")
        self.assertEqual(cases[T4_CHAIN_PARENT]["status"], "completed")
        self.assertEqual(cases[T5_CHAIN_CHILD]["status"], "completed")
        self.assertEqual(cases[T7_RETRY]["status"], "failed")
        self.assertEqual(len(cases[T7_RETRY]["attempts"]), 2)
        self.assertEqual(
            cases["88888888-8888-4888-8888-888888888808"]["status"], "execution_pending"
        )
        self.assertNotIn(T9_SAME_NAME_OTHER, cases)
        self.assertTrue(self.report1.citation_check["valid"])

    def test_planned_time_is_never_completion(self):
        t1 = case_map(self.report1)[T1_CONFIDENTIAL]
        planned = {item["at"] for item in t1["planned_times"]}
        self.assertIn("2026-12-04T08:05:00+08:00", planned)
        self.assertIsNone(t1["completed_at"])
        t8 = case_map(self.report1)["88888888-8888-4888-8888-888888888808"]
        self.assertIsNone(t8["completed_at"])
        # The schedule-only node is explicitly role=planned.
        schedule_nodes = [n for n in t8["nodes"] if n["phase"] == "scheduled"]
        self.assertEqual(len(schedule_nodes), 1)
        self.assertEqual(schedule_nodes[0]["time_role"], "planned")

    def test_multiple_result_candidates_kept_open(self):
        findings = finding_map(self.report1)
        rk = findings["RK:" + T1_CONFIDENTIAL]
        self.assertEqual(rk.status, "ambiguous")
        self.assertEqual(rk.detail["candidate_count"], 2)
        digests = {candidate["digest"] for candidate in rk.detail["candidates"]}
        self.assertEqual(digests, {DIGEST_T1_CORROBORATED, DIGEST_T1_ALTERNATIVE})
        self.assertEqual(rk.detail["corroborated_candidate_fids"], [])
        # Every candidate carries its own evidence citation.
        for candidate in rk.detail["candidates"]:
            self.assertIn(candidate["fid"], self.report1.evidence_index)
            self.assertTrue(candidate["cite"])

    def test_batch1_attribution_is_only_dequeue(self):
        findings = finding_map(self.report1)
        attr_short = findings["AT:worker:%s::%s" % (WORKER_SHORT, ITEM_CONFIDENTIAL)]
        self.assertEqual(attr_short.detail["verdict"], "dequeued_only")
        self.assertEqual(attr_short.status, "pending")
        self.assertNotIn(
            "AT:worker:%s::%s" % (WORKER_LONG, ITEM_CONFIDENTIAL), findings
        )

    def test_retry_revocation_chain_links(self):
        links = self.report1.links
        retry_links = [
            link
            for link in links
            if link["type"] == "retry" and link["subject"] == T7_RETRY
        ]
        self.assertEqual(len(retry_links), 1)
        self.assertTrue(retry_links[0]["proven"])
        self.assertEqual(
            retry_links[0]["detail"]["planned_at"], "2026-12-04T09:00:33+08:00"
        )

        revocation = [
            link
            for link in links
            if link["type"] == "revocation" and link["target"] == T3_REVOKE
        ]
        self.assertEqual(len(revocation), 1)
        self.assertTrue(revocation[0]["proven"])
        self.assertTrue(
            any(
                "revocations.jsonl:L1" in ref_cite
                for ref in revocation[0]["evidence_refs"]
                for ref_cite in [self.report1.evidence_index[ref]["cite"]]
            )
        )

        chain = [
            link
            for link in links
            if link["type"] == "chain"
            and link["subject"] == T4_CHAIN_PARENT
            and link["target"] == T5_CHAIN_CHILD
        ]
        self.assertEqual(len(chain), 1)
        self.assertTrue(chain[0]["proven"])
        self.assertEqual(chain[0]["detail"]["basis"], "explicit_correlation_key")

        proximity = [
            candidate
            for candidate in self.report1.possible_chains
            if candidate["parent_case"] == T4_CHAIN_PARENT
            and candidate["child_case"] == T6_PROXIMITY
        ]
        self.assertEqual(len(proximity), 1)
        self.assertEqual(
            proximity[0]["reason"], "temporal_proximity_without_correlation"
        )
        self.assertFalse(
            any(
                link["type"] == "chain" and link["target"] == T6_PROXIMITY
                for link in links
            )
        )

    def test_batch2_unrelated_same_name_record_does_not_attribute(self):
        self.stage_batch2()
        cases2 = case_map(self.report2)
        self.assertEqual(cases2[T1_CONFIDENTIAL]["status"], "execution_pending")
        self.assertEqual(cases2[T9_SAME_NAME_OTHER]["status"], "completed")

        findings2 = finding_map(self.report2)
        same_name = findings2["AT:worker:%s::%s" % (WORKER_LONG, ITEM_CONFIDENTIAL)]
        self.assertEqual(same_name.detail["verdict"], "same_name_unrelated")
        self.assertEqual(same_name.status, "pending")
        comparison = same_name.detail["comparison"]
        self.assertEqual(comparison["incident_task_id"], T1_CONFIDENTIAL)
        self.assertEqual(comparison["other_task_id"], T9_SAME_NAME_OTHER)
        self.assertEqual(comparison["other_item_refs"], [ITEM_OTHER])

        own_item = findings2["AT:worker:%s::%s" % (WORKER_LONG, ITEM_OTHER)]
        self.assertEqual(own_item.status, "proven")

        self.assertIn(
            "AT:worker:%s::%s" % (WORKER_LONG, ITEM_CONFIDENTIAL),
            self.delta2.new_findings,
        )
        self.assertIn("TS:" + T9_SAME_NAME_OTHER, self.delta2.new_findings)
        self.assertTrue(self.report2.citation_check["valid"])

    def test_batch3_local_update_resolves_confidential_attribution(self):
        self.stage_batch3()
        cases3 = case_map(self.report3)
        self.assertEqual(cases3[T1_CONFIDENTIAL]["status"], "completed")
        self.assertEqual(
            cases3[T1_CONFIDENTIAL]["completed_at"], "2026-12-04T08:06:38.902000+08:00"
        )

        findings3 = finding_map(self.report3)
        attr_short = findings3["AT:worker:%s::%s" % (WORKER_SHORT, ITEM_CONFIDENTIAL)]
        self.assertEqual(attr_short.status, "proven")
        self.assertEqual(attr_short.detail["verdict"], "proven")
        self.assertTrue(
            any(
                "worker-short-7f3a.partial.log:L4"
                in self.report3.evidence_index[ref]["cite"]
                for ref in attr_short.evidence_refs
            )
        )

        rk = findings3["RK:" + T1_CONFIDENTIAL]
        self.assertEqual(rk.status, "proven")
        self.assertEqual(len(rk.detail["corroborated_candidate_fids"]), 1)
        corroborated = next(
            candidate
            for candidate in rk.detail["candidates"]
            if candidate["fid"] in rk.detail["corroborated_candidate_fids"]
        )
        self.assertEqual(corroborated["digest"], DIGEST_T1_CORROBORATED)
        self.assertEqual(len(rk.detail["candidates"]), 2)

        ts_t1 = findings3["TS:" + T1_CONFIDENTIAL]
        self.assertEqual(ts_t1.status, "proven")
        updates = {change["id"]: change for change in self.delta3.updated_findings}
        self.assertEqual(updates["TS:" + T1_CONFIDENTIAL]["before_status"], "pending")
        self.assertEqual(updates["TS:" + T1_CONFIDENTIAL]["after_status"], "proven")
        self.assertIn("AT:worker:%s::%s" % (WORKER_SHORT, ITEM_CONFIDENTIAL), updates)
        self.assertIn("GAP:worker:" + WORKER_SHORT, self.delta3.resolved_findings)
        self.assertIsNone(findings3.get("GAP:worker:" + WORKER_SHORT))
        self.assertTrue(ts_t1.history)
        self.assertEqual(ts_t1.history[-1]["batch_id"], "batch-3")

        index = self.report3.evidence_index
        for finding in self.report3.findings:
            for ref in finding.evidence_refs:
                self.assertIn(ref, index)
        for link in self.report3.links:
            for ref in link["evidence_refs"]:
                self.assertIn(ref, index)
        self.assertTrue(self.report3.citation_check["valid"])

    def test_incremental_session_matches_full_rebuild(self):
        self.stage_batch3()
        bundle = EvidenceBundle()
        load_paths_into_bundle(bundle, [self.roots["batch-1"]], "batch-1")
        load_paths_into_bundle(bundle, [self.roots["batch-2"]], "batch-2")
        load_paths_into_bundle(bundle, [self.roots["batch-3"]], "batch-3")
        full_report = build_review(bundle, case_id=CASE_ID)

        def signature(report):
            return (
                {cid: case["status"] for cid, case in case_map(report).items()},
                {finding.id: finding.status for finding in report.findings},
            )

        self.assertEqual(signature(full_report), signature(self.report3))

    def test_state_roundtrip_then_continue(self):
        self.stage_batch2()
        state_path = Path(self.tmp.name) / "review-state.json"
        self.session.save_state(state_path)
        resumed = ReviewSession.load_state(state_path)
        delta = resumed.ingest_paths([self.roots["batch-3"]], batch_id="batch-3")
        report = resumed.report
        self.assertIsNotNone(report)
        self.assertEqual(case_map(report)[T1_CONFIDENTIAL]["status"], "completed")
        updates = {change["id"]: change for change in delta.updated_findings}
        self.assertIn("TS:" + T1_CONFIDENTIAL, updates)
        self.assertTrue((state_path).read_text(encoding="utf-8"))

    def test_markdown_report_includes_citations_and_verdict(self):
        self.stage_batch3()
        markdown = render_markdown(self.report3)
        self.assertIn("Huey 本地时间线复核报告", markdown)
        self.assertIn(T1_CONFIDENTIAL, markdown)
        self.assertIn("worker-long-9c21.jsonl:L1", markdown)
        self.assertIn("same_name_unrelated", markdown)
        self.assertIn("dequeue_and_requeue_without_execution", markdown)
        self.assertIn("证据片段索引", markdown)


class SyntheticRuleTests(unittest.TestCase):
    def _session_with(self, sources):
        session = ReviewSession()
        for source_id, source_kind, records in sources:
            session.ingest_records(records, source_id, source_kind, "batch-1")
        self.assertIsNotNone(session.report)
        return session

    def test_dequeue_requeue_only_stays_pending(self):
        task_id = "t-pending-0001"
        session = self._session_with(
            [
                (
                    "signals.jsonl",
                    "signal_log",
                    [
                        {
                            "ts": "2026-12-04T10:00:00+08:00",
                            "signal": "enqueued",
                            "task_id": task_id,
                            "task_name": "secret_scan",
                        },
                        {
                            "ts": "2026-12-04T10:01:00+08:00",
                            "event": "dequeued",
                            "task_id": task_id,
                            "worker_id": "w-a",
                            "pid": 1,
                            "host": "h1",
                        },
                        {
                            "ts": "2026-12-04T10:02:00+08:00",
                            "event": "requeued",
                            "task_id": task_id,
                            "reason": "worker_crash",
                        },
                    ],
                ),
            ]
        )
        case = case_map(session.report)[task_id]
        self.assertEqual(case["status"], "execution_pending")
        self.assertEqual(case["status_reason"], "dequeue_and_requeue_without_execution")
        self.assertIsNone(case["completed_at"])
        finding = finding_map(session.report)["TS:" + task_id]
        self.assertEqual(finding.status, "pending")

    def test_schedule_entry_is_planned_only(self):
        task_id = "t-planned-0002"
        session = self._session_with(
            [
                (
                    "schedule.json",
                    "schedule_list",
                    [
                        {
                            "task_id": task_id,
                            "task_name": "nightly_backup",
                            "planned_at": "2026-12-04T23:00:00+08:00",
                        },
                    ],
                ),
            ]
        )
        case = case_map(session.report)[task_id]
        self.assertEqual(case["status"], "execution_pending")
        self.assertIsNone(case["completed_at"])
        node = case["nodes"][0]
        self.assertEqual(node["time_role"], "planned")
        self.assertEqual(node["at"], "2026-12-04T23:00:00+08:00")

    def test_result_key_multiple_candidates_with_and_without_corroboration(self):
        task_id = "t-result-0003"
        digest_one = "sha256:d1"
        digest_two = "sha256:d2"
        result_records = [
            {
                "key": task_id,
                "task_id": task_id,
                "result_digest": digest_one,
                "value": {"status": "ok", "v": 1},
            },
            {
                "key": task_id,
                "task_id": task_id,
                "result_digest": digest_two,
                "value": {"status": "ok", "v": 2},
            },
        ]
        ambiguous = self._session_with(
            [("results.json", "result_store", result_records)]
        )
        rk = finding_map(ambiguous.report)["RK:" + task_id]
        self.assertEqual(rk.status, "ambiguous")
        self.assertEqual(rk.detail["candidate_count"], 2)

        corroborated = self._session_with(
            [
                ("results.json", "result_store", result_records),
                (
                    "signals.jsonl",
                    "signal_log",
                    [
                        {
                            "ts": "2026-12-04T11:00:00+08:00",
                            "signal": "complete",
                            "task_id": task_id,
                            "result_digest": digest_one,
                        },
                    ],
                ),
            ]
        )
        rk2 = finding_map(corroborated.report)["RK:" + task_id]
        self.assertEqual(rk2.status, "proven")
        self.assertEqual(len(rk2.detail["corroborated_candidate_fids"]), 1)
        chosen = next(
            c
            for c in rk2.detail["candidates"]
            if c["fid"] in rk2.detail["corroborated_candidate_fids"]
        )
        self.assertEqual(chosen["digest"], digest_one)
        self.assertEqual(len(rk2.detail["candidates"]), 2)

    def test_chain_requires_explicit_correlation(self):
        parent = "t-parent-0004"
        child = "t-child-0005"
        decoy = "t-decoy-0006"
        session = self._session_with(
            [
                (
                    "signals.jsonl",
                    "signal_log",
                    [
                        {
                            "ts": "2026-12-04T12:00:00+08:00",
                            "signal": "complete",
                            "task_id": parent,
                        },
                        {
                            "ts": "2026-12-04T12:00:01+08:00",
                            "signal": "enqueued",
                            "task_id": child,
                            "parent_task_id": parent,
                            "chain_id": "chain-x",
                        },
                        {
                            "ts": "2026-12-04T12:00:01.500+08:00",
                            "signal": "enqueued",
                            "task_id": decoy,
                        },
                    ],
                ),
            ]
        )
        links = session.report.links
        self.assertTrue(
            any(
                link["type"] == "chain"
                and link["proven"]
                and link["subject"] == parent
                and link["target"] == child
                for link in links
            )
        )
        self.assertFalse(
            any(link["type"] == "chain" and link["target"] == decoy for link in links)
        )
        self.assertTrue(
            any(
                c["child_case"] == decoy and c["parent_case"] == parent
                for c in session.report.possible_chains
            )
        )

    def test_revocation_request_without_signal_is_unconfirmed(self):
        task_id = "t-revoke-0007"
        session = self._session_with(
            [
                (
                    "revocations.jsonl",
                    "revocation_registry",
                    [
                        {
                            "ts": "2026-12-04T13:00:00+08:00",
                            "action": "revoke",
                            "revoke_key": "r:" + task_id,
                            "task_id": task_id,
                            "revoke_once": True,
                        },
                    ],
                ),
            ]
        )
        rv = finding_map(session.report)["RV:r:" + task_id]
        self.assertEqual(rv.status, "pending")
        self.assertFalse(rv.detail["proven"])
        self.assertTrue(session.report.issues)

    def test_text_worker_log_source_identity_propagation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "signals.jsonl").write_text(
                json.dumps(
                    {
                        "ts": "2026-12-04T14:00:00+08:00",
                        "signal": "enqueued",
                        "task_id": "t-log-0008",
                        "task_name": "confidential_job",
                        "kwargs": {"item_id": "CONF-TEST-1"},
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            (root / "worker-short.partial.log").write_text(
                "2026-12-04T14:00:01+08:00 INFO huey.consumer Worker "
                "worker-short-x (pid=42) on host-x starting\n"
                "2026-12-04T14:00:02+08:00 INFO huey.consumer executing "
                "task_id=t-log-0008 name=confidential_job item_id=CONF-TEST-1\n"
                "2026-12-04T14:00:03+08:00 INFO huey.consumer complete "
                "task_id=t-log-0008 name=confidential_job item_id=CONF-TEST-1\n",
                encoding="utf-8",
            )
            session = ReviewSession.start([str(root)], batch_id="batch-1")
            report = session.report
            self.assertIsNotNone(report)
            case = case_map(report)["t-log-0008"]
            self.assertEqual(case["status"], "completed")
            attr = finding_map(report)["AT:worker:worker-short-x::CONF-TEST-1"]
            self.assertEqual(attr.status, "proven")


class CLITests(unittest.TestCase):
    def test_cli_build_update_flow(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            roots = materialize(tmp_path / "evidence")
            out = tmp_path / "review"
            out.mkdir()
            rc = cli_main(
                [
                    "build",
                    "-i",
                    str(roots["batch-1"]),
                    "-o",
                    str(out / "r1.json"),
                    "--md",
                    str(out / "r1.md"),
                    "--state",
                    str(out / "state.json"),
                    "--case-id",
                    CASE_ID,
                ]
            )
            self.assertEqual(rc, 0)
            self.assertTrue((out / "r1.json").exists())
            self.assertTrue((out / "r1.md").exists())

            rc = cli_main(
                [
                    "update",
                    "--state",
                    str(out / "state.json"),
                    "--add",
                    str(roots["batch-2"]),
                    "-o",
                    str(out / "r2.json"),
                    "--delta",
                    str(out / "d2.json"),
                ]
            )
            self.assertEqual(rc, 0)

            rc = cli_main(
                [
                    "update",
                    "--state",
                    str(out / "state.json"),
                    "--add",
                    str(roots["batch-3"]),
                    "-o",
                    str(out / "r3.json"),
                    "--md",
                    str(out / "r3.md"),
                    "--delta",
                    str(out / "d3.json"),
                    "--delta-md",
                    str(out / "d3.md"),
                ]
            )
            self.assertEqual(rc, 0)
            delta3 = json.loads((out / "d3.json").read_text(encoding="utf-8"))
            updated = {item["id"] for item in delta3["updated_findings"]}
            self.assertIn("TS:" + T1_CONFIDENTIAL, updated)
            self.assertTrue((out / "d3.md").exists())
            final_report = json.loads((out / "r3.json").read_text(encoding="utf-8"))
            self.assertTrue(final_report["citation_check"]["valid"])

    def test_module_cli_and_example_script_subprocess(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            env = dict(os.environ)
            env["PYTHONPATH"] = str(REPO_ROOT)
            module_proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "huey.forensics",
                    "demo",
                    "--out",
                    str(tmp_path / "module-demo"),
                ],
                cwd=str(REPO_ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=180,
            )
            self.assertEqual(
                module_proc.returncode,
                0,
                module_proc.stdout[-2000:] + module_proc.stderr[-2000:],
            )
            self.assertTrue(
                (tmp_path / "module-demo" / "review" / "report_final.json").exists()
            )

            example = REPO_ROOT / "examples" / "timeline_review_demo.py"
            example_proc = subprocess.run(
                [sys.executable, str(example), "--out", str(tmp_path / "example-demo")],
                cwd=str(REPO_ROOT),
                env=env,
                capture_output=True,
                text=True,
                timeout=180,
            )
            self.assertEqual(
                example_proc.returncode,
                0,
                example_proc.stdout[-2000:] + example_proc.stderr[-2000:],
            )
            self.assertIn("DEMO_OK", example_proc.stdout)
            self.assertTrue(
                (tmp_path / "example-demo" / "review" / "report_final.md").exists()
            )


if __name__ == "__main__":
    unittest.main()
