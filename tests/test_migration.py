"""Tests for dns.migration and the examples/migration_preview CLI.

The canonical scenario mirrors the task brief: a test zone is partially
migrated to a partner review zone; two records that look like local-name
changes diverge because one alias closure stays disclosable (public package)
while the other reaches a confidential operations zone (internal audit list).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

import dns.migration as migration
import dns.rdatatype
import dns.name
import dns.zone

REPO_ROOT = Path(__file__).resolve().parent.parent
EXAMPLE_SCRIPT = REPO_ROOT / "examples" / "migration_preview.py"

SOURCE_ORIGIN = "testlab.example."
TARGET_ORIGIN = "partner-review.example."
PROTECTED_ZONE = "ops-secret.internal"

CANONICAL_ZONE = """\
$ORIGIN testlab.example.
$TTL 300
@          IN SOA  ns1.testlab.example. ops.testlab.example. 2026120601 7200 3600 1209600 300
@          IN NS   ns1
ns1        IN A    198.51.100.10
portal     IN CNAME app
app        IN A    198.51.100.30
app        IN AAAA 2001:db8::30
www        IN A    198.51.100.20
web        IN CNAME www
docs       IN CNAME docs-cdn
docs-cdn   IN CNAME cdn.public-cdn.example.
ops-portal IN CNAME ops-app
ops-app    IN CNAME bastion.ops-secret.internal.
monitor    IN CNAME monitor.ops-secret.internal.
"""

CANONICAL_SEEDS = [
    migration.Seed("portal", "CNAME"),
    migration.Seed("ops-portal", "CNAME"),
    migration.Seed("web", "CNAME"),
    migration.Seed("www", "A"),
    migration.Seed("docs", "CNAME"),
    migration.Seed("monitor", "CNAME"),
]

#: Names that must never appear in the public package output.
FORBIDDEN_PUBLIC_NAMES = [
    "ops-secret.internal",
    "bastion.ops-secret.internal",
    "monitor.ops-secret.internal",
    "ops-portal",
    "ops-app",
]


def build_canonical_preview(seeds=None, protected=None):
    zone = dns.zone.from_text(CANONICAL_ZONE, origin=SOURCE_ORIGIN, relativize=True)
    return migration.build_preview(
        zone,
        CANONICAL_SEEDS if seeds is None else seeds,
        TARGET_ORIGIN,
        [PROTECTED_ZONE] if protected is None else protected,
    )


@pytest.fixture(scope="module")
def preview():
    return build_canonical_preview()


def test_two_lookalike_records_split_into_public_and_audit(preview):
    by_seed = {item.seed_owner.to_text(): item for item in preview.items}

    public_spotlight = by_seed["portal.testlab.example."]
    audit_spotlight = by_seed["ops-portal.testlab.example."]

    assert public_spotlight.status is migration.Disposition.PUBLIC
    assert public_spotlight.audit_id is None
    assert audit_spotlight.status is migration.Disposition.AUDIT
    assert audit_spotlight.audit_id == "AUDIT-001"

    assert [entry.audit_id for entry in preview.audit_entries] == [
        "AUDIT-001",
        "AUDIT-002",
    ]
    assert preview.audit_entries[0].seed_owner == "ops-portal.testlab.example."
    assert preview.audit_entries[1].seed_owner == "monitor.testlab.example."

    assert len(preview.public_items) == 4
    assert len(preview.audit_items) == 2
    assert len(preview.public_records) == 7


def test_relative_owner_and_relative_target_are_rebound(preview):
    by_seed = {item.seed_owner.to_text(): item for item in preview.items}
    portal = by_seed["portal.testlab.example."]

    expected_owner = dns.name.from_text("portal.partner-review.example.")
    expected_target = dns.name.from_text("app.partner-review.example.")
    assert portal.rebound_seed_owner == expected_owner

    bindings = {binding.source.to_text(): binding for binding in portal.bindings}
    owner_binding = bindings["portal.testlab.example."]
    assert owner_binding.rebound == expected_owner
    assert owner_binding.mode == migration.MODE_IN_ZONE

    target_binding = bindings["app.testlab.example."]
    assert target_binding.mode == migration.MODE_RELATIVE
    assert target_binding.rebound == expected_target

    cname_records = [
        record for record in portal.records if record.rdtype == dns.rdatatype.CNAME
    ]
    assert len(cname_records) == 1
    record = cname_records[0]
    assert record.owner == expected_owner
    assert record.rdata.target == expected_target
    assert record.zone_line().startswith(
        "portal.partner-review.example. 300 IN CNAME app.partner-review.example."
    )


def test_closure_collects_supplementary_records_and_chain_hops(preview):
    zone_text = preview.render_public_zone()

    assert "app.partner-review.example. 300 IN A 198.51.100.30" in zone_text
    assert "app.partner-review.example. 300 IN AAAA 2001:db8::30" in zone_text

    assert (
        "docs.partner-review.example. 300 IN CNAME " "docs-cdn.partner-review.example."
    ) in zone_text
    assert (
        "docs-cdn.partner-review.example. 300 IN CNAME " "cdn.public-cdn.example."
    ) in zone_text

    assert zone_text.count("www.partner-review.example. 300 IN A 198.51.100.20") == 1


def test_public_output_never_contains_internal_audit_names(preview):
    zone_text = preview.render_public_zone()
    manifest_text = preview.render_public_manifest()
    public_text = zone_text + manifest_text

    for forbidden in FORBIDDEN_PUBLIC_NAMES:
        assert forbidden not in public_text, f"leaked sensitive name: {forbidden}"

    for required in [
        "portal.partner-review.example.",
        "app.partner-review.example.",
        "198.51.100.30",
        "2001:db8::30",
        "docs-cdn.partner-review.example.",
        "cdn.public-cdn.example.",
    ]:
        assert required in public_text

    preview.assert_public_clean()

    manifest = json.loads(manifest_text)
    assert manifest["counts"]["public_items"] == 4
    assert manifest["counts"]["audit_items_pending_internal_review"] == 2
    assert "protected_zones" not in manifest
    assert all(item["status"] == "public" for item in manifest["items"])


def test_audit_manifest_keeps_real_names_but_redacts_summary(preview):
    audit_text = preview.render_audit_manifest()
    audit = json.loads(audit_text)

    assert audit["classification"] == "internal-audit"
    assert audit["protected_zones"] == [PROTECTED_ZONE + "."]
    entries = audit["entries"]
    assert [entry["audit_id"] for entry in entries] == ["AUDIT-001", "AUDIT-002"]

    first = entries[0]
    assert first["seed_owner"] == "ops-portal.testlab.example."
    assert first["seed_rdtype"] == "CNAME"
    assert first["protected_zones"] == [PROTECTED_ZONE + "."]
    assert first["blocked_names"] == ["bastion.ops-secret.internal."]

    referenced = [hop["referenced"] for hop in first["chain"]]
    assert "ops-app.testlab.example." in referenced
    assert "bastion.ops-secret.internal." in referenced

    assert "ops-secret" not in first["public_summary"]
    assert "ops-portal" not in first["public_summary"]
    assert "REDACTED_INTERNAL_" in first["public_summary"]

    assert "bastion.ops-secret.internal." in audit_text
    assert "ops-app.testlab.example." in audit_text
    assert "monitor.ops-secret.internal." in audit_text


def test_generated_public_zone_parses_and_resolves_closure(preview):
    target_name = dns.name.from_text(TARGET_ORIGIN)
    public_zone = dns.zone.from_text(
        preview.render_public_zone(),
        origin=TARGET_ORIGIN,
        relativize=True,
        check_origin=False,
    )

    portal_cname = public_zone.get_rdataset("portal", dns.rdatatype.CNAME)[0]
    assert migration.canonical_name(
        portal_cname.target, target_name
    ) == dns.name.from_text("app.partner-review.example.")

    app_a = public_zone.get_rdataset("app", dns.rdatatype.A)[0]
    assert app_a.address == "198.51.100.30"
    app_aaaa = public_zone.get_rdataset("app", dns.rdatatype.AAAA)[0]
    assert app_aaaa.address == "2001:db8::30"

    docs_cname = public_zone.get_rdataset("docs", dns.rdatatype.CNAME)[0]
    assert migration.canonical_name(
        docs_cname.target, target_name
    ) == dns.name.from_text("docs-cdn.partner-review.example.")
    docs_cdn_cname = public_zone.get_rdataset("docs-cdn", dns.rdatatype.CNAME)[0]
    assert docs_cdn_cname.target == dns.name.from_text("cdn.public-cdn.example.")


def test_protected_policy_suffix_matching():
    policy = migration.DisclosurePolicy.create([PROTECTED_ZONE])
    zone_name = dns.name.from_text(PROTECTED_ZONE)
    assert (
        policy.protected_zone_for(dns.name.from_text("bastion.ops-secret.internal."))
        == zone_name
    )
    assert (
        policy.protected_zone_for(dns.name.from_text("api.ops-secret.internal."))
        == zone_name
    )
    assert policy.protected_zone_for(dns.name.from_text("ops-secret.example.")) is None

    relative_policy = migration.DisclosurePolicy(
        protected_zones=(dns.name.Name([b"relative"]),)
    )
    with pytest.raises(migration.MigrationError):
        migration._absolute_name(relative_policy.protected_zones[0], "protected zone")


def test_cname_loop_terminates_and_is_public_without_policy():
    zone_text = "$ORIGIN loop.example.\n" "$TTL 300\n" "a IN CNAME b\n" "b IN CNAME a\n"
    zone = dns.zone.from_text(zone_text, origin="loop.example.", check_origin=False)
    preview = migration.build_preview(zone, ["a"], "target.example.", [])
    item = preview.items[0]
    assert item.status is migration.Disposition.PUBLIC
    owners = {hop.owner.to_text() for hop in item.hops}
    assert {"a.loop.example.", "b.loop.example."} <= owners
    assert len(item.records) == 2


def test_missing_seed_and_wrong_rdtype_raise():
    zone = dns.zone.from_text(CANONICAL_ZONE, origin=SOURCE_ORIGIN)
    with pytest.raises(migration.MigrationError):
        migration.build_preview(zone, ["ghost"], TARGET_ORIGIN, PROTECTED_ZONE)
    with pytest.raises(migration.MigrationError):
        migration.build_preview(
            zone,
            [migration.Seed("portal", "A")],
            TARGET_ORIGIN,
            PROTECTED_ZONE,
        )


def test_without_protected_policy_confidential_target_is_preserved_external():
    preview = build_canonical_preview(
        seeds=[migration.Seed("ops-portal", "CNAME")], protected=[]
    )
    item = preview.items[0]
    assert item.status is migration.Disposition.PUBLIC
    zone_text = preview.render_public_zone()
    assert (
        "ops-app.partner-review.example. 300 IN CNAME " "bastion.ops-secret.internal."
    ) in zone_text


def test_leak_scanner_and_redaction_helpers():
    leaks = migration.find_sensitive_leaks(
        "route to bastion.ops-secret.internal. now",
        {"bastion.ops-secret.internal."},
    )
    assert leaks == ["bastion.ops-secret.internal"]
    assert migration.find_sensitive_leaks("clean public output", {"x.internal."}) == []

    redacted = migration.redact_text(
        "a.ops-secret.internal. and ops-secret.internal.",
        {
            "ops-secret.internal.": "ZONE_TOKEN",
            "a.ops-secret.internal.": "HOST_TOKEN",
        },
    )
    assert "HOST_TOKEN" in redacted
    assert "ZONE_TOKEN" in redacted
    assert "ops-secret" not in redacted


def run_cli(*args):
    env = {**os.environ, "PYTHONPATH": str(REPO_ROOT)}
    return subprocess.run(
        [sys.executable, str(EXAMPLE_SCRIPT), *args],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )


def test_cli_bundled_scenario_writes_partitioned_artifacts(tmp_path):
    out_dir = tmp_path / "preview"
    proc = run_cli("--output-dir", str(out_dir))
    assert proc.returncode == 0, proc.stderr + proc.stdout

    zone_file = out_dir / "public_package.zone"
    manifest_file = out_dir / "public_manifest.json"
    audit_file = out_dir / "audit_list.json"
    report_file = out_dir / "audit_report.md"
    assert all(
        path.exists() for path in (zone_file, manifest_file, audit_file, report_file)
    )

    zone_text = zone_file.read_text(encoding="utf-8")
    manifest_text = manifest_file.read_text(encoding="utf-8")
    report_text = report_file.read_text(encoding="utf-8")
    audit_text = audit_file.read_text(encoding="utf-8")

    for forbidden in FORBIDDEN_PUBLIC_NAMES:
        assert forbidden not in zone_text
        assert forbidden not in manifest_text

    audit = json.loads(audit_text)
    assert [entry["audit_id"] for entry in audit["entries"]] == [
        "AUDIT-001",
        "AUDIT-002",
    ]
    assert "bastion.ops-secret.internal." in audit_text

    assert "内审" in report_text
    assert "公开包" in report_text
    assert "AUDIT-001" in report_text
    assert "ops-portal.testlab.example." in report_text

    assert "AUDIT-001" in proc.stdout
    assert "泄漏守卫: 通过" in proc.stdout


def test_cli_custom_zone_and_plan(tmp_path):
    zone_text = (
        "$ORIGIN demo.example.\n"
        "$TTL 60\n"
        "pub      IN CNAME pub-a\n"
        "pub-a    IN A     192.0.2.10\n"
        "hid      IN CNAME srv.secret.example.\n"
    )
    zone_file = tmp_path / "custom.zone"
    zone_file.write_text(zone_text, encoding="utf-8")
    plan_file = tmp_path / "plan.json"
    plan_file.write_text(
        json.dumps(
            {
                "source_origin": "demo.example.",
                "target_origin": "partner.example.",
                "protected_zones": ["secret.example."],
                "seeds": [
                    {"owner": "pub", "rdtype": "CNAME"},
                    {"owner": "hid", "rdtype": "CNAME"},
                ],
            }
        ),
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    proc = run_cli(
        "--zone-file",
        str(zone_file),
        "--plan-file",
        str(plan_file),
        "--output-dir",
        str(out_dir),
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout

    public_zone = (out_dir / "public_package.zone").read_text(encoding="utf-8")
    assert "pub.partner.example. 60 IN CNAME pub-a.partner.example." in public_zone
    assert "pub-a.partner.example. 60 IN A 192.0.2.10" in public_zone
    assert "secret.example" not in public_zone
    assert "srv.secret.example" not in public_zone

    audit = json.loads((out_dir / "audit_list.json").read_text(encoding="utf-8"))
    assert len(audit["entries"]) == 1
    assert audit["entries"][0]["seed_owner"] == "hid.demo.example."
    assert audit["entries"][0]["blocked_names"] == ["srv.secret.example."]


def test_cli_bad_seed_returns_error_without_artifacts(tmp_path):
    plan_file = tmp_path / "bad-plan.json"
    plan_file.write_text(
        json.dumps(
            {
                "source_origin": SOURCE_ORIGIN,
                "target_origin": TARGET_ORIGIN,
                "protected_zones": [PROTECTED_ZONE],
                "seeds": [{"owner": "does-not-exist", "rdtype": "A"}],
            }
        ),
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    proc = run_cli(
        "--plan-file",
        str(plan_file),
        "--output-dir",
        str(out_dir),
    )
    assert proc.returncode == 1
    assert "not present in source zone" in proc.stderr
    assert not (out_dir / "public_package.zone").exists()
