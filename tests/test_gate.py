# -*- coding: utf-8 -*-

import json

import pytest

from dnfile.gate import evaluate, extract_package, render_text
from dnfile.gate.__main__ import main as gate_main
from dnfile.gate.evaluate import (
    ALLOWED,
    MISSING_INFO,
    PACKAGE_ROOT,
    RETAINED_DECLARATION,
    VIOLATION,
)
from dnfile.gate.policy import AllowRule, Policy
from dnfile.gate.report import to_json
from dnfile.gate.synthetic import AssemblySpec, write_package

DEBUG_MODES = 0x107  # Default | IgnoreSymbolStoreSequencePoints | EnableEditAndContinue | DisableOptimizations
RELEASE_MODES = 0x2  # IgnoreSymbolStoreSequencePoints only


def _debug_core():
    return AssemblySpec(
        name="Contoso.Billing.Core",
        version=(1, 4, 0, 0),
        debugging_modes=DEBUG_MODES,
        assembly_flags=0xC000,
        refs=(
            ("mscorlib", (4, 0, 0, 0)),
            ("Contoso.DevTools.TestHooks", (2, 1, 0, 0)),
        ),
    )


def _release_service():
    return AssemblySpec(
        name="Contoso.Billing.Service",
        version=(1, 4, 0, 0),
        debugging_modes=RELEASE_MODES,
        refs=(
            ("mscorlib", (4, 0, 0, 0)),
            ("Contoso.Billing.Core", (1, 4, 0, 0)),
        ),
    )


@pytest.fixture
def package_dir(tmp_path):
    root = tmp_path / "pkg"
    write_package(root, [_debug_core(), _release_service()])
    return root


def test_extract_debug_evidence(package_dir):
    package = extract_package(package_dir)
    by_name = package.by_name()
    core = by_name["contoso.billing.core"]
    assert core.debuggable_present
    assert core.debugging_modes == DEBUG_MODES
    assert "DebuggableAttribute.DisableOptimizations" in core.debug_signals
    assert "DebuggableAttribute.EnableEditAndContinue" in core.debug_signals
    assert "AssemblyFlags.afEnableJITcompileTracking" in core.debug_signals
    assert [r.name for r in core.declared_refs] == [
        "mscorlib",
        "Contoso.DevTools.TestHooks",
    ]

    service = by_name["contoso.billing.service"]
    assert service.debuggable_present
    assert service.debug_signals == []
    assert service.has_any_build_evidence


def test_same_field_different_policy(package_dir):
    """The same evidence field is a violation under 'release' and allowed
    under 'dev'."""
    package = extract_package(package_dir)

    dev_report = evaluate(package, Policy.dev())
    release_report = evaluate(package, Policy.release())

    assert dev_report.ok
    assert not release_report.ok

    dev_allowed = [f for f in dev_report.allowed if "Billing.Core" in f.subject]
    release_violations = [
        f for f in release_report.violations if "Billing.Core" in f.subject
    ]
    assert len(dev_allowed) == 1
    assert len(release_violations) == 1
    # identical field and evidence, different disposition
    assert dev_allowed[0].field == release_violations[0].field
    assert dev_allowed[0].evidence == release_violations[0].evidence
    assert "DisableOptimizations" in release_violations[0].evidence


def test_allowlist_suppresses_violation_with_reason(package_dir):
    package = extract_package(package_dir)
    policy = Policy.release(
        allow=[
            AllowRule(
                name="Contoso.Billing.Core",
                reason="legacy component, release rebuild scheduled (SEC-1234)",
            )
        ]
    )
    report = evaluate(package, policy)
    assert report.ok
    assert not report.violations
    allowed = [f for f in report.allowed if "Billing.Core" in f.subject]
    assert len(allowed) == 1
    assert allowed[0].kind == ALLOWED
    assert "SEC-1234" in allowed[0].allow_reason


def test_allowlist_version_pin(package_dir):
    package = extract_package(package_dir)
    policy = Policy.release(
        allow=[
            AllowRule(
                name="Contoso.Billing.Core",
                version="9.9.9.9",
                reason="pinned to a different version",
            )
        ]
    )
    report = evaluate(package, policy)
    assert len(report.violations) == 1


def test_missing_info_when_no_build_evidence(tmp_path):
    root = tmp_path / "pkg"
    write_package(
        root,
        [AssemblySpec(name="Contoso.Legacy.Util", version=(0, 9, 0, 0), debuggable=False)],
    )
    report = evaluate(extract_package(root), Policy.release())
    assert report.ok  # missing info is not a confirmed violation
    assert not report.violations
    assert len(report.missing_info) == 1
    finding = report.missing_info[0]
    assert finding.kind == MISSING_INFO
    assert "Contoso.Legacy.Util" in finding.subject
    assert finding.introduced_by == [PACKAGE_ROOT]


def test_introduction_source_attribution(package_dir):
    package = extract_package(package_dir)
    report = evaluate(package, Policy.release())
    core = [f for f in report.violations if "Billing.Core" in f.subject][0]
    assert core.introduced_by == ["Contoso.Billing.Service"]


def test_retained_declaration_is_missing_info_not_violation(package_dir):
    """The packaging stage kept the AssemblyRef to the dev-only TestHooks
    component but did not ship its payload: reported as missing info."""
    package = extract_package(package_dir)
    report = evaluate(package, Policy.release())
    retained = [f for f in report.missing_info if f.kind == RETAINED_DECLARATION]
    assert len(retained) == 1
    assert "Contoso.DevTools.TestHooks" in retained[0].subject
    assert retained[0].introduced_by == ["Contoso.Billing.Core"]
    assert all("TestHooks" not in f.subject for f in report.violations)


def test_retained_declaration_resolved_when_payload_present(tmp_path):
    root = tmp_path / "pkg"
    write_package(
        root,
        [
            _debug_core(),
            AssemblySpec(
                name="Contoso.DevTools.TestHooks",
                version=(2, 1, 0, 0),
                debugging_modes=DEBUG_MODES,
            ),
        ],
    )
    report = evaluate(extract_package(root), Policy.release())
    assert not [f for f in report.missing_info if f.kind == RETAINED_DECLARATION]
    hooks = [f for f in report.violations if "TestHooks" in f.subject]
    assert len(hooks) == 1
    assert hooks[0].introduced_by == ["Contoso.Billing.Core"]


def test_report_rendering_and_json(package_dir):
    package = extract_package(package_dir)
    report = evaluate(package, Policy.release())
    text = render_text(report)
    assert "CONFIRMED VIOLATIONS" in text
    assert "MISSING INFORMATION" in text
    assert "ALLOWED BY POLICY" in text
    parsed = json.loads(to_json(report))
    assert parsed["profile"] == "release"
    assert len(parsed["violations"]) == 1


def test_cli_exit_codes(package_dir, capsys):
    assert gate_main([str(package_dir), "--policy", "release"]) == 1
    assert gate_main([str(package_dir), "--policy", "dev"]) == 0
    assert (
        gate_main([str(package_dir), "--policy", "release", "--format", "json"]) == 1
    )
    out = capsys.readouterr().out
    payload = json.loads(out[out.index("{"):])
    assert payload["violations"]


def test_cli_policy_file(package_dir, tmp_path):
    policy_file = tmp_path / "policy.json"
    policy_file.write_text(
        json.dumps(
            {
                "profile": "release",
                "allow": [
                    {"name": "Contoso.Billing.Core", "reason": "accepted risk"}
                ],
            }
        )
    )
    assert gate_main([str(package_dir), "--policy-file", str(policy_file)]) == 0
