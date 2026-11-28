import json
import socket

import pytest

from rfc3986 import normalize_uri
from rfc3986.normalization_report import Interpretation
from rfc3986.normalization_report import MissingOriginalValueError
from rfc3986.normalization_report import NormalizationCase
from rfc3986.normalization_report import _decode_host_escapes
from rfc3986.normalization_report import _percent_normalize
from rfc3986.normalization_report import build_report
from rfc3986.normalization_report import load_manifest
from rfc3986.normalization_report import main
from rfc3986.normalization_report import strict_normalize_uri

try:
    import idna
except ImportError:  # pragma: no cover - optional dependency
    idna = None


@pytest.mark.parametrize(
    ["original", "expected"],
    [
        ("HTTP://EXAMPLE.COM:80/a/./b/../c", "http://example.com/a/c"),
        ("http://%65xample.com/%7euser", "http://example.com/~user"),
        ("http://example.com/%2e%2e/admin", "http://example.com/admin"),
        ("http://example.com/a%2Fb", "http://example.com/a%2Fb"),
        ("http://example.com", "http://example.com/"),
        ("http://example.com:080/", "http://example.com/"),
        ("http://example.com:8080/", "http://example.com:8080/"),
        ("http://example.com./", "http://example.com/"),
        ("http://user:pass@example.com/", "http://user:pass@example.com/"),
        ("http://[::1]/", "http://[::1]/"),
        ("file:///tmp/x", "file:///tmp/x"),
        ("mailto:user@example.com", "mailto:user@example.com"),
        ("https://example.com?x=%7e#f%7e", "https://example.com/?x=~#f~"),
    ],
)
def test_strict_normalization(original, expected):
    assert strict_normalize_uri(original) == expected


@pytest.mark.parametrize(
    "original",
    [
        "/relative/path",
        "http:///path",
        "http:path-without-authority",
        "http://exa%2Fmple.com/",
        "http://foo:b@r@[::1]:80/get",
        "http://example.com:99999/",
        "http://./",
        "http://user@/path",
    ],
)
def test_strict_normalization_rejects_ambiguous_inputs(original):
    with pytest.raises(ValueError):
        strict_normalize_uri(original)


@pytest.mark.skipif(idna is None, reason="requires the optional idna module")
def test_strict_normalization_uses_idna2008():
    assert (
        strict_normalize_uri("http://Bücher.de") == "http://xn--bcher-kva.de/"
    )


@pytest.mark.skipif(idna is None, reason="requires the optional idna module")
def test_strict_normalization_rejects_invalid_idna():
    with pytest.raises(ValueError, match="internationalized host"):
        strict_normalize_uri("http://\u0378.net")


@pytest.mark.skipif(idna is None, reason="requires the optional idna module")
def test_strict_normalization_rejects_non_numeric_unicode_port():
    with pytest.raises(ValueError, match="port is not numeric"):
        strict_normalize_uri("http://Bücher.de:abc/")


def test_invalid_percent_escapes_are_defensive():
    with pytest.raises(ValueError, match="path"):
        _percent_normalize("%zz", context="path")
    with pytest.raises(ValueError, match="host"):
        _decode_host_escapes("%zz")


def test_report_preserves_original_and_lookup():
    cases = [
        NormalizationCase(
            "upper",
            "HTTP://DOCS.INTERNAL.EXAMPLE:80/guide/./intro",
            "docs",
        ),
        NormalizationCase(
            "lower",
            "http://docs.internal.example/guide/intro",
            "docs",
        ),
    ]
    report = build_report(cases, ["*.internal.example"])

    assert report.ok is True
    assert [entry.original for entry in report.entries] == [
        case.original for case in cases
    ]
    normalized = "http://docs.internal.example/guide/intro"
    assert report.originals_for(normalized) == (
        cases[0].original,
        cases[1].original,
    )
    assert report.entry_for(cases[0].original).name == "upper"
    assert report.entry_for(cases[0].original).legacy.original == (
        cases[0].original
    )
    assert report.entry_for(cases[0].original).candidate.original == (
        cases[0].original
    )


def test_report_can_lookup_legacy_interpretations():
    report = build_report([NormalizationCase("one", "HTTP://EXAMPLE.COM:80/")])
    assert report.originals_for("http://example.com:80/", rule="legacy") == (
        "HTTP://EXAMPLE.COM:80/",
    )
    with pytest.raises(ValueError):
        report.originals_for("http://example.com/", rule="other")
    with pytest.raises(KeyError):
        report.entry_for("missing")


def test_report_surfaces_legacy_authority_loss():
    original = "file:///tmp/report"
    report = build_report([NormalizationCase("file", original)])
    entry = report.entries[0]
    assert entry.legacy.normalized == "file:/tmp/report"
    assert entry.candidate.normalized == original
    assert entry.original == original
    assert report.originals_for(original) == (original,)


def test_report_rejects_ambiguous_authority_in_candidate():
    original = "http://foo:b@r@[::1]:80/get"
    report = build_report([NormalizationCase("ambiguous", original)])
    entry = report.entries[0]
    assert entry.legacy.normalized == "http:/get"
    assert entry.candidate.normalized is None
    assert entry.original == original
    assert report.ok is False


def test_missing_originals_are_reported_before_normalization():
    def should_not_run(value):  # pragma: no cover - assertion helper
        raise AssertionError("normalization should not have run")

    with pytest.raises(MissingOriginalValueError) as excinfo:
        build_report(
            [
                NormalizationCase("no-original", None),
                NormalizationCase("empty-original", "  "),
            ],
            candidate_normalizer=should_not_run,
        )
    assert excinfo.value.names == ("no-original", "empty-original")
    assert "Supply the original value" in str(excinfo.value)


def test_duplicate_case_names_are_rejected():
    with pytest.raises(ValueError, match="unique"):
        build_report(
            [
                NormalizationCase("same", "http://example.com/"),
                NormalizationCase("same", "http://example.com/"),
            ]
        )


def test_equivalence_groups_must_converge():
    report = build_report(
        [
            NormalizationCase("a", "http://example.com/a", "same"),
            NormalizationCase("b", "http://example.com/b", "same"),
        ]
    )
    assert report.ok is False
    assert any("does not converge" in problem for problem in report.problems)


def test_candidate_errors_become_problems():
    report = build_report([NormalizationCase("bad", "http:///path")])
    assert report.ok is False
    assert report.entries[0].candidate.error is not None
    assert "bad:" in report.to_text()


def test_legacy_errors_become_problems():
    def fail(value):
        raise RuntimeError("legacy failed")

    report = build_report(
        [NormalizationCase("bad", "http://example.com/")],
        legacy_normalizer=fail,
    )
    assert report.ok is False
    assert report.entries[0].legacy.error == "RuntimeError: legacy failed"
    assert any("legacy RuntimeError" in problem for problem in report.problems)


def test_host_approval_exact_wildcard_and_missing_policy():
    exact = build_report(
        [NormalizationCase("doc", "https://docs.internal.example/guide")],
        ["docs.internal.example"],
    )
    assert exact.entries[0].approved is True

    wildcard = build_report(
        [
            NormalizationCase("doc", "https://docs.internal.example/"),
            NormalizationCase("apex", "https://internal.example/"),
        ],
        ["*.internal.example"],
    )
    assert wildcard.entries[0].approved is True
    assert wildcard.entries[1].approved is False
    assert wildcard.ok is False

    unknown = build_report(
        [NormalizationCase("doc", "https://docs.internal.example/")]
    )
    assert unknown.entries[0].approved is None
    assert unknown.entries[0].approval_reason == (
        "no approved-host policy supplied"
    )


def test_approval_fails_for_ambiguous_candidate_hosts():
    report = build_report(
        [NormalizationCase("doc", "http:///path")],
        ["example.com"],
    )
    assert report.entries[0].approved is False
    assert (
        report.entries[0].approval_reason == "candidate normalization failed"
    )


def test_approval_fails_when_candidate_has_no_host():
    report = build_report(
        [NormalizationCase("mail", "mailto:user@example.com")],
        ["example.com"],
    )
    assert report.entries[0].approved is False
    assert report.entries[0].approval_reason == "candidate URI has no host"


def test_report_serializes_and_renders():
    report = build_report(
        [NormalizationCase("one", "HTTP://EXAMPLE.COM:80/")],
        ["example.com"],
    )
    data = report.to_dict()
    assert data["ok"] is True
    assert data["entries"][0]["original"] == "HTTP://EXAMPLE.COM:80/"
    assert data["lookup"]["candidate"] == {
        "http://example.com/": ["HTTP://EXAMPLE.COM:80/"]
    }
    assert data["lookup"]["legacy"] == {
        "http://example.com:80/": ["HTTP://EXAMPLE.COM:80/"]
    }
    assert json.loads(report.to_json())["entries"][0]["changed"] is True
    text = report.to_text()
    assert "Normalization compatibility report" in text
    assert "original:  HTTP://EXAMPLE.COM:80/" in text
    assert "Problems: none" in text


def test_interpretation_renders_errors():
    interpretation = Interpretation(
        rule="candidate",
        original="bad",
        normalized=None,
        error="ValueError: nope",
    )
    report = build_report(
        [NormalizationCase("bad", "bad")],
        candidate_normalizer=lambda value: (_ for _ in ()).throw(
            ValueError("nope")
        ),
    )
    assert report.to_text().count("ERROR") == 1
    assert interpretation.to_dict()["error"] == "ValueError: nope"


def test_no_network_requests(monkeypatch):
    def fail(*args, **kwargs):  # pragma: no cover - assertion helper
        raise AssertionError("network access is not allowed")

    monkeypatch.setattr(socket, "socket", fail)
    monkeypatch.setattr(socket, "create_connection", fail)
    report = build_report(
        [
            NormalizationCase("doc", "https://docs.internal.example/guide"),
            NormalizationCase("test", "http://example.com/"),
        ],
        ["*.internal.example", "example.com"],
    )
    assert report.ok is True


def test_manifest_loading(tmp_path):
    manifest = tmp_path / "manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "approved_hosts": ["docs.internal.example"],
                "cases": [
                    {"original": "https://docs.internal.example/"},
                    {
                        "name": "grouped",
                        "original": "https://docs.internal.example/x",
                        "group": "docs",
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    cases, hosts = load_manifest(str(manifest))
    assert cases[0].name == "case-1"
    assert cases[1].group == "docs"
    assert hosts == ("docs.internal.example",)


@pytest.mark.parametrize(
    "payload, message",
    [
        ([], "JSON object"),
        ({}, "'cases' list"),
        ({"cases": [1]}, "case 1 must be a JSON object"),
        ({"cases": [{"name": 1}]}, "non-string name"),
        ({"cases": [{"original": 1}]}, "non-string original"),
        ({"cases": [{"group": 1}]}, "non-string group"),
        ({"cases": [], "approved_hosts": [1]}, "list of strings"),
    ],
)
def test_manifest_validation(tmp_path, payload, message):
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps(payload), encoding="utf-8")
    with pytest.raises(ValueError, match=message):
        load_manifest(str(manifest))


def test_cli_text_and_json_output(tmp_path, capsys):
    manifest = tmp_path / "manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "approved_hosts": ["EXAMPLE.COM"],
                "cases": [
                    {"name": "one", "original": "HTTP://EXAMPLE.COM:80/"}
                ],
            }
        ),
        encoding="utf-8",
    )
    assert main([str(manifest)]) == 0
    assert "Normalization compatibility report" in capsys.readouterr().out

    output = tmp_path / "report.json"
    assert (
        main([str(manifest), "--format", "json", "--output", str(output)]) == 0
    )
    assert json.loads(output.read_text(encoding="utf-8"))["ok"] is True


def test_cli_failure_exit_codes(tmp_path, capsys):
    manifest = tmp_path / "manifest.json"
    manifest.write_text(
        json.dumps(
            {"cases": [{"name": "one", "original": "HTTP://EXAMPLE.COM:80/"}]}
        ),
        encoding="utf-8",
    )
    assert main([str(manifest), "--fail-on-change"]) == 1

    unapproved = tmp_path / "unapproved.json"
    unapproved.write_text(
        json.dumps(
            {
                "approved_hosts": ["other.example"],
                "cases": [{"name": "one", "original": "http://example.com/"}],
            }
        ),
        encoding="utf-8",
    )
    assert main([str(unapproved)]) == 1

    missing = tmp_path / "missing.json"
    missing.write_text(
        json.dumps({"cases": [{"name": "lost"}]}), encoding="utf-8"
    )
    assert main([str(missing)]) == 2
    assert "Supply the original value" in capsys.readouterr().out

    assert main([str(tmp_path / "does-not-exist.json")]) == 2


def test_legacy_normalization_is_unchanged_for_normal_inputs():
    assert normalize_uri("HTTP://EXAMPLE.COM") == "http://example.com"
