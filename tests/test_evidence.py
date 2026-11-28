import json

from dnfile import evidence


def ident(name, version=(1, 0, 0, 0), culture="", token=b""):
    return evidence.AssemblyIdentity(name=name, version=version, culture=culture, public_key_token=token)


def digest(byte):
    text = byte.decode() if isinstance(byte, (bytes, bytearray)) else str(byte)
    return (text * 64)[:64]


def record(observation_id, name, identity_name=None, version=None, byte=b"a", **extra):
    item = {
        "observation_id": observation_id,
        "name": name,
        "sha256": digest(byte),
        "size": 1024,
    }
    if identity_name is not None:
        item["identity"] = {"name": identity_name, "version": version or "1.0.0.0"}
    item.update(extra)
    return item


def four_claim_report():
    left = evidence.PlainManifest.from_records(
        "left",
        [record("left#0", "Contoso.Util.dll", "Contoso.Util", byte=b"a")],
    )
    right = evidence.PlainManifest.from_records(
        "right",
        [record("right#0", "Fabrikam.Core.dll", "Fabrikam.Core", version="2.0.0.0", byte=b"b")],
    )
    handovers = [
        evidence.Handover("H1", ident("Contoso.Util"), source="ticket-1"),
        evidence.Handover("H2", ident("Contoso.Util"), source="ticket-2"),
        evidence.Handover("H3", ident("Fabrikam.Core", version=(2, 0, 0, 0)), source="ticket-3"),
        evidence.Handover("H4", ident("Fabrikam.Core", version=(2, 0, 0, 0)), source="ticket-4"),
    ]
    return evidence.reconcile(handovers, [left, right])


def test_four_claims_two_carriers_share_two_observations():
    report = four_claim_report()

    assert report.summary()["handover_count"] == 4
    assert report.summary()["cumulative_carrier_count"] == 2
    assert report.summary()["duplicate_claim_count"] == 2
    assert report.shared_observation_groups == {
        "left#0": ("H1", "H2"),
        "right#0": ("H3", "H4"),
    }
    assert report.shared_carrier_groups == {
        "sha256:" + digest(b"a"): ("H1", "H2"),
        "sha256:" + digest(b"b"): ("H3", "H4"),
    }
    assert all(verdict.status == evidence.STATUS_VERIFIED for verdict in report.verdicts)


def test_retract_first_source_only_changes_dependent_receipts():
    report = four_claim_report()
    result = report.retract_first_source()

    assert result.carrier_count_before == 2
    assert result.carrier_count_after == 1
    assert [change.handover_id for change in result.changed_handovers] == ["H1", "H2"]
    assert {change.after_status for change in result.changed_handovers} == {evidence.STATUS_RETRACTED}
    assert set(result.unchanged_handovers) == {"H3", "H4"}
    assert result.after.verdict_by_id["H3"].status == evidence.STATUS_VERIFIED
    assert result.after.verdict_by_id["H4"].status == evidence.STATUS_VERIFIED
    assert result.summary()["retracted_sources"] == ["left"]


def test_independent_fallback_keeps_receipt_but_not_the_same_observation():
    carrier = digest(b"c")
    left = evidence.PlainManifest.from_records(
        "left",
        [record("left#0", "Contoso.Util.dll", "Contoso.Util", byte=b"c")],
    )
    right = evidence.PlainManifest.from_records(
        "right",
        [record("right#0", "Contoso.Util.dll", "Contoso.Util", byte=b"c")],
    )
    handovers = [
        evidence.Handover("H1", ident("Contoso.Util"), observations=("left#0",)),
        evidence.Handover("H2", ident("Contoso.Util")),
    ]
    report = evidence.reconcile(handovers, [left, right])

    assert report.unique_carrier_count == 1
    assert report.shared_observation_groups == {"left#0": ("H1", "H2")}
    assert report.verdict_by_id["H2"].supporting_observations == ("left#0", "right#0")

    result = report.retract_first_source()
    assert [change.handover_id for change in result.changed_handovers] == ["H1"]
    assert result.after.verdict_by_id["H1"].status == evidence.STATUS_RETRACTED
    assert result.after.verdict_by_id["H2"].status == evidence.STATUS_VERIFIED
    assert [change.handover_id for change in result.support_changed_handovers] == ["H2"]
    assert result.carrier_count_before == result.carrier_count_after == 1
    assert carrier == report.verdict_by_id["H1"].carrier_ids[0].split(":", 1)[1]


def test_same_carrier_in_two_manifests_is_one_carrier_not_one_observation():
    left = evidence.PlainManifest.from_records(
        "left", [record("left#0", "Contoso.Util.dll", "Contoso.Util", byte=b"d")]
    )
    right = evidence.PlainManifest.from_records(
        "right", [record("right#0", "Contoso.Util.dll", "Contoso.Util", byte=b"d")]
    )
    handovers = [
        evidence.Handover("H1", ident("Contoso.Util"), observations=("left#0",)),
        evidence.Handover("H2", ident("Contoso.Util"), observations=("right#0",)),
    ]
    report = evidence.reconcile(handovers, [left, right])

    assert report.unique_carrier_count == 1
    assert report.shared_observation_groups == {}
    assert report.shared_carrier_groups == {"sha256:" + digest(b"d"): ("H1", "H2")}
    assert report.manifest_overlap == ("sha256:" + digest(b"d"),)


def test_same_name_different_version_does_not_become_a_name_match():
    left = evidence.PlainManifest.from_records(
        "left", [record("left#0", "Contoso.Util.dll", "Contoso.Util", version="1.0.0.0", byte=b"e")]
    )
    report = evidence.reconcile([evidence.Handover("H1", ident("Contoso.Util", version=(2, 0, 0, 0)))], [left])
    verdict = report.verdict_by_id["H1"]

    assert verdict.status == evidence.STATUS_UNVERIFIED
    assert verdict.carrier_ids == ()
    assert any("incompatible identity" in reason for reason in verdict.reasons)
    assert report.unique_carrier_count == 0


def test_reconcile_accepts_two_plain_lists_without_wrapping_them():
    left = [record("left#0", "Contoso.Util.dll", "Contoso.Util", byte=b"7")]
    right = [record("right#0", "Fabrikam.Core.dll", "Fabrikam.Core", version="2.0.0.0", byte=b"8")]
    handovers = [
        evidence.Handover("H1", ident("Contoso.Util")),
        evidence.Handover("H2", ident("Fabrikam.Core", version=(2, 0, 0, 0))),
    ]
    report = evidence.reconcile(handovers, [left, right])

    assert report.manifest_order == ("manifest-1", "manifest-2")
    assert report.unique_carrier_count == 2
    assert all(verdict.status == evidence.STATUS_VERIFIED for verdict in report.verdicts)


def test_name_only_linkage_is_visible_and_not_counted_as_identity_match():
    left = evidence.PlainManifest.from_records("left", [record("left#0", "Contoso.Util.dll", byte=b"f")])
    report = evidence.reconcile([evidence.Handover("H1", ident("Contoso.Util"))], [left])
    verdict = report.verdict_by_id["H1"]

    assert verdict.status == evidence.STATUS_NAME_ONLY
    assert verdict.relation == "name"
    assert report.unique_carrier_count == 1


def test_two_distinct_carriers_for_one_identity_are_ambiguous():
    left = evidence.PlainManifest.from_records(
        "left", [record("left#0", "Contoso.Util.dll", "Contoso.Util", byte=b"1")]
    )
    right = evidence.PlainManifest.from_records(
        "right", [record("right#0", "Contoso.Util.dll", "Contoso.Util", byte=b"2")]
    )
    report = evidence.reconcile([evidence.Handover("H1", ident("Contoso.Util"))], [left, right])
    verdict = report.verdict_by_id["H1"]

    assert verdict.status == evidence.STATUS_AMBIGUOUS
    assert len(verdict.carrier_ids) == 2
    assert report.unique_carrier_count == 2


def test_declared_observation_is_traced_even_when_it_is_missing():
    left = evidence.PlainManifest.from_records("left", [])
    report = evidence.reconcile(
        [evidence.Handover("H1", ident("Contoso.Util"), observations=("missing#0",))],
        [left],
    )
    verdict = report.verdict_by_id["H1"]

    assert verdict.status == evidence.STATUS_UNVERIFIED
    assert any("not present" in reason for reason in verdict.reasons)


def test_declared_observation_with_another_identity_is_flagged():
    left = evidence.PlainManifest.from_records(
        "left", [record("left#0", "Contoso.Util.dll", "Contoso.Util", byte=b"9")]
    )
    report = evidence.reconcile(
        [evidence.Handover("H1", ident("Fabrikam.Core"), observations=("left#0",))],
        [left],
    )
    verdict = report.verdict_by_id["H1"]

    assert verdict.status == evidence.STATUS_AMBIGUOUS
    assert any("different assembly identity" in reason for reason in verdict.reasons)


class _Row(object):
    def __init__(self, **values):
        self.__dict__.update(values)


class _Table(object):
    def __init__(self, rows):
        self.rows = rows


class _Tables(object):
    def __init__(self):
        self.AssemblyRef = _Table(
            [
                _Row(Name="Contoso.Util", MajorVersion=1, MinorVersion=0, BuildNumber=0, RevisionNumber=0, Flags=0, PublicKey=b"", Culture=""),
                _Row(Name="Contoso.Util", MajorVersion=1, MinorVersion=0, BuildNumber=0, RevisionNumber=0, Flags=0, PublicKey=b"", Culture=""),
                _Row(Name="Fabrikam.Core", MajorVersion=2, MinorVersion=0, BuildNumber=0, RevisionNumber=0, Flags=0, PublicKey=b"", Culture=""),
            ]
        )
        self.File = _Table(
            [
                _Row(Name="Contoso.Util.dll", HashValue=b"\x11" * 20, Flags=0x0001),
                _Row(Name="Fabrikam.Core.dll", HashValue=b"\x22" * 20, Flags=0x0001),
            ]
        )
        self.Assembly = _Table([_Row(HashAlgId=0x8004)])


class _Net(object):
    def __init__(self):
        self.mdtables = _Tables()
        self.resources = []


class _PE(object):
    def __init__(self):
        self.net = _Net()


def test_reconcile_pe_uses_file_and_resource_tables_as_two_plain_manifests():
    report = evidence.reconcile_pe(_PE())

    assert report.summary()["handover_count"] == 3
    assert report.unique_carrier_count == 2
    assert report.shared_observation_groups == {"File#1": ("AssemblyRef#1", "AssemblyRef#2")}
    assert all(verdict.status == evidence.STATUS_VERIFIED for verdict in report.verdicts)
    assert report.verdict_by_id["AssemblyRef#1"].relation == "identity_weak"

    payload = json.loads(report.to_json())
    assert payload["summary"]["cumulative_carrier_count"] == 2
    assert payload["shared_observations"][0]["handover_ids"] == ["AssemblyRef#1", "AssemblyRef#2"]
