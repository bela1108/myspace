from dataclasses import dataclass

from regipy.exceptions import RegistryKeyNotFoundException
from regipy.plugins.software.defender import (
    CONFIGURATION_LAYER_LOCAL,
    CONFIGURATION_LAYER_POLICY,
    WindowsDefenderPlugin,
)


@dataclass
class FakeValue:
    name: str
    value: object
    value_type: str = "REG_DWORD"


@dataclass
class FakeHeader:
    last_modified: int = 0


class FakeKey:
    def __init__(self, values):
        self.header = FakeHeader()
        self._values = values

    def iter_values(self):
        return iter(self._values)


class FakeHive:
    def __init__(self, keys, *, name, source_path, source_sha256):
        self.hive_type = "software"
        self.partial_hive_path = None
        self.name = name
        self.source_path = source_path
        self.source_sha256 = source_sha256
        self._keys = keys

    def get_key(self, path):
        try:
            return self._keys[path]
        except KeyError:
            raise RegistryKeyNotFoundException(path) from None


def _run_local_host(value, *, host_id, stage, source_sha256):
    hive = FakeHive(
        {r"\Microsoft\Windows Defender": FakeKey([FakeValue(name="DisableAntiSpyware", value=value)])},
        name=r"?\C:\Windows\System32\config\SOFTWARE",
        source_path=f"/evidence/{host_id}/SOFTWARE",
        source_sha256=source_sha256,
    )
    plugin = WindowsDefenderPlugin(
        hive,
        as_json=True,
        evidence_context={"host_id": host_id, "observation_stage": stage},
    )
    plugin.run()
    return plugin


def test_plugin_attaches_provenance_dimensions():
    plugin = _run_local_host(1, host_id="HOST-A", stage="image_baseline", source_sha256="a" * 64)

    entry = plugin.entries[0]
    assert entry["configuration_layer"] == CONFIGURATION_LAYER_LOCAL
    assert entry["observation_stage"] == "image_baseline"
    assert entry["management_receipt"] is None
    assert entry["evidence_source"] == {
        "plugin": "windows_defender",
        "hive_type": "software",
        "hive_name": r"?\C:\Windows\System32\config\SOFTWARE",
        "hive_path": "/evidence/HOST-A/SOFTWARE",
        "hive_sha256": "a" * 64,
        "host_id": "HOST-A",
        "acquisition_id": None,
        "key_path": r"\Microsoft\Windows Defender",
        "values": [
            {
                "field": "antispyware_disabled",
                "value_name": "DisableAntiSpyware",
                "value_type": "REG_DWORD",
            }
        ],
    }


def test_policy_layer_without_receipt_is_not_central_policy_evidence():
    hive = FakeHive(
        {r"\Policies\Microsoft\Windows Defender": FakeKey([FakeValue(name="DisableAntiSpyware", value=1)])},
        name=r"?\C:\Windows\System32\config\SOFTWARE",
        source_path="/evidence/HOST-C/SOFTWARE",
        source_sha256="c" * 64,
    )
    plugin = WindowsDefenderPlugin(
        hive,
        as_json=True,
        evidence_context={"host_id": "HOST-C", "observation_stage": "post_enrollment"},
    )
    plugin.run()

    entry = plugin.entries[0]
    assert entry["configuration_layer"] == CONFIGURATION_LAYER_POLICY
    assert entry["management_receipt"] is None


def test_same_local_value_has_two_non_attributable_observations():
    host_a = _run_local_host(1, host_id="HOST-A", stage="image_baseline", source_sha256="a" * 64)
    host_b = _run_local_host(1, host_id="HOST-B", stage="post_boot", source_sha256="b" * 64)

    observation_a = next(host_a.iter_observations())
    observation_b = next(host_b.iter_observations())

    assert observation_a["setting"] == observation_b["setting"] == "antispyware_disabled"
    assert observation_a["value"] == observation_b["value"] is True
    assert observation_a["configuration_layer"] == observation_b["configuration_layer"] == CONFIGURATION_LAYER_LOCAL
    assert observation_a["management_receipt"] is None
    assert observation_b["management_receipt"] is None
    assert observation_a["observation_stage"] == "image_baseline"
    assert observation_b["observation_stage"] == "post_boot"
    assert observation_a["evidence_source"]["host_id"] == "HOST-A"
    assert observation_b["evidence_source"]["host_id"] == "HOST-B"
    assert observation_a["evidence_source"]["hive_sha256"] != observation_b["evidence_source"]["hive_sha256"]
