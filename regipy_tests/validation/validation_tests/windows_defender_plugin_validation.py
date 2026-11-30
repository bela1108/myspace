import hashlib
import os

from regipy.plugins.software.defender import WindowsDefenderPlugin
from regipy_tests.validation.validation import ValidationCase


class WindowsDefenderPluginValidationCase(ValidationCase):
    plugin = WindowsDefenderPlugin
    test_hive_file_name = "SOFTWARE.xz"
    expected_entries_count = 1

    def custom_test(self):
        entry = self.plugin_output[0]
        assert entry["type"] == "configuration"
        assert entry["key_path"] == "\\Microsoft\\Windows Defender"
        assert entry["last_write"] == "2011-09-16T20:48:31.741870+00:00"
        assert entry["antispyware_disabled"] is True
        assert entry["product_status"] == 0
        assert entry["configuration_layer"] == "local"
        assert entry["observation_stage"] == "plugin_read"
        assert entry["management_receipt"] is None

        source = entry["evidence_source"]
        assert source["plugin"] == "windows_defender"
        assert source["hive_type"] == "software"
        assert source["key_path"] == "\\Microsoft\\Windows Defender"
        assert source["hive_path"] == self.input_hive.source_path
        assert os.path.exists(source["hive_path"])
        with open(source["hive_path"], "rb") as hive_file:
            assert source["hive_sha256"] == hashlib.sha256(hive_file.read()).hexdigest()
        assert source["values"] == [
            {"field": "antispyware_disabled", "value_name": "DisableAntiSpyware", "value_type": "REG_DWORD"},
            {"field": "product_status", "value_name": "ProductStatus", "value_type": "REG_DWORD"},
        ]
