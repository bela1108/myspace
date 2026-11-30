"""
Windows Defender plugin - Parses Windows Defender configuration
"""

import logging
from typing import Any, Optional

from regipy.exceptions import RegistryKeyNotFoundException
from regipy.hive_types import SOFTWARE_HIVE_TYPE
from regipy.plugins.plugin import Plugin
from regipy.utils import convert_wintime

logger = logging.getLogger(__name__)

DEFENDER_PATH = r"\Microsoft\Windows Defender"
DEFENDER_POLICY_PATH = r"\Policies\Microsoft\Windows Defender"
DEFENDER_EXCLUSIONS_PATH = r"\Microsoft\Windows Defender\Exclusions"

CONFIGURATION_LAYER_LOCAL = "local"
CONFIGURATION_LAYER_POLICY = "policy"
OBSERVATION_STAGE_PLUGIN_READ = "plugin_read"


class WindowsDefenderPlugin(Plugin):
    """
    Parses Windows Defender configuration from SOFTWARE hive

    Extracts:
    - Defender enabled/disabled status
    - Real-time protection settings
    - Exclusions (paths, processes, extensions)
    - Policy overrides

    Registry Keys:
    - Microsoft\\Windows Defender
    - Policies\\Microsoft\\Windows Defender

    Every result carries its configuration layer, observation stage, and an
    (initially absent) independent management receipt. A value in the policy
    layer is evidence of where the value was read, not proof that it was
    centrally issued: callers must supply an independent receipt from GPO/MDM
    before attributing it to a management policy.
    """

    NAME = "windows_defender"
    DESCRIPTION = "Parses Windows Defender configuration and exclusions"
    COMPATIBLE_HIVE = SOFTWARE_HIVE_TYPE

    def __init__(
        self,
        registry_hive,
        as_json=False,
        trim_values=False,
        evidence_context: Optional[dict[str, Any]] = None,
    ):
        super().__init__(registry_hive, as_json=as_json, trim_values=trim_values)
        self.evidence_context = evidence_context or {}

    def run(self):
        logger.debug("Started Windows Defender Plugin...")

        self._parse_defender_config()
        self._parse_defender_policy()
        self._parse_exclusions()

    def _extract_values(self, registry_key, value_map: dict[str, Any], entry: dict[str, Any]) -> list[dict[str, Any]]:
        """Extract mapped values and retain the source name/type for each field."""
        value_sources = []
        for value in registry_key.iter_values():
            name = value.name
            if name not in value_map:
                continue

            spec = value_map[name]
            if isinstance(spec, str):
                output_name = spec
                entry[output_name] = value.value
            else:
                output_name, converter = spec
                entry[output_name] = converter(value.value)

            value_sources.append(
                {
                    "field": output_name,
                    "value_name": value.name,
                    "value_type": getattr(value, "value_type", None),
                }
            )
        return value_sources

    def _attach_provenance(
        self,
        entry: dict[str, Any],
        key_path: str,
        configuration_layer: str,
        value_sources: list[dict[str, Any]],
    ) -> None:
        """Attach dimensions required to keep cross-host counts attributable."""
        entry["configuration_layer"] = configuration_layer
        entry["observation_stage"] = self.evidence_context.get("observation_stage", OBSERVATION_STAGE_PLUGIN_READ)
        entry["management_receipt"] = self.evidence_context.get("management_receipt")
        entry["evidence_source"] = {
            "plugin": self.NAME,
            "hive_type": self.registry_hive.hive_type,
            "hive_name": getattr(self.registry_hive, "name", None),
            "hive_path": getattr(self.registry_hive, "source_path", None),
            "hive_sha256": getattr(self.registry_hive, "source_sha256", None),
            "host_id": self.evidence_context.get("host_id"),
            "acquisition_id": self.evidence_context.get("acquisition_id"),
            "key_path": key_path,
            "values": value_sources,
        }

    def _parse_defender_config(self):
        """Parse main Defender configuration"""
        try:
            defender_key = self.registry_hive.get_key(DEFENDER_PATH)
        except RegistryKeyNotFoundException:
            logger.debug(f"Could not find Windows Defender at: {DEFENDER_PATH}")
            return

        entry = {
            "type": "configuration",
            "key_path": DEFENDER_PATH,
            "last_write": convert_wintime(defender_key.header.last_modified, as_json=self.as_json),
        }

        value_sources = self._extract_values(
            defender_key,
            {
                "DisableAntiSpyware": ("antispyware_disabled", lambda v: v == 1),
                "DisableAntiVirus": ("antivirus_disabled", lambda v: v == 1),
                "ProductStatus": "product_status",
                "InstallLocation": "install_location",
            },
            entry,
        )

        # Parse Real-Time Protection subkey
        try:
            rtp_key = self.registry_hive.get_key(f"{DEFENDER_PATH}\\Real-Time Protection")
            value_sources.extend(
                self._extract_values(
                    rtp_key,
                    {
                        "DisableRealtimeMonitoring": ("realtime_monitoring_disabled", lambda v: v == 1),
                        "DisableBehaviorMonitoring": ("behavior_monitoring_disabled", lambda v: v == 1),
                        "DisableOnAccessProtection": ("on_access_protection_disabled", lambda v: v == 1),
                        "DisableScanOnRealtimeEnable": ("scan_on_realtime_enable_disabled", lambda v: v == 1),
                    },
                    entry,
                )
            )
        except RegistryKeyNotFoundException:
            pass

        self._attach_provenance(entry, DEFENDER_PATH, CONFIGURATION_LAYER_LOCAL, value_sources)
        self.entries.append(entry)  # type: ignore[union-attr]

    def _parse_defender_policy(self):
        """Parse Defender Group Policy settings"""
        try:
            policy_key = self.registry_hive.get_key(DEFENDER_POLICY_PATH)
        except RegistryKeyNotFoundException:
            logger.debug(f"Could not find Windows Defender policy at: {DEFENDER_POLICY_PATH}")
            return

        entry = {
            "type": "policy",
            "key_path": DEFENDER_POLICY_PATH,
            "last_write": convert_wintime(policy_key.header.last_modified, as_json=self.as_json),
        }

        value_sources = self._extract_values(
            policy_key,
            {
                "DisableAntiSpyware": ("policy_antispyware_disabled", lambda v: v == 1),
                "DisableAntiVirus": ("policy_antivirus_disabled", lambda v: v == 1),
                "DisableRoutinelyTakingAction": ("routine_action_disabled", lambda v: v == 1),
            },
            entry,
        )

        # Check for Real-Time Protection policy
        try:
            rtp_policy_key = self.registry_hive.get_key(f"{DEFENDER_POLICY_PATH}\\Real-Time Protection")
            value_sources.extend(
                self._extract_values(
                    rtp_policy_key,
                    {
                        "DisableRealtimeMonitoring": ("policy_realtime_monitoring_disabled", lambda v: v == 1),
                    },
                    entry,
                )
            )
        except RegistryKeyNotFoundException:
            pass

        if value_sources:
            self._attach_provenance(entry, DEFENDER_POLICY_PATH, CONFIGURATION_LAYER_POLICY, value_sources)
            self.entries.append(entry)  # type: ignore[union-attr]

    def _parse_exclusions(self):
        """Parse Defender exclusions"""
        exclusion_types = {
            "Paths": "path_exclusions",
            "Processes": "process_exclusions",
            "Extensions": "extension_exclusions",
            "IpAddresses": "ip_exclusions",
        }

        for exclusion_type, output_field in exclusion_types.items():
            path = f"{DEFENDER_EXCLUSIONS_PATH}\\{exclusion_type}"
            try:
                exclusions_key = self.registry_hive.get_key(path)
            except RegistryKeyNotFoundException:
                continue

            exclusions = []
            value_sources = []
            for value in exclusions_key.iter_values():
                # Value name is the excluded item
                exclusions.append(value.name)
                value_sources.append(
                    {
                        "field": output_field,
                        "value_name": value.name,
                        "value_type": getattr(value, "value_type", None),
                    }
                )

            if exclusions:
                entry = {
                    "type": "exclusion",
                    "exclusion_type": exclusion_type.lower(),
                    "key_path": path,
                    "last_write": convert_wintime(exclusions_key.header.last_modified, as_json=self.as_json),
                    "exclusions": exclusions,
                }
                self._attach_provenance(entry, path, CONFIGURATION_LAYER_LOCAL, value_sources)
                self.entries.append(entry)  # type: ignore[union-attr]

    def iter_observations(self):
        """Yield value-level observations without dropping their source."""
        for entry in self.entries:
            if not isinstance(entry, dict):
                continue
            evidence = entry.get("evidence_source", {})
            for value_source in evidence.get("values", []):
                field = value_source.get("field")
                if field == "path_exclusions" or entry.get("type") == "exclusion":
                    value = value_source.get("value_name")
                else:
                    value = entry.get(field)

                source = {key: evidence_value for key, evidence_value in evidence.items() if key != "values"}
                source["value_name"] = value_source.get("value_name")
                source["value_type"] = value_source.get("value_type")
                yield {
                    "setting": field,
                    "value": value,
                    "configuration_layer": entry.get("configuration_layer"),
                    "observation_stage": entry.get("observation_stage"),
                    "management_receipt": entry.get("management_receipt"),
                    "evidence_source": source,
                }
