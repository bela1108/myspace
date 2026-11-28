"""Forensic interpretation of link targets, known folders and volumes.

The parser exposes the individual structures of a LNK file.  This module keeps
those structures together in a view that is meant for a reviewer: it preserves
the folder identifiers, volume information and display paths, and every
interpretation can be traced back to the parsed fields that support it.
"""

import json
import ntpath
import re
from datetime import date
from datetime import datetime
from struct import unpack


CONSISTENT = "consistent"
INSUFFICIENT_EVIDENCE = "insufficient_evidence"
CONFLICT = "conflict"

__all__ = [
    "CONFLICT",
    "CONSISTENT",
    "INSUFFICIENT_EVIDENCE",
    "ForensicView",
    "Interpretation",
    "SourceField",
    "analyze",
    "build_forensic_view",
    "forensic_view",
    "get_forensic_view",
]

SCHEMA_VERSION = 1


def _folder(name, segments, template, known_folder_id=None):
    return {
        "name": name,
        "segments": segments,
        "template": template,
        "known_folder_id": known_folder_id,
    }


# A conservative subset of the Windows Known Folder IDs.  The name and path
# segments are used only to compare observations; the GUID is always preserved.
KNOWN_FOLDERS = {
    "1AC14E77-02E7-4E5D-B744-2EB1AE5198B7": _folder(
        "System", ["Windows", "System32"], "%SystemRoot%\\System32"
    ),
    "D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27": _folder(
        "SystemX86", ["Windows", "SysWOW64"], "%SystemRoot%\\SysWOW64"
    ),
    "F38BF404-1D43-42F2-9305-67DE0B28FC23": _folder("Windows", ["Windows"], "%SystemRoot%"),
    "7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E": _folder(
        "ProgramFilesX86", ["Program Files (x86)"], "%ProgramFiles(x86)%"
    ),
    "905E63B6-C1BF-494E-B29C-65B732D3D21A": _folder(
        "ProgramFiles", ["Program Files"], "%ProgramFiles%"
    ),
    "6D809377-6AF0-444B-8957-A3773F02200E": _folder(
        "ProgramFilesX64", ["Program Files"], "%ProgramFiles%"
    ),
    "DE974D24-D9C6-4D3E-BF91-F4455120B917": _folder(
        "ProgramFilesCommonX86",
        ["Program Files (x86)", "Common Files"],
        "%ProgramFiles(x86)%\\Common Files",
    ),
    "6365D5A7-0F0D-45E5-87F6-0DA56B6A4F7D": _folder(
        "ProgramFilesCommonX64", ["Program Files", "Common Files"], "%ProgramFiles%\\Common Files"
    ),
    "F7F1ED05-9F6D-47A2-AAAE-29D317C6F066": _folder(
        "ProgramFilesCommon", ["Program Files", "Common Files"], "%ProgramFiles%\\Common Files"
    ),
    "62AB5D82-FDC1-4DC3-A9DD-070D1D495D97": _folder(
        "ProgramData", ["ProgramData"], "%ProgramData%"
    ),
    "374DE290-123F-4565-9164-39C4925E467B": _folder(
        "Downloads", ["Downloads"], "%USERPROFILE%\\Downloads"
    ),
    "3D644C9B-1FB8-4F30-9B45-F670235F79C0": _folder(
        "PublicDownloads", ["Public", "Downloads"], "%PUBLIC%\\Downloads"
    ),
    "F3CE0F7C-4901-4ACC-8648-D5D44B04EF8F": _folder("UsersFiles", ["Users"], "%USERPROFILE%"),
    "0762D272-C50A-4BB0-A382-697DCD729B80": _folder("UserProfiles", ["Users"], "C:\\Users"),
    "5E6C858F-0E22-4760-9AFE-EA3317B67173": _folder("Public", ["Public"], "%PUBLIC%"),
    "F1B32785-6FBA-4FCF-9D55-7B8E7F157091": _folder(
        "LocalAppData", ["AppData", "Local"], "%LOCALAPPDATA%"
    ),
    "3EB685DB-65F9-4CF6-A03A-E3EF65729F3D": _folder(
        "RoamingAppData", ["AppData", "Roaming"], "%APPDATA%"
    ),
    "A520A1A4-1780-4FF6-BD18-167343C5AF16": _folder(
        "LocalAppDataLow", ["AppData", "LocalLow"], "%USERPROFILE%\\AppData\\LocalLow"
    ),
    "B4BFCC3A-DB2C-424C-B029-7FE99A87C641": _folder(
        "Desktop", ["Desktop"], "%USERPROFILE%\\Desktop"
    ),
    "C4AA340D-F20F-4863-AFEF-F87EF2E6BA25": _folder(
        "PublicDesktop", ["Public", "Desktop"], "%PUBLIC%\\Desktop"
    ),
    "FDD39AD0-238F-46AF-ADB4-6C85480369C7": _folder(
        "Documents", ["Documents"], "%USERPROFILE%\\Documents"
    ),
    "EDC0BE1B-E809-4D5F-8A9D-2C2A4C0B0B3E": _folder(
        "PublicDocuments", ["Public", "Documents"], "%PUBLIC%\\Documents"
    ),
    "1777F761-68AD-4D8A-87BD-30B759FA33DD": _folder(
        "Favorites", ["Favorites"], "%USERPROFILE%\\Favorites"
    ),
    "AE50C081-EBD2-438A-8655-8A092E34987A": _folder(
        "Recent", ["Recent"], "%APPDATA%\\Microsoft\\Windows\\Recent"
    ),
    "8983036C-27C0-404B-8F08-102D10DCFD74": _folder(
        "SendTo", ["SendTo"], "%APPDATA%\\Microsoft\\Windows\\SendTo"
    ),
    "A77F5D77-2E2B-44C3-A6A2-ABA601054A51": _folder(
        "Programs", ["Programs"], "%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs"
    ),
    "625B53C3-AB48-4EC1-BA1F-A1EF4146FC19": _folder(
        "StartMenu", ["Start Menu"], "%APPDATA%\\Microsoft\\Windows\\Start Menu"
    ),
    "0139D44E-6AFE-49F2-8690-3DAFCAE6FFB8": _folder(
        "CommonPrograms",
        ["ProgramData", "Microsoft", "Windows", "Start Menu", "Programs"],
        "%ProgramData%\\Microsoft\\Windows\\Start Menu\\Programs",
    ),
    "A4115719-D62E-491D-AA7C-E74B8BE3B067": _folder(
        "CommonStartMenu",
        ["ProgramData", "Microsoft", "Windows", "Start Menu"],
        "%ProgramData%\\Microsoft\\Windows\\Start Menu",
    ),
    "82A5EA35-D9CD-47C5-9629-E15D2F714E6E": _folder(
        "CommonStartup",
        ["ProgramData", "Microsoft", "Windows", "Start Menu", "Programs", "Startup"],
        "%ProgramData%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
    ),
    "B97D20BB-F46A-4C97-BA10-5E3608430854": _folder(
        "Startup",
        ["Start Menu", "Programs", "Startup"],
        "%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
    ),
    "A63293E8-664E-48DB-A079-DF759E0509F7": _folder(
        "Templates", ["Templates"], "%APPDATA%\\Microsoft\\Windows\\Templates"
    ),
    "B94237E7-57AC-4347-9151-B08C6C32D1F7": _folder(
        "CommonTemplates",
        ["ProgramData", "Microsoft", "Windows", "Templates"],
        "%ProgramData%\\Microsoft\\Windows\\Templates",
    ),
    "FD228CB7-AE11-4AE3-864C-16F3910AB8FE": _folder(
        "Fonts", ["Windows", "Fonts"], "%SystemRoot%\\Fonts"
    ),
    "C5ABBF53-E17F-4121-8900-86626FC2C973": _folder(
        "NetHood", ["NetHood"], "%APPDATA%\\Microsoft\\Windows\\Network Shortcuts"
    ),
    "9274BD8D-CFD1-41C3-B35E-B13F55A758F4": _folder(
        "PrintHood", ["PrintHood"], "%APPDATA%\\Microsoft\\Windows\\Printer Shortcuts"
    ),
    "7D1D3A04-DEBB-4115-95CF-2F29DA2920DA": _folder(
        "SavedSearches", ["Searches"], "%USERPROFILE%\\Searches"
    ),
    "679F85CB-0220-4080-B29B-5540CC05AAB6": _folder(
        "QuickAccess", ["Quick Access"], "Quick Access"
    ),
    "52528A6B-B9E3-4ADD-8B60-588DD58E0C2D": _folder("HomeGroup", ["HomeGroup"], "HomeGroup"),
    "031E4825-7B94-4DC3-B131-E946B44C8DD5": _folder(
        "UsersLibraries",
        ["Libraries"],
        "%USERPROFILE%\\AppData\\Roaming\\Microsoft\\Windows\\Libraries",
    ),
    "48DAF80B-E6CF-4F4E-B800-0E69D84EE384": _folder(
        "PublicLibraries", ["Public", "Libraries"], "%PUBLIC%\\Libraries"
    ),
    "2B0F765D-C0E9-4171-908E-08A611B84FF6": _folder(
        "Cookies", ["Cookies"], "%APPDATA%\\Microsoft\\Windows\\Cookies"
    ),
    "D9DC8A3B-B784-432E-A781-5A1130A75963": _folder(
        "History", ["History"], "%LOCALAPPDATA%\\Microsoft\\Windows\\History"
    ),
}


SPECIAL_FOLDERS = {
    0x0000: _folder(
        "Desktop", ["Desktop"], "%USERPROFILE%\\Desktop", "B4BFCC3A-DB2C-424C-B029-7FE99A87C641"
    ),
    0x0002: _folder(
        "Programs",
        ["Programs"],
        "%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs",
        "A77F5D77-2E2B-44C3-A6A2-ABA601054A51",
    ),
    0x0005: _folder(
        "Documents",
        ["Documents"],
        "%USERPROFILE%\\Documents",
        "FDD39AD0-238F-46AF-ADB4-6C85480369C7",
    ),
    0x0006: _folder(
        "Favorites",
        ["Favorites"],
        "%USERPROFILE%\\Favorites",
        "1777F761-68AD-4D8A-87BD-30B759FA33DD",
    ),
    0x0007: _folder(
        "Startup",
        ["Start Menu", "Programs", "Startup"],
        "%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
        "B97D20BB-F46A-4C97-BA10-5E3608430854",
    ),
    0x0008: _folder(
        "Recent",
        ["Recent"],
        "%APPDATA%\\Microsoft\\Windows\\Recent",
        "AE50C081-EBD2-438A-8655-8A092E34987A",
    ),
    0x0009: _folder(
        "SendTo",
        ["SendTo"],
        "%APPDATA%\\Microsoft\\Windows\\SendTo",
        "8983036C-27C0-404B-8F08-102D10DCFD74",
    ),
    0x000B: _folder(
        "StartMenu",
        ["Start Menu"],
        "%APPDATA%\\Microsoft\\Windows\\Start Menu",
        "625B53C3-AB48-4EC1-BA1F-A1EF4146FC19",
    ),
    0x0010: _folder(
        "Desktop", ["Desktop"], "%USERPROFILE%\\Desktop", "B4BFCC3A-DB2C-424C-B029-7FE99A87C641"
    ),
    0x0013: _folder(
        "NetHood",
        ["NetHood"],
        "%APPDATA%\\Microsoft\\Windows\\Network Shortcuts",
        "C5ABBF53-E17F-4121-8900-86626FC2C973",
    ),
    0x0014: _folder(
        "Fonts", ["Windows", "Fonts"], "%SystemRoot%\\Fonts", "FD228CB7-AE11-4AE3-864C-16F3910AB8FE"
    ),
    0x0015: _folder(
        "Templates",
        ["Templates"],
        "%APPDATA%\\Microsoft\\Windows\\Templates",
        "A63293E8-664E-48DB-A079-DF759E0509F7",
    ),
    0x0016: _folder(
        "CommonStartMenu",
        ["ProgramData", "Microsoft", "Windows", "Start Menu"],
        "%ProgramData%\\Microsoft\\Windows\\Start Menu",
        "A4115719-D62E-491D-AA7C-E74B8BE3B067",
    ),
    0x0017: _folder(
        "CommonPrograms",
        ["ProgramData", "Microsoft", "Windows", "Start Menu", "Programs"],
        "%ProgramData%\\Microsoft\\Windows\\Start Menu\\Programs",
        "0139D44E-6AFE-49F2-8690-3DAFCAE6FFB8",
    ),
    0x0018: _folder(
        "CommonStartup",
        ["ProgramData", "Microsoft", "Windows", "Start Menu", "Programs", "Startup"],
        "%ProgramData%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
        "82A5EA35-D9CD-47C5-9629-E15D2F714E6E",
    ),
    0x0019: _folder(
        "PublicDesktop",
        ["Public", "Desktop"],
        "%PUBLIC%\\Desktop",
        "C4AA340D-F20F-4863-AFEF-F87EF2E6BA25",
    ),
    0x001A: _folder(
        "RoamingAppData",
        ["AppData", "Roaming"],
        "%APPDATA%",
        "3EB685DB-65F9-4CF6-A03A-E3EF65729F3D",
    ),
    0x001B: _folder(
        "PrintHood",
        ["PrintHood"],
        "%APPDATA%\\Microsoft\\Windows\\Printer Shortcuts",
        "9274BD8D-CFD1-41C3-B35E-B13F55A758F4",
    ),
    0x001C: _folder(
        "LocalAppData",
        ["AppData", "Local"],
        "%LOCALAPPDATA%",
        "F1B32785-6FBA-4FCF-9D55-7B8E7F157091",
    ),
    0x0023: _folder(
        "ProgramData", ["ProgramData"], "%ProgramData%", "62AB5D82-FDC1-4DC3-A9DD-070D1D495D97"
    ),
    0x0024: _folder("Windows", ["Windows"], "%SystemRoot%", "F38BF404-1D43-42F2-9305-67DE0B28FC23"),
    0x0025: _folder(
        "System",
        ["Windows", "System32"],
        "%SystemRoot%\\System32",
        "1AC14E77-02E7-4E5D-B744-2EB1AE5198B7",
    ),
    0x0026: _folder(
        "ProgramFiles", ["Program Files"], "%ProgramFiles%", "905E63B6-C1BF-494E-B29C-65B732D3D21A"
    ),
    0x0028: _folder("UserProfile", ["Users"], "%USERPROFILE%", None),
    0x0029: _folder(
        "SystemX86",
        ["Windows", "SysWOW64"],
        "%SystemRoot%\\SysWOW64",
        "D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27",
    ),
    0x002A: _folder(
        "ProgramFilesX86",
        ["Program Files (x86)"],
        "%ProgramFiles(x86)%",
        "7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E",
    ),
    0x002B: _folder(
        "ProgramFilesCommon",
        ["Program Files", "Common Files"],
        "%ProgramFiles%\\Common Files",
        "F7F1ED05-9F6D-47A2-AAAE-29D317C6F066",
    ),
    0x002C: _folder(
        "ProgramFilesCommonX86",
        ["Program Files (x86)", "Common Files"],
        "%ProgramFiles(x86)%\\Common Files",
        "DE974D24-D9C6-4D3E-BF91-F4455120B917",
    ),
    0x002D: _folder(
        "CommonTemplates",
        ["ProgramData", "Microsoft", "Windows", "Templates"],
        "%ProgramData%\\Microsoft\\Windows\\Templates",
        "B94237E7-57AC-4347-9151-B08C6C32D1F7",
    ),
    0x002E: _folder(
        "PublicDocuments",
        ["Public", "Documents"],
        "%PUBLIC%\\Documents",
        "EDC0BE1B-E809-4D5F-8A9D-2C2A4C0B0B3E",
    ),
    0x002F: _folder(
        "CommonAdminTools",
        ["ProgramData", "Microsoft", "Windows", "Start Menu", "Programs", "Administrative Tools"],
        "%ProgramData%\\Microsoft\\Windows\\Start Menu\\Programs\\Administrative Tools",
        None,
    ),
    0x0030: _folder(
        "AdminTools",
        ["Start Menu", "Programs", "Administrative Tools"],
        "%APPDATA%\\Microsoft\\Windows\\Start Menu\\Programs\\Administrative Tools",
        None,
    ),
    0x0035: _folder("CommonMusic", ["Public", "Music"], "%PUBLIC%\\Music", None),
    0x0036: _folder("CommonPictures", ["Public", "Pictures"], "%PUBLIC%\\Pictures", None),
    0x0037: _folder("CommonVideo", ["Public", "Videos"], "%PUBLIC%\\Videos", None),
}


HEADER_FIELDS = {
    "guid": (4, 16),
    "r_link_flags": (20, 4),
    "r_file_flags": (24, 4),
    "creation_time": (28, 8),
    "accessed_time": (36, 8),
    "modified_time": (44, 8),
    "file_size": (52, 4),
    "icon_index": (56, 4),
    "windowstyle": (60, 4),
    "hotkey": (64, 2),
    "r_hotkey": (64, 2),
    "reserved0": (66, 2),
    "reserved1": (68, 4),
    "reserved2": (72, 4),
}


def _jsonable(value):
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, bytes):
        return value.hex()
    if hasattr(value, "to_dict"):
        return _jsonable(value.to_dict())
    if isinstance(value, dict):
        return {key: _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    return value


def _path_parts(path):
    parts = []
    for match in re.finditer(r"([^.\[\]]+)|\[(\d+)\]", path):
        if match.group(1) is not None:
            parts.append(match.group(1))
        else:
            parts.append(int(match.group(2)))
    return parts


def _split_path(path):
    return [part for part in re.split(r"[\\/]+", path or "") if part]


def _normalize_path(path):
    if not path:
        return ""
    value = path.replace("/", "\\")
    value = re.sub(r"\\+", r"\\", value).strip('"')
    return value.rstrip("\\").casefold()


def _join_path(*parts):
    values = [part for part in parts if part not in (None, "")]
    if not values:
        return None

    result = values[0]
    for value in values[1:]:
        if result.endswith(("\\", "/")):
            result += value.lstrip("\\/")
        elif value.startswith(("\\", "/")):
            result += value
        else:
            result += "\\" + value
    return result


def _is_absolute(path):
    return bool(re.match(r"^[A-Za-z]:[\\/]", path or "") or (path or "").startswith("\\\\"))


def _drive_of(path):
    match = re.match(r"^([A-Za-z]:)", path or "")
    return match.group(1).upper() if match else None


def _name_compatible(expected, actual):
    expected = (expected or "").strip().casefold()
    actual = (actual or "").strip().casefold()
    if expected == actual:
        return True
    if (expected.endswith(".") or actual.endswith(".")) and expected.rstrip(".") == actual.rstrip(
        "."
    ):
        return True

    # Short (8.3) names share the first six characters and the extension.
    if "~" in expected or "~" in actual:
        expected_stem, _, expected_ext = expected.partition(".")
        actual_stem, _, actual_ext = actual.partition(".")
        if expected_ext == actual_ext and expected_stem[:6] == actual_stem[:6]:
            return True
    return False


def _compatible_tails(expected, actual):
    if not expected:
        return True
    if len(actual) < len(expected):
        return False
    return all(
        _name_compatible(expected_name, actual_name)
        for expected_name, actual_name in zip(expected, actual[-len(expected) :], strict=False)
    )


def _compatible_prefix(expected, actual):
    if not expected or not actual:
        return False
    return all(
        _name_compatible(expected_name, actual_name)
        for expected_name, actual_name in zip(expected, actual, strict=False)
    )


def _find_segments(parts, segments):
    if not segments:
        return None
    for index in range(len(parts) - len(segments) + 1):
        if all(
            _name_compatible(expected, actual)
            for expected, actual in zip(
                segments, parts[index : index + len(segments)], strict=False
            )
        ):
            return index
    return None


class SourceField:
    """A parsed field that supports an interpretation."""

    def __init__(self, path, value, role=None, offset=None, size=None, note=None):
        self.path = path
        self.value = value
        self.role = role
        self.offset = offset
        self.size = size
        self.note = note

    @property
    def pointer(self):
        pointer = ""
        for part in _path_parts(self.path):
            pointer += "/" + str(part).replace("~", "~0").replace("/", "~1")
        return pointer or "/"

    def resolve(self, view):
        return view.resolve(self.path)

    def to_dict(self):
        return {
            "role": self.role,
            "path": self.path,
            "pointer": self.pointer,
            "value": _jsonable(self.value),
            "offset": self.offset,
            "size": self.size,
            "note": self.note,
        }

    as_dict = to_dict

    def __getitem__(self, key):
        return self.to_dict()[key]

    def get(self, key, default=None):
        return self.to_dict().get(key, default)


class Interpretation:
    """One possible reading of the link target."""

    def __init__(
        self,
        identifier,
        kind,
        label,
        display_path=None,
        folder_identifier=None,
        volume=None,
        status=INSUFFICIENT_EVIDENCE,
        sources=None,
        checks=None,
        explanation=None,
        path_observations=None,
    ):
        self.id = identifier
        self.identifier = identifier
        self.kind = kind
        self.label = label
        self.display_path = display_path
        self.folder_identifier = folder_identifier
        self.volume = volume
        self.status = status
        self.sources = sources or []
        self.checks = checks or []
        self.explanation = explanation
        self.path_observations = path_observations or []

    @property
    def evidence_status(self):
        return self.status

    @property
    def consistent(self):
        return self.status == CONSISTENT

    @property
    def sufficient_evidence(self):
        return self.status != INSUFFICIENT_EVIDENCE

    @property
    def fields(self):
        return self.sources

    def trace(self):
        steps = [
            {
                "step": 0,
                "kind": "interpretation",
                "id": self.id,
                "label": self.label,
                "path": None,
                "pointer": None,
                "value": self.display_path,
                "display_path": self.display_path,
                "status": self.status,
            }
        ]
        for index, source in enumerate(self.sources, 1):
            field = source.to_dict()
            field["step"] = index
            field["kind"] = "field"
            steps.append(field)
        return steps

    def walk(self):
        yield from self.trace()

    def provenance(self):
        return list(reversed(self.trace()[1:]))

    def resolve(self, view, index):
        return self.sources[index].resolve(view)

    def to_dict(self):
        return {
            "id": self.id,
            "kind": self.kind,
            "label": self.label,
            "display_path": self.display_path,
            "folder_identifier": _jsonable(self.folder_identifier),
            "volume": _jsonable(self.volume),
            "status": self.status,
            "evidence_status": self.status,
            "consistent": self.consistent,
            "consistent_evidence": self.consistent,
            "sufficient_evidence": self.sufficient_evidence,
            "checks": _jsonable(self.checks),
            "explanation": self.explanation,
            "sources": [source.to_dict() for source in self.sources],
            "path_observations": [
                {
                    "kind": observation.get("kind"),
                    "path": observation.get("path"),
                    "absolute": observation.get("absolute"),
                    "note": observation.get("note"),
                }
                for observation in self.path_observations
            ],
            "steps": self.trace(),
        }

    as_dict = to_dict

    def __getitem__(self, key):
        return self.to_dict()[key]

    def get(self, key, default=None):
        return self.to_dict().get(key, default)

    def keys(self):
        return self.to_dict().keys()


class ForensicView:
    """A reviewer-oriented view over one parsed LNK file."""

    def __init__(self, lnk):
        if not hasattr(lnk, "get_json"):
            from LnkParse3.lnk_file import LnkFile

            lnk = LnkFile(fhandle=lnk) if hasattr(lnk, "read") else LnkFile(indata=lnk)
        self.lnk = lnk
        try:
            self._data = lnk.get_json(get_all=True)
        except Exception:
            self._data = {
                "header": {},
                "data": {},
                "extra": {},
                "link_info": {},
                "target": {},
            }
        self._offsets = self._compute_offsets()
        self._extra_blocks = self._compute_extra_blocks()
        self._target_nodes = self._build_target_nodes()

        self.folder_identifiers = self._build_folder_identifiers()
        self.volumes = self._build_volumes()
        self.volume = self._volume_summary()
        self.path_observations = self._build_path_observations()

        interpretations = self._build_interpretations()
        self.interpretations = interpretations
        self.redirect = self._build_redirect()
        self.status = self._overall_status()
        self.selected = None
        self._cursor = 0

    def _compute_offsets(self):
        header_size = self._safe_size(self.lnk.header, 76)
        targets_size = self._safe_size(self.lnk.targets)
        info_size = self._safe_size(self.lnk.info)
        string_size = self._safe_size(self.lnk.string_data)

        link_info_start = header_size + targets_size
        string_start = link_info_start + info_size
        extra_start = string_start + string_size
        return {
            "header": 0,
            "id_list": header_size,
            "targets": header_size + 2,
            "link_info": link_info_start,
            "string_data": string_start,
            "extra": extra_start,
            "targets_size": targets_size,
            "info_size": info_size,
            "string_size": string_size,
        }

    @staticmethod
    def _safe_size(value, default=0):
        try:
            return value.size() if value is not None else default
        except Exception:
            return default

    def _compute_extra_blocks(self):
        blocks = {}
        position = self._offsets["extra"]
        for extra in self.lnk.extras.data:
            try:
                size = extra.size()
            except Exception:
                break
            blocks.setdefault(extra.name(), (position, size))
            position += size
        return blocks

    def _build_target_nodes(self):
        nodes = []
        if not self.lnk.targets:
            return nodes

        position = self._offsets["targets"]
        relative = 0
        for index, target in enumerate(self.lnk.targets):
            try:
                size = target.size()
                item = target.as_item()
            except Exception:
                break
            nodes.append(
                {
                    "index": index,
                    "offset": position,
                    "relative_offset": relative,
                    "size": size,
                    "class": item.get("class"),
                    "item": item,
                }
            )
            position += size
            relative += size
        return nodes

    def _resolve_offset(self, offset):
        if not isinstance(offset, int) or not self._target_nodes:
            return None

        for node in self._target_nodes:
            if node["relative_offset"] == offset:
                return node, "relative_to_id_list"

        chain_start = self._offsets["targets"]
        if offset >= chain_start:
            relative = offset - chain_start
            for node in self._target_nodes:
                if node["relative_offset"] == relative:
                    return node, "absolute_file_offset"

        id_list_start = self._offsets["id_list"]
        if offset >= id_list_start:
            relative = offset - id_list_start
            for node in self._target_nodes:
                if node["relative_offset"] == relative:
                    return node, "relative_to_link_target_id_list"
        return None

    def _field(self, path, role=None, note=None):
        try:
            offset = self._field_offset(path)
            size = self._field_size(path)
        except Exception:
            offset = None
            size = None
        return SourceField(
            path,
            self._resolve(path),
            role=role,
            offset=offset,
            size=size,
            note=note,
        )

    def _resolve(self, path):
        if isinstance(path, SourceField):
            path = path.path
        elif isinstance(path, dict):
            path = path.get("path") or path.get("pointer")

        if path in (None, ""):
            return None
        if path.startswith("/"):
            path = path[1:].replace("/", ".")

        current = self._data
        for part in _path_parts(path):
            if isinstance(current, dict):
                current = current.get(part)
            elif isinstance(current, list) and isinstance(part, int):
                if part >= len(current):
                    return None
                current = current[part]
            else:
                return None
        return current

    def _field_offset(self, path):
        parts = _path_parts(path)
        if not parts:
            return None

        if parts[0] == "header" and len(parts) == 2:
            field = HEADER_FIELDS.get(parts[1])
            return self._offsets["header"] + field[0] if field else None

        if parts[:2] == ["target", "items"] and len(parts) >= 3:
            index = parts[2]
            if not isinstance(index, int) or index >= len(self._target_nodes):
                return None
            node = self._target_nodes[index]
            if len(parts) == 3:
                return node["offset"]
            if parts[3] == "primary_name":
                return node["offset"] + 14
            if parts[3] == "guid":
                return node["offset"] + 4
            if parts[3] == "volume_identifier":
                return node["offset"] + 4
            if parts[3] == "volume_name":
                return node["offset"] + 3
            if parts[3:5] == ["file_entry", "primary_name"]:
                return node["offset"] + 24
            return node["offset"]

        if parts[0] == "link_info" and self.lnk.info is not None:
            base = self._offsets["link_info"]
            if parts[1] == "local_base_path":
                return base + self.lnk.info.local_base_path_offset()
            if parts[1] == "local_base_path_unicode":
                return base + self.lnk.info.local_base_path_offset_unicode()
            if parts[1] == "common_path_suffix":
                return base + self.lnk.info.common_path_suffix_offset()
            if parts[1] == "common_path_suffix_unicode":
                return base + self.lnk.info.common_path_suffix_offset_unicode()
            if parts[1] == "location_info":
                volume_id = self.lnk.info.volume_id_offset()
                if parts[2] in ("r_drive_type", "drive_type"):
                    return base + volume_id + 4
                if parts[2] == "drive_serial_number":
                    return base + volume_id + 8
                if parts[2] == "volume_label_offset":
                    return base + volume_id + 12
                if parts[2] == "volume_label" and hasattr(self.lnk.info, "volume_label_offset"):
                    return base + volume_id + self.lnk.info.volume_label_offset()
                if parts[2] == "volume_label_unicode" and hasattr(
                    self.lnk.info, "volume_label_unicode_offset"
                ):
                    offset = self.lnk.info.volume_label_unicode_offset()
                    if offset:
                        return base + volume_id + offset

        if parts[0] == "extra":
            block = self._extra_blocks.get(parts[1])
            if block is None:
                return None
            base, _ = block
            if parts[1] == "KNOWN_FOLDER_LOCATION_BLOCK":
                if parts[2] == "known_folder_id":
                    return base + 8
                if parts[2] == "offset":
                    return base + 24
            if parts[1] == "SPECIAL_FOLDER_LOCATION_BLOCK":
                if parts[2] == "special_folder_id":
                    return base + 8
                if parts[2] == "offset":
                    return base + 12
            if parts[1] == "DISTRIBUTED_LINK_TRACKER_BLOCK":
                field_offsets = {
                    "machine_identifier": 16,
                    "droid_volume_identifier": 32,
                    "droid_file_identifier": 48,
                    "birth_droid_volume_identifier": 64,
                    "birth_droid_file_identifier": 80,
                }
                if parts[2] in field_offsets:
                    return base + field_offsets[parts[2]]
            return None

        if parts[0] == "data":
            string_fields = self._string_field_offsets()
            field = string_fields.get(parts[1])
            return field[0] if field else None
        return None

    def _field_size(self, path):
        parts = _path_parts(path)
        if not parts:
            return None
        if parts[0] == "header" and len(parts) == 2:
            field = HEADER_FIELDS.get(parts[1])
            return field[1] if field else None
        if parts[:2] == ["target", "items"] and len(parts) >= 3:
            index = parts[2]
            if isinstance(index, int) and index < len(self._target_nodes):
                node = self._target_nodes[index]
                if len(parts) == 3:
                    return node["size"]
                if parts[3] in ("guid", "volume_identifier"):
                    return 16
                if parts[3] == "volume_name":
                    return 20
                if parts[3] == "primary_name":
                    return max(node["size"] - 14, 0)
                if parts[3:5] == ["file_entry", "primary_name"]:
                    return max(node["size"] - 24, 0)
                return node["size"]
        if parts[0] == "data":
            field = self._string_field_offsets().get(parts[1])
            return field[1] if field else None
        if parts[:3] == ["extra", "KNOWN_FOLDER_LOCATION_BLOCK", "known_folder_id"]:
            return 16
        if parts[:3] == ["extra", "KNOWN_FOLDER_LOCATION_BLOCK", "offset"]:
            return 4
        if parts[:3] == ["extra", "SPECIAL_FOLDER_LOCATION_BLOCK", "special_folder_id"]:
            return 4
        if parts[:3] == ["extra", "SPECIAL_FOLDER_LOCATION_BLOCK", "offset"]:
            return 4
        if parts[:3] == ["extra", "DISTRIBUTED_LINK_TRACKER_BLOCK", "machine_identifier"]:
            return 16
        if (
            parts[:2] == ["extra", "DISTRIBUTED_LINK_TRACKER_BLOCK"]
            and len(parts) >= 3
            and parts[2].endswith("_identifier")
        ):
            return 16
        return None

    def _string_field_offsets(self):
        fields = {}
        position = self._offsets["string_data"]
        raw = self.lnk.indata
        triggers = [
            ("description", self.lnk.has_name(), True),
            ("relative_path", self.lnk.has_relative_path(), True),
            ("working_directory", self.lnk.has_working_dir(), True),
            ("command_line_arguments", self.lnk.has_arguments(), False),
            ("icon_location", self.lnk.has_icon_location(), False),
        ]
        for name, present, limit in triggers:
            if not present:
                continue
            if position + 2 > len(raw):
                break
            char_count = unpack("<H", raw[position : position + 2])[0]
            char_count = min(char_count, 260) if limit else char_count
            width = 2 if self.lnk.is_unicode() else 1
            size = 2 + char_count * width
            fields[name] = (position, size)
            position += size
        return fields

    def _extra_block(self, name):
        value = self._data.get("extra", {}).get(name)
        if isinstance(value, list):
            return value[0] if value else None
        return value

    def _nodes_from(self, index):
        if index is None:
            return []
        return _jsonable(self._target_nodes[index:])

    def _build_folder_identifiers(self):
        identifiers = []

        known = self._extra_block("KNOWN_FOLDER_LOCATION_BLOCK")
        if known:
            guid = known.get("known_folder_id")
            info = KNOWN_FOLDERS.get(guid)
            offset = known.get("offset")
            resolved = self._resolve_offset(offset)
            node, offset_kind = resolved or (None, None)
            identifiers.append(
                {
                    "kind": "known_folder",
                    "id": guid,
                    "guid": guid,
                    "known_folder_id": guid,
                    "name": info["name"] if info else None,
                    "recognized": info is not None,
                    "segments": info["segments"] if info else [],
                    "template": info["template"] if info else None,
                    "offset": offset,
                    "offset_kind": offset_kind,
                    "offset_resolved": node is not None,
                    "target_index": node["index"] if node else None,
                    "target_offset": node["offset"] if node else None,
                    "target_relative_offset": node["relative_offset"] if node else None,
                    "target_nodes": self._nodes_from(node["index"] if node else None),
                    "sources": [
                        self._field(
                            "extra.KNOWN_FOLDER_LOCATION_BLOCK.known_folder_id",
                            role="folder_identifier",
                        ),
                        self._field(
                            "extra.KNOWN_FOLDER_LOCATION_BLOCK.offset", role="redirect_offset"
                        ),
                    ],
                }
            )

        special = self._extra_block("SPECIAL_FOLDER_LOCATION_BLOCK")
        if special:
            special_id = special.get("special_folder_id")
            info = SPECIAL_FOLDERS.get(special_id)
            offset = special.get("offset")
            resolved = self._resolve_offset(offset)
            node, offset_kind = resolved or (None, None)
            identifiers.append(
                {
                    "kind": "special_folder",
                    "id": special_id,
                    "special_folder_id": special_id,
                    "known_folder_id": info["known_folder_id"] if info else None,
                    "name": info["name"] if info else None,
                    "recognized": info is not None,
                    "segments": info["segments"] if info else [],
                    "template": info["template"] if info else None,
                    "offset": offset,
                    "offset_kind": offset_kind,
                    "offset_resolved": node is not None,
                    "target_index": node["index"] if node else None,
                    "target_offset": node["offset"] if node else None,
                    "target_relative_offset": node["relative_offset"] if node else None,
                    "target_nodes": self._nodes_from(node["index"] if node else None),
                    "sources": [
                        self._field(
                            "extra.SPECIAL_FOLDER_LOCATION_BLOCK.special_folder_id",
                            role="folder_identifier",
                        ),
                        self._field(
                            "extra.SPECIAL_FOLDER_LOCATION_BLOCK.offset", role="redirect_offset"
                        ),
                    ],
                }
            )

        for node in self._target_nodes:
            item = node["item"]
            if item.get("class") == "Root Folder":
                identifiers.append(
                    {
                        "kind": "root_folder",
                        "id": item.get("guid"),
                        "guid": item.get("guid"),
                        "name": item.get("sort_index"),
                        "sort_index_value": item.get("sort_index_value"),
                        "target_index": node["index"],
                        "target_offset": node["offset"],
                        "offset_resolved": True,
                        "target_nodes": self._nodes_from(node["index"]),
                        "sources": [
                            self._field(
                                f"target.items[{node['index']}].guid", role="folder_identifier"
                            )
                        ],
                    }
                )
            if "volume_identifier" in item:
                identifiers.append(
                    {
                        "kind": "volume_identifier",
                        "id": item.get("volume_identifier"),
                        "volume_identifier": item.get("volume_identifier"),
                        "name": None,
                        "target_index": node["index"],
                        "target_offset": node["offset"],
                        "offset_resolved": True,
                        "target_nodes": self._nodes_from(node["index"]),
                        "sources": [
                            self._field(
                                f"target.items[{node['index']}].volume_identifier",
                                role="volume_identifier",
                            )
                        ],
                    }
                )
        return identifiers

    def _build_volumes(self):
        volumes = []
        link_info = self._data.get("link_info", {})
        location_info = link_info.get("location_info", {})
        local_base_path = link_info.get("local_base_path_unicode") or link_info.get(
            "local_base_path"
        )
        if location_info and link_info.get("location") == "Local":
            sources = []
            for field, role in [
                ("link_info.location_info.drive_type", "drive_type"),
                ("link_info.location_info.drive_serial_number", "volume_serial_number"),
                ("link_info.location_info.volume_label", "volume_label"),
            ]:
                if self._resolve(field) is not None:
                    sources.append(self._field(field, role=role))
            volumes.append(
                {
                    "kind": "link_info_volume",
                    "drive": _drive_of(local_base_path),
                    "drive_type": location_info.get("drive_type"),
                    "r_drive_type": location_info.get("r_drive_type"),
                    "serial_number": location_info.get("drive_serial_number"),
                    "drive_serial_number": location_info.get("drive_serial_number"),
                    "label": location_info.get("volume_label"),
                    "volume_label": location_info.get("volume_label"),
                    "label_unicode": location_info.get("volume_label_unicode"),
                    "volume_label_unicode": location_info.get("volume_label_unicode"),
                    "volume_id_size": location_info.get("volume_id_size"),
                    "sources": sources,
                }
            )
        elif location_info and link_info.get("location") == "Network":
            volumes.append(
                {
                    "kind": "network_location",
                    "net_name": location_info.get("net_name")
                    or location_info.get("net_name_unicode"),
                    "device_name": location_info.get("device_name")
                    or location_info.get("device_name_unicode"),
                    "sources": [
                        self._field("link_info.location_info.net_name", role="network_name")
                        if self._resolve("link_info.location_info.net_name") is not None
                        else self._field(
                            "link_info.location_info.net_name_unicode", role="network_name"
                        )
                    ],
                }
            )

        for node in self._target_nodes:
            item = node["item"]
            if "volume_name" in item or "volume_identifier" in item:
                entry = {
                    "kind": "target_volume",
                    "drive": _drive_of(item.get("volume_name")),
                    "volume_name": item.get("volume_name"),
                    "volume_identifier": item.get("volume_identifier"),
                    "flags": item.get("flags"),
                    "target_index": node["index"],
                    "target_offset": node["offset"],
                    "sources": [],
                }
                if "volume_name" in item:
                    entry["sources"].append(
                        self._field(
                            f"target.items[{node['index']}].volume_name", role="volume_name"
                        )
                    )
                if "volume_identifier" in item:
                    entry["sources"].append(
                        self._field(
                            f"target.items[{node['index']}].volume_identifier",
                            role="volume_identifier",
                        )
                    )
                volumes.append(entry)

        tracker = self._extra_block("DISTRIBUTED_LINK_TRACKER_BLOCK")
        if tracker:
            volumes.append(
                {
                    "kind": "distributed_link_tracker",
                    "droid_volume_identifier": tracker.get("droid_volume_identifier"),
                    "birth_droid_volume_identifier": tracker.get("birth_droid_volume_identifier"),
                    "machine_identifier": tracker.get("machine_identifier"),
                    "sources": [
                        self._field(
                            "extra.DISTRIBUTED_LINK_TRACKER_BLOCK.droid_volume_identifier",
                            role="droid_volume_identifier",
                        )
                    ],
                }
            )
        return volumes

    def _volume_summary(self):
        summary = {
            "drive": None,
            "drive_type": None,
            "r_drive_type": None,
            "label": None,
            "volume_label": None,
            "label_unicode": None,
            "volume_label_unicode": None,
            "serial_number": None,
            "drive_serial_number": None,
            "volume_id_size": None,
            "volume_name": None,
            "volume_identifier": None,
            "droid_volume_identifier": None,
            "machine_identifier": None,
            "sources": [],
        }
        for volume in self.volumes:
            for key in (
                "drive",
                "drive_type",
                "r_drive_type",
                "label",
                "volume_label",
                "label_unicode",
                "volume_label_unicode",
                "serial_number",
                "drive_serial_number",
                "volume_id_size",
                "volume_name",
                "volume_identifier",
                "droid_volume_identifier",
                "machine_identifier",
            ):
                if summary.get(key) is None and volume.get(key) is not None:
                    summary[key] = volume[key]
            summary["sources"].extend(volume.get("sources", []))

        if summary["label"] is None:
            summary["label"] = summary["label_unicode"]
        if summary["volume_label"] is None:
            summary["volume_label"] = summary["volume_label_unicode"] or summary["label"]
        if summary["serial_number"] is None:
            summary["serial_number"] = summary["drive_serial_number"]

        if summary["drive"] is None:
            link_info = self._data.get("link_info", {})
            summary["drive"] = _drive_of(
                link_info.get("local_base_path_unicode") or link_info.get("local_base_path")
            )
        return summary

    def _target_path(self):
        base = None
        parts = []
        sources = []
        for node in self._target_nodes:
            item = node["item"]
            class_name = item.get("class")
            if class_name == "File entry":
                name = item.get("primary_name")
                if name:
                    parts.append(name)
                    sources.append(
                        self._field(
                            f"target.items[{node['index']}].primary_name", role="path_component"
                        )
                    )
            elif class_name == "Users files folder":
                file_entry = item.get("file_entry") or {}
                name = file_entry.get("primary_name")
                if name:
                    parts.append(name)
                    sources.append(
                        self._field(
                            f"target.items[{node['index']}].file_entry.primary_name",
                            role="path_component",
                        )
                    )
            elif "volume_name" in item:
                name = item.get("volume_name")
                if name and re.match(r"^[A-Za-z]:[\\/]?$", name):
                    base = name
                    sources.append(
                        self._field(
                            f"target.items[{node['index']}].volume_name", role="volume_name"
                        )
                    )
                elif name:
                    parts.append(name)
                    sources.append(
                        self._field(
                            f"target.items[{node['index']}].volume_name", role="path_component"
                        )
                    )

        if base is None:
            for identifier in self.folder_identifiers:
                if identifier["kind"] == "root_folder":
                    name = identifier.get("name")
                    if name and name not in ("My Computer", "Network"):
                        base = name
                        sources.extend(identifier.get("sources", []))
                    break

        path = _join_path(base, *parts) if base or parts else None
        return path, sources

    def _build_path_observations(self):
        observations = []

        link_info = self._data.get("link_info", {})
        base = link_info.get("local_base_path_unicode") or link_info.get("local_base_path")
        suffix = link_info.get("common_path_suffix_unicode") or link_info.get("common_path_suffix")
        net_name = link_info.get("location_info", {}).get("net_name") or link_info.get(
            "location_info", {}
        ).get("net_name_unicode")
        sources = []
        if base:
            sources.append(
                self._field(
                    "link_info.local_base_path_unicode"
                    if link_info.get("local_base_path_unicode")
                    else "link_info.local_base_path",
                    role="path_base",
                )
            )
        if suffix:
            sources.append(
                self._field(
                    "link_info.common_path_suffix_unicode"
                    if link_info.get("common_path_suffix_unicode")
                    else "link_info.common_path_suffix",
                    role="path_suffix",
                )
            )
        if base or suffix or net_name:
            path = (
                _join_path(net_name, suffix) if net_name and not base else _join_path(base, suffix)
            )
            observations.append(
                {
                    "kind": "link_info",
                    "path": path,
                    "absolute": _is_absolute(path),
                    "sources": sources,
                    "note": None,
                }
            )

        target_path, target_sources = self._target_path()
        if target_path:
            observations.append(
                {
                    "kind": "target_id_list",
                    "path": target_path,
                    "absolute": _is_absolute(target_path),
                    "sources": target_sources,
                    "note": "Path reconstructed from the original shell item nodes.",
                }
            )

        relative = self._data.get("data", {}).get("relative_path")
        working_directory = self._data.get("data", {}).get("working_directory")
        if relative:
            if _is_absolute(relative):
                path = relative
            elif working_directory:
                path = ntpath.normpath(ntpath.join(working_directory, relative))
            else:
                path = relative
            relative_sources = [self._field("data.relative_path", role="relative_path")]
            if working_directory:
                relative_sources.append(
                    self._field("data.working_directory", role="working_directory")
                )
            observations.append(
                {
                    "kind": "relative_path",
                    "path": path,
                    "absolute": _is_absolute(path),
                    "sources": relative_sources,
                    "note": None if _is_absolute(path) else "Relative path could not be resolved.",
                }
            )

        metadata = self._extra_block("METADATA_PROPERTIES_BLOCK")
        if metadata:
            for store_index, store in enumerate(metadata.get("property_store", [])):
                for value_index, value in enumerate(store.get("serialized_property_values", [])):
                    if value.get("id") == 30 and isinstance(value.get("value"), str):
                        path = value["value"]
                        observations.append(
                            {
                                "kind": "metadata_path_display",
                                "path": path,
                                "absolute": _is_absolute(path),
                                "sources": [
                                    self._field(
                                        "extra.METADATA_PROPERTIES_BLOCK.property_store"
                                        f"[{store_index}].serialized_property_values[{value_index}].value",
                                        role="display_path",
                                    )
                                ],
                                "note": "Item path display property.",
                            }
                        )
        return observations

    def _tail_for_node(self, node):
        if node is None:
            return [], []
        tail = []
        sources = []
        for current in self._target_nodes[node["index"] :]:
            item = current["item"]
            class_name = item.get("class")
            if class_name == "File entry":
                name = item.get("primary_name")
                if name:
                    tail.append(name)
                    sources.append(
                        self._field(
                            f"target.items[{current['index']}].primary_name", role="path_component"
                        )
                    )
            elif class_name == "Users files folder":
                name = (item.get("file_entry") or {}).get("primary_name")
                if name:
                    tail.append(name)
                    sources.append(
                        self._field(
                            f"target.items[{current['index']}].file_entry.primary_name",
                            role="path_component",
                        )
                    )
        return tail, sources

    def _match_known_path(self, info, tail):
        hint = info.get("segments") or []
        for observation in self.path_observations:
            path = observation.get("path")
            if not path:
                continue
            parts = _split_path(path)
            index = _find_segments(parts, hint)
            if index is None:
                continue
            rest = parts[index + len(hint) :]
            if _compatible_tails(tail, rest):
                return observation, "exact"

        for observation in self.path_observations:
            path = observation.get("path")
            if not path:
                continue
            parts = _split_path(path)
            index = _find_segments(parts, hint)
            if index is None:
                continue
            rest = parts[index + len(hint) :]
            if _compatible_prefix(tail, rest):
                return observation, "partial"
        return None, None

    def _compose_known_path(self, info, tail):
        observation, match = self._match_known_path(info, tail)
        if observation and match == "exact":
            return observation["path"], observation, match

        template = info.get("template")
        segments = info.get("segments") or []
        drive = self.volume.get("drive")
        if template and template.startswith("%"):
            base = template
        elif drive and segments:
            base = drive + "\\" + "\\".join(segments)
        elif segments:
            base = "\\".join(segments)
        else:
            base = info.get("name")

        path = _join_path(base, *tail) if base or tail else None
        return path, observation, match

    def _folder_checks(self, identifier):
        checks = []
        known = next(
            (item for item in self.folder_identifiers if item["kind"] == "known_folder"), None
        )
        special = next(
            (item for item in self.folder_identifiers if item["kind"] == "special_folder"), None
        )

        if identifier["kind"] == "known_folder":
            if not identifier.get("recognized"):
                checks.append(
                    {
                        "check": "folder_identifier",
                        "status": "unknown",
                        "detail": "Known folder GUID is not in the local mapping.",
                    }
                )
            elif special and special.get("recognized"):
                if special.get("known_folder_id") == identifier.get("guid"):
                    checks.append(
                        {
                            "check": "folder_identifier",
                            "status": "corroborated",
                            "detail": "KnownFolderDataBlock and SpecialFolderDataBlock resolve to the same folder.",
                        }
                    )
                else:
                    checks.append(
                        {
                            "check": "folder_identifier",
                            "status": "conflict",
                            "detail": "KnownFolderDataBlock and SpecialFolderDataBlock resolve to different folders.",
                        }
                    )
            else:
                checks.append(
                    {
                        "check": "folder_identifier",
                        "status": "observed",
                        "detail": "Known folder GUID is recognized but has no independent folder record.",
                    }
                )
        else:
            if not identifier.get("recognized"):
                checks.append(
                    {
                        "check": "folder_identifier",
                        "status": "unknown",
                        "detail": "Special folder ID is not in the local mapping.",
                    }
                )
            elif known and known.get("recognized"):
                if identifier.get("known_folder_id") == known.get("guid"):
                    checks.append(
                        {
                            "check": "folder_identifier",
                            "status": "corroborated",
                            "detail": "SpecialFolderDataBlock and KnownFolderDataBlock resolve to the same folder.",
                        }
                    )
                else:
                    checks.append(
                        {
                            "check": "folder_identifier",
                            "status": "conflict",
                            "detail": "SpecialFolderDataBlock and KnownFolderDataBlock resolve to different folders.",
                        }
                    )
            else:
                checks.append(
                    {
                        "check": "folder_identifier",
                        "status": "observed",
                        "detail": "Special folder ID is recognized but has no independent folder record.",
                    }
                )

        checks.append(
            {
                "check": "redirect_offset",
                "status": "resolved" if identifier.get("offset_resolved") else "unresolved",
                "detail": (
                    f"Offset {identifier.get('offset')} points at target item "
                    f"{identifier.get('target_index')}."
                    if identifier.get("offset_resolved")
                    else f"Offset {identifier.get('offset')} does not match a parsed target item."
                ),
            }
        )

        volume_check = self._volume_check()
        checks.append(volume_check)
        return checks

    def _volume_check(self):
        link_volume = next(
            (item for item in self.volumes if item["kind"] == "link_info_volume"), None
        )
        target_volume = next(
            (item for item in self.volumes if item["kind"] == "target_volume"), None
        )
        known = next(
            (item for item in self.folder_identifiers if item["kind"] == "known_folder"), None
        )
        if known and target_volume and target_volume.get("volume_identifier") == known.get("guid"):
            return {
                "check": "volume",
                "status": "corroborated",
                "detail": "The target volume identifier is the same GUID as the known folder identifier.",
            }
        if not link_volume or not target_volume:
            return {
                "check": "volume",
                "status": "insufficient",
                "detail": "Volume information is not available from both LinkInfo and the target ID list.",
            }
        if link_volume.get("drive") and target_volume.get("drive"):
            if link_volume["drive"] == target_volume["drive"]:
                return {
                    "check": "volume",
                    "status": "corroborated",
                    "detail": f"Both records identify drive {link_volume['drive']}.",
                }
            return {
                "check": "volume",
                "status": "conflict",
                "detail": "LinkInfo and the target ID list identify different drives.",
            }
        if link_volume.get("serial_number") and target_volume.get("volume_identifier"):
            return {
                "check": "volume",
                "status": "observed",
                "detail": "A serial number and a volume identifier are present, but they are different identifier types.",
            }
        return {
            "check": "volume",
            "status": "insufficient",
            "detail": "Volume records cannot be compared.",
        }

    def _status_from_checks(self, checks, match):
        statuses = {check["status"] for check in checks}
        if "conflict" in statuses:
            return CONFLICT
        if "unknown" in statuses or "unresolved" in statuses:
            return INSUFFICIENT_EVIDENCE
        if match == "exact":
            return CONSISTENT
        if match == "partial":
            return INSUFFICIENT_EVIDENCE
        corroborated = sum(1 for check in checks if check["status"] == "corroborated")
        return CONSISTENT if corroborated >= 3 else INSUFFICIENT_EVIDENCE

    def _build_folder_interpretation(self, identifier):
        node = None
        if identifier.get("target_index") is not None:
            node = self._target_nodes[identifier["target_index"]]
        tail, tail_sources = self._tail_for_node(node)
        path, matched_observation, match = self._compose_known_path(identifier, tail)

        checks = self._folder_checks(identifier)
        if matched_observation:
            checks.append(
                {
                    "check": "display_path",
                    "status": "corroborated" if match == "exact" else "partial",
                    "detail": (
                        f"Reconstructed path agrees with {matched_observation['kind']}."
                        if match == "exact"
                        else f"Reconstructed path only partially agrees with {matched_observation['kind']}."
                    ),
                }
            )
        else:
            checks.append(
                {
                    "check": "display_path",
                    "status": "unresolved",
                    "detail": "No independent path observation confirms the reconstructed path.",
                }
            )

        status = self._status_from_checks(checks, match)
        sources = list(identifier.get("sources", []))
        sources.extend(tail_sources)
        sources.extend(self.volume.get("sources", []))
        if matched_observation:
            sources.extend(matched_observation.get("sources", []))

        name = identifier.get("name") or "unrecognized folder"
        if status == CONSISTENT:
            explanation = f"{name} redirect resolves to {path}; folder identity, volume and display path agree."
        elif status == CONFLICT:
            explanation = f"{name} redirect conflicts with another record in the file."
        else:
            explanation = f"{name} redirect is preserved, but the available fields do not establish agreement."

        kind = (
            "known_folder_redirect"
            if identifier["kind"] == "known_folder"
            else "special_folder_redirect"
        )
        return Interpretation(
            identifier["kind"],
            kind,
            f"{name} redirect",
            display_path=path,
            folder_identifier=identifier,
            volume=self.volume,
            status=status,
            sources=self._dedupe_sources(sources),
            checks=checks,
            explanation=explanation,
            path_observations=self.path_observations,
        )

    def _dedupe_sources(self, sources):
        result = []
        seen = set()
        for source in sources:
            key = (source.path, source.role)
            if key in seen:
                continue
            seen.add(key)
            result.append(source)
        return result

    def _path_corroborated(self, observation):
        path = observation.get("path")
        if not path:
            return False
        normalized = _normalize_path(path)
        for other in self.path_observations:
            if other is observation or not other.get("path"):
                continue
            other_path = _normalize_path(other["path"])
            if (
                normalized == other_path
                or normalized.endswith("\\" + other_path)
                or other_path.endswith("\\" + normalized)
            ):
                return True
        return False

    def _build_path_interpretation(self, observation):
        status = CONSISTENT if self._path_corroborated(observation) else INSUFFICIENT_EVIDENCE
        if observation["kind"] == "link_info":
            identifier = "link_info"
            kind = (
                "local_path"
                if self._data.get("link_info", {}).get("location") == "Local"
                else "network_path"
            )
            label = "LinkInfo path"
        elif observation["kind"] == "target_id_list":
            identifier = "target_id_list"
            kind = "target_path"
            label = "Target ID list path"
        elif observation["kind"] == "relative_path":
            identifier = "relative_path"
            kind = "relative_path"
            label = "Relative path"
        else:
            identifier = "metadata_path"
            kind = "metadata_path"
            label = "Metadata display path"

        checks = [
            {
                "check": "display_path",
                "status": "corroborated" if status == CONSISTENT else "observed",
                "detail": (
                    "Another independent record produces a compatible path."
                    if status == CONSISTENT
                    else "No independent record produces a compatible path."
                ),
            }
        ]
        return Interpretation(
            identifier,
            kind,
            label,
            display_path=observation.get("path"),
            volume=self.volume,
            status=status,
            sources=list(observation.get("sources", [])),
            checks=checks,
            explanation=observation.get("note"),
            path_observations=self.path_observations,
        )

    def _build_interpretations(self):
        interpretations = []
        for identifier in self.folder_identifiers:
            if identifier["kind"] in ("known_folder", "special_folder"):
                interpretations.append(self._build_folder_interpretation(identifier))
                observation = {
                    "kind": identifier["kind"],
                    "path": interpretations[-1].display_path,
                    "absolute": _is_absolute(interpretations[-1].display_path),
                    "sources": interpretations[-1].sources,
                    "note": "Path reconstructed from the folder redirect.",
                }
                self.path_observations.append(observation)

        for observation in list(self.path_observations):
            if observation["kind"] in ("known_folder", "special_folder"):
                continue
            interpretations.append(self._build_path_interpretation(observation))
        return interpretations

    def _build_redirect(self):
        identifiers = [
            identifier
            for identifier in self.folder_identifiers
            if identifier["kind"] in ("known_folder", "special_folder")
        ]
        if not identifiers:
            return None

        primary = identifiers[0]
        interpretation = next(
            (item for item in self.interpretations if item.id == primary["kind"]),
            None,
        )
        return {
            "kind": (
                "known_folder_redirect"
                if primary["kind"] == "known_folder"
                else "special_folder_redirect"
            ),
            "folder_identifier": _jsonable(primary),
            "folder": _jsonable(primary),
            "folder_id": primary.get("id"),
            "folder_name": primary.get("name"),
            "known_folder_id": primary.get("known_folder_id"),
            "known_folder_name": primary.get("name"),
            "special_folder_id": primary.get("special_folder_id"),
            "offset": primary.get("offset"),
            "offset_resolved": primary.get("offset_resolved"),
            "target_nodes": primary.get("target_nodes", []),
            "volume": _jsonable(self.volume),
            "volume_info": _jsonable(self.volume),
            "display_path": interpretation.display_path if interpretation else None,
            "display_paths": _jsonable(self.path_observations),
            "status": interpretation.status if interpretation else INSUFFICIENT_EVIDENCE,
            "interpretation_ids": [
                item.id for item in self.interpretations if item.folder_identifier is not None
            ],
            "sources": [
                source.to_dict() for source in (interpretation.sources if interpretation else [])
            ],
        }

    def _overall_status(self):
        known_interpretations = [item for item in self.interpretations if item.id == "known_folder"]
        folder_interpretations = [
            item for item in self.interpretations if item.folder_identifier is not None
        ]
        scoped = known_interpretations or folder_interpretations or self.interpretations
        statuses = {item.status for item in scoped}
        if CONFLICT in statuses:
            return CONFLICT
        if CONSISTENT in statuses:
            return CONSISTENT
        return INSUFFICIENT_EVIDENCE

    @property
    def choices(self):
        return [item.id for item in self.interpretations]

    @property
    def data(self):
        return self.as_dict()

    @property
    def json(self):
        return self.as_dict()

    @property
    def target_nodes(self):
        return _jsonable(self._target_nodes)

    @property
    def display_paths(self):
        return _jsonable(self.path_observations)

    @property
    def folder_ids(self):
        return [
            identifier.get("id")
            for identifier in self.folder_identifiers
            if identifier.get("id") is not None
        ]

    @property
    def interpretations_by_id(self):
        return {item.id: item for item in self.interpretations}

    @property
    def evidence_status(self):
        return self.status

    @property
    def consistent(self):
        return self.status == CONSISTENT

    @property
    def sufficient_evidence(self):
        return self.status != INSUFFICIENT_EVIDENCE

    @property
    def known_folder_id(self):
        identifier = next(
            (item for item in self.folder_identifiers if item["kind"] == "known_folder"), None
        )
        return identifier.get("guid") if identifier else None

    @property
    def known_folder_name(self):
        identifier = next(
            (item for item in self.folder_identifiers if item["kind"] == "known_folder"), None
        )
        return identifier.get("name") if identifier else None

    @property
    def special_folder_id(self):
        identifier = next(
            (item for item in self.folder_identifiers if item["kind"] == "special_folder"), None
        )
        return identifier.get("special_folder_id") if identifier else None

    @property
    def special_folder_name(self):
        identifier = next(
            (item for item in self.folder_identifiers if item["kind"] == "special_folder"), None
        )
        return identifier.get("name") if identifier else None

    @property
    def display_path(self):
        for interpretation in self.interpretations:
            if interpretation.status == CONSISTENT and interpretation.display_path:
                return interpretation.display_path
        for interpretation in self.interpretations:
            if interpretation.display_path:
                return interpretation.display_path
        for observation in self.path_observations:
            if observation.get("path"):
                return observation["path"]
        return None

    def select(self, identifier):
        if isinstance(identifier, Interpretation):
            interpretation = identifier
        elif isinstance(identifier, int):
            interpretation = self.interpretations[identifier]
        else:
            value = str(identifier).casefold()
            interpretation = next(
                (
                    item
                    for item in self.interpretations
                    if value in (item.id.casefold(), item.kind.casefold(), item.label.casefold())
                ),
                None,
            )
            if interpretation is None:
                raise KeyError(f"No interpretation named {identifier!r}")
        self.selected = interpretation
        self._cursor = 0
        return interpretation

    select_interpretation = select

    def get_interpretation(self, identifier):
        current = self.selected
        try:
            return self.select(identifier)
        except KeyError:
            self.selected = current
            raise

    def _active_interpretation(self, identifier=None):
        if identifier is not None:
            return self.select(identifier)
        if self.selected is not None:
            return self.selected
        if not self.interpretations:
            return None
        self.selected = next(
            (
                item
                for item in self.interpretations
                if item.id in ("known_folder", "special_folder")
            ),
            self.interpretations[0],
        )
        self._cursor = 0
        return self.selected

    def trace(self, identifier=None):
        interpretation = self._active_interpretation(identifier)
        if interpretation is None:
            return []
        return interpretation.trace()

    def walk(self, identifier=None):
        yield from self.trace(identifier)

    def provenance(self, identifier=None):
        interpretation = self._active_interpretation(identifier)
        if interpretation is None:
            return []
        return interpretation.provenance()

    def step_back(self, identifier=None, step=None):
        interpretation = self._active_interpretation(identifier)
        if interpretation is None:
            raise KeyError("No interpretation has been selected")
        steps = interpretation.trace()
        if step is not None:
            self._cursor = max(0, min(step, len(steps) - 1))
        else:
            self._cursor = min(self._cursor + 1, len(steps) - 1)
        return steps[self._cursor]

    def step_to(self, step, identifier=None):
        return self.step_back(identifier=identifier, step=step)

    @property
    def current_step(self):
        return self._cursor

    def resolve(self, path):
        return self._resolve(path)

    def as_json(self, indent=4):
        return json.dumps(
            self.as_dict(),
            indent=indent,
            separators=(",", ": "),
            default=str,
            sort_keys=True,
        )

    to_json = as_json

    def get_json(self):
        return self.as_dict()

    def print_json(self, indent=4):
        print(self.as_json(indent=indent))

    def as_dict(self):
        primary = next(
            (item for item in self.interpretations if item.folder_identifier is not None),
            None,
        )
        data = {
            "schema": "lnk-forensic-view",
            "schema_version": SCHEMA_VERSION,
            "status": self.status,
            "evidence_status": self.status,
            "classification": self.status,
            "consistent": self.consistent,
            "consistent_evidence": self.consistent,
            "sufficient_evidence": self.sufficient_evidence,
            "sufficient": self.sufficient_evidence,
            "evidence_sufficient": self.sufficient_evidence,
            "evidence_insufficient": not self.sufficient_evidence,
            "known_folder_id": self.known_folder_id,
            "known_folder_name": self.known_folder_name,
            "special_folder_id": self.special_folder_id,
            "special_folder_name": self.special_folder_name,
            "folder_ids": self.folder_ids,
            "volume": _jsonable(self.volume),
            "volume_info": _jsonable(self.volume),
            "display_path": self.display_path,
            "display_paths": self.display_paths,
            "folder_identifiers": _jsonable(self.folder_identifiers),
            "volumes": _jsonable(self.volumes),
            "path_observations": _jsonable(self.path_observations),
            "target_nodes": self.target_nodes,
            "redirect": _jsonable(self.redirect),
            "evidence": {
                "status": self.status,
                "consistent": self.consistent,
                "sufficient": self.sufficient_evidence,
                "checks": _jsonable(primary.checks if primary else []),
            },
            "interpretations": [item.to_dict() for item in self.interpretations],
        }
        if self.selected is not None:
            data["selected_id"] = self.selected.id
            data["selected"] = self.selected.to_dict()
            data["trace"] = self.selected.trace()
        return data

    to_dict = as_dict

    def __getitem__(self, key):
        return self.as_dict()[key]

    def get(self, key, default=None):
        return self.as_dict().get(key, default)

    def keys(self):
        return self.as_dict().keys()

    def __contains__(self, key):
        return key in self.as_dict()


def forensic_view(lnk=None, indata=None, cp=None):
    if isinstance(lnk, (bytes, bytearray, memoryview)) and indata is None:
        indata = lnk
        lnk = None
    if lnk is None:
        from LnkParse3.lnk_file import LnkFile

        lnk = LnkFile(indata=indata, cp=cp)
    return ForensicView(lnk)


def build_forensic_view(lnk=None, indata=None, cp=None):
    return forensic_view(lnk=lnk, indata=indata, cp=cp)


def get_forensic_view(lnk=None, indata=None, cp=None):
    return forensic_view(lnk=lnk, indata=indata, cp=cp)


def analyze(lnk=None, indata=None, cp=None):
    return forensic_view(lnk=lnk, indata=indata, cp=cp)
