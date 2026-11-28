"""Static report of shortcuts that reference a company network share.

The report is evidence-driven: a server name that merely happens to occur in a
free-text field is never treated as proof of a shared drive. Only values read
from structured network structures confirm a share or a relative path segment.
Every finding therefore carries the exact parsed field it came from.

Structured evidence sources:

* ``link_info.location_info.net_name`` / ``net_name_unicode`` -- the
  CommonNetworkRelativeLink structure (UNC share name).
* ``target.items[*].location`` of a ``Network location`` shell item -- a UNC
  share name stored in the LinkTargetIDList.
* ``link_info.common_path_suffix`` / ``common_path_suffix_unicode`` -- the
  path relative to the share root, only when the link is a network link.

Anything server-name-like found in other fields (command line arguments,
tracker machine identifiers, ...) is reported as *unconfirmed* instead, and a
token is only flagged when it relates to a share this shortcut actually
references. Local-only shortcuts are therefore not reported as network shares.
"""

import re


# Field locations as they appear in the output of LnkFile.get_json().
LINK_INFO = "link_info"
LOCATION_INFO = "link_info.location_info"
TARGET_ITEMS = "target.items"
STRING_DATA = "data"
EXTRA_DATA = "extra"

# A UNC share name: two leading backslashes, a host and a share component.
# The long device form ``\\?\UNC\host\share`` is accepted as well.
_UNC_SHARE_PATTERN = re.compile(r"^(?:\\\\\?\\UNC\\|\\\\)[^\\/]+\\[^\\/]+", re.IGNORECASE)
# A server-name-like token: two leading backslashes plus a host, no share.
_SERVER_NAME_PATTERN = re.compile(r"\\\\[A-Za-z0-9_.$-]{2,}")

# Free-text StringData fields that must never confirm a share on their own.
_UNCONFIRMED_STRING_FIELDS = (
    "description",
    "working_directory",
    "command_line_arguments",
    "icon_location",
)


def _is_share_name(value):
    return bool(value) and bool(_UNC_SHARE_PATTERN.match(value))


def _host_from_share_name(value):
    unc_prefix = "\\\\?\\UNC\\"
    if value.upper().startswith(unc_prefix.upper()):
        value = "\\\\" + value[len(unc_prefix) :]
    return value[2:].split("\\", 1)[0].lower()


def _server_name_tokens(value):
    if not value:
        return []
    return _SERVER_NAME_PATTERN.findall(value)


def _evidence(value, field, **extra):
    item = {"field": field, "value": value}
    item.update(extra)
    return item


def _is_network_link(link_info):
    return link_info.get("location") == "Network"


def _share_name_from_link_info(document):
    link_info = document.get(LINK_INFO) or {}
    if not _is_network_link(link_info):
        return []

    location_info = link_info.get("location_info") or {}
    evidence = []
    for key in ("net_name", "net_name_unicode"):
        value = location_info.get(key)
        if _is_share_name(value):
            evidence.append(_evidence(value, f"{LOCATION_INFO}.{key}"))
    return evidence


def _share_names_from_targets(document):
    items = (document.get("target") or {}).get("items") or []
    evidence = []
    for index, item in enumerate(items):
        if not item or item.get("class") != "Network location":
            continue
        value = item.get("location")
        if _is_share_name(value):
            evidence.append(_evidence(value, f"{TARGET_ITEMS}[{index}].location", item_index=index))
    return evidence


def _relative_segments(document, share_evidence):
    # A suffix is a share-relative segment only for a confirmed network link.
    if not share_evidence:
        return []

    link_info = document.get(LINK_INFO) or {}
    segments = []
    for key in ("common_path_suffix", "common_path_suffix_unicode"):
        value = link_info.get(key)
        if value:
            segments.append(_evidence(value, f"{LINK_INFO}.{key}"))
    return segments


def _hosts_of(share_evidence):
    hosts = set()
    for entry in share_evidence:
        hosts.add(_host_from_share_name(entry["value"]))
    return hosts


def _relates_to_confirmed_share(token, confirmed_hosts):
    host = token[2:].split("\\", 1)[0].lower()
    return host in confirmed_hosts


def _unconfirmed_from_string_data(document, confirmed_hosts):
    string_data = document.get(STRING_DATA) or {}
    findings = []
    for key in _UNCONFIRMED_STRING_FIELDS:
        value = string_data.get(key)
        for token in _server_name_tokens(value):
            if not _relates_to_confirmed_share(token, confirmed_hosts):
                continue
            findings.append(
                {
                    "token": token,
                    "field": f"{STRING_DATA}.{key}",
                    "reason": "server-name-like text outside a structured network field",
                }
            )
    return findings


def _unconfirmed_from_tracker(document, confirmed_hosts):
    extra = document.get(EXTRA_DATA) or {}
    tracker = extra.get("DISTRIBUTED_LINK_TRACKER_BLOCK") or {}
    machine_id = tracker.get("machine_identifier")
    if not machine_id or machine_id.lower() not in confirmed_hosts:
        return []

    token = f"\\\\{machine_id}"
    return [
        {
            "token": token,
            "field": f"{EXTRA_DATA}.DISTRIBUTED_LINK_TRACKER_BLOCK.machine_identifier",
            "reason": "tracker machine identifier is a host name, not a share name",
        }
    ]


def build_share_report(document):
    """Build a field-source-filtered report from a parsed LNK document.

    ``document`` is the mapping returned by :meth:`LnkFile.get_json`.
    The document is read only; nothing is mutated.

    The returned mapping has three sections:

    * ``share_names`` -- UNC share names confirmed by structured network
      fields. A name seen in more than one field keeps one evidence entry per
      field so every field location is independently traceable.
    * ``relative_segments`` -- share-relative path segments of a confirmed
      network link, each with the structured field it was read from.
    * ``unconfirmed`` -- server-name-like tokens that mention a confirmed
      host but live in a field that cannot confirm a shared drive on its own.
    """
    share_evidence = []
    share_evidence.extend(_share_name_from_link_info(document))
    share_evidence.extend(_share_names_from_targets(document))

    grouped = {}
    for entry in share_evidence:
        grouped.setdefault(entry["value"], []).append(entry)

    share_names = [
        {"share_name": value, "evidence": entries} for value, entries in sorted(grouped.items())
    ]

    confirmed_hosts = _hosts_of(share_evidence)
    unconfirmed = []
    unconfirmed.extend(_unconfirmed_from_string_data(document, confirmed_hosts))
    unconfirmed.extend(_unconfirmed_from_tracker(document, confirmed_hosts))

    return {
        "share_names": share_names,
        "relative_segments": _relative_segments(document, share_evidence),
        "unconfirmed": unconfirmed,
    }


def audit_lnks(documents):
    """Audit an iterable of ``(name, document)`` pairs.

    Shortcuts without structured network evidence or a related unconfirmed
    token are omitted so the report only lists items that need a review.
    """
    report = {}
    for name, document in documents:
        finding = build_share_report(document)
        if finding["share_names"] or finding["relative_segments"] or finding["unconfirmed"]:
            report[name] = finding
    return report
