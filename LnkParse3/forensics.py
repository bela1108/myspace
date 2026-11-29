import re


"""
Forensic annotation export.

Binds analyst field notes ("annotations") to the real LNK StringData fields
and to the exact byte fragments that encode them. A note such as
"this name is verified [1]" references a StringData structure by its source
number, which follows the order defined by [MS-SHLLINK] section 2.4:

    1 = NAME_STRING (the shortcut display/comment text)
    2 = RELATIVE_PATH
    3 = WORKING_DIR
    4 = COMMAND_LINE_ARGUMENTS
    5 = ICON_LOCATION

The display text and the last segment of the relative path may legitimately
hold the same value. An annotation without a source number therefore cannot
be trusted to a single field: every matching field is reported as a candidate
and left "pending_verification".
"""


# field_key -> (MS-SHLLINK StringData source number, human role)
STRING_FIELDS = {
    "description": (1, "display"),
    "relative_path": (2, "reference"),
    "working_directory": (3, "reference"),
    "command_line_arguments": (4, "reference"),
    "icon_location": (5, "reference"),
}

FIELD_BY_SOURCE = {source: key for key, (source, _role) in STRING_FIELDS.items()}

# Annotations either carry an explicit source, e.g. "[1]", or none at all.
SOURCE_PATTERN = re.compile(r"\[(?P<source>[1-5])\]")


class FieldLocator:
    """Locate every present StringData field inside the raw LNK bytes."""

    def __init__(self, lnk_file):
        self._lnk = lnk_file
        self._fields = self._locate_fields()

    def _locate_fields(self):
        string_data = self._lnk.string_data
        section_start = len(self._lnk.indata) - len(string_data.raw())
        locations = string_data.locations()

        fields = {}
        for key in string_data.as_dict():
            value = string_data.value(key)
            if value is None or key not in locations:
                continue

            location = locations[key]
            absolute_start = section_start + location["offset"]
            absolute_end = absolute_start + location["size"]
            fragment = self._lnk.indata[absolute_start:absolute_end]

            source, role = STRING_FIELDS[key]
            fields[key] = {
                "field": key,
                "source_number": source,
                "role": role,
                "value": value,
                "encoding": location["encoding"],
                "offset": absolute_start,
                "value_offset": section_start + location["value_offset"],
                "size": location["size"],
                "value_size": location["value_size"],
                "bytes": fragment,
                "hex": location["hex"],
            }

        return fields

    def fields(self):
        return self._fields

    def by_source(self, source_number):
        key = FIELD_BY_SOURCE.get(int(source_number))
        if key is None or key not in self._fields:
            return None
        return self._fields[key]


def parse_annotation(entry):
    """
    Accept either a plain note, a {'text': ..., 'source': ...} mapping or a
    free-form note containing an inline [n] source marker.
    """
    if isinstance(entry, str):
        match = SOURCE_PATTERN.search(entry)
        return {
            "text": entry,
            "source": int(match.group("source")) if match else None,
        }

    if isinstance(entry, dict):
        text = entry.get("text", "")
        source = entry.get("source")
        return {"text": text, "source": int(source) if source is not None else None}

    raise TypeError("annotation must be a string or a mapping")


def _path_segments(value):
    return [segment for segment in re.split(r"[\\/]+", value) if segment]


def _matches(note_value, field):
    """Exact value match, plus a basename match for path-bearing fields."""
    value = field["value"]
    if note_value == value:
        return "exact"

    path_fields = ("relative_path", "working_directory", "icon_location")
    segments = _path_segments(value)
    if field["field"] in path_fields and segments and segments[-1] == note_value:
        return "path_basename"

    return None


def _candidate(field, match_kind):
    return {
        "field": field["field"],
        "source_number": field["source_number"],
        "role": field["role"],
        "match": match_kind,
        "value": field["value"],
        "offset": field["offset"],
        "value_offset": field["value_offset"],
        "size": field["size"],
        "hex": field["hex"],
    }


def bind_annotation(entry, locator, note_value=None):
    annotation = parse_annotation(entry)
    text = annotation["text"]
    explicit_source = annotation["source"]
    target_value = note_value if note_value is not None else text

    receipt = {
        "annotation": text,
        "claimed_value": target_value,
        "source_number": explicit_source,
        "status": None,
        "confirmation": None,
        "candidates": [],
    }

    if explicit_source is not None:
        field = locator.by_source(explicit_source)
        if field is None:
            receipt["status"] = "source_field_absent"
            receipt["confirmation"] = "unconfirmed"
            return receipt

        match_kind = _matches(target_value, field) or "value_mismatch"
        receipt["candidates"] = [_candidate(field, match_kind)]
        receipt["confirmation"] = field["role"]
        receipt["status"] = "confirmed" if match_kind != "value_mismatch" else "value_mismatch"
        return receipt

    matches = []
    for field in locator.fields().values():
        match_kind = _matches(target_value, field)
        if match_kind:
            matches.append((field, match_kind))

    receipt["candidates"] = [_candidate(field, kind) for field, kind in matches]
    if not matches:
        receipt["status"] = "no_match"
        receipt["confirmation"] = "unconfirmed"
    elif len(matches) == 1:
        field, _kind = matches[0]
        receipt["status"] = "confirmed"
        receipt["confirmation"] = field["role"]
    else:
        receipt["status"] = "pending_verification"
        receipt["confirmation"] = "ambiguous"

    return receipt


def forensic_export(lnk_file, annotations, note_values=None):
    """
    Build the full export. `annotations` is a list of notes; `note_values`
    optionally maps a note index to the value the analyst claims to have
    verified. When omitted, the whole note text is treated as the value.
    """
    locator = FieldLocator(lnk_file)
    note_values = note_values or {}

    receipts = [
        bind_annotation(annotation, locator, note_values.get(index))
        for index, annotation in enumerate(annotations)
    ]

    return {
        "file_size": len(lnk_file.indata),
        "fields": list(locator.fields().values()),
        "annotation_receipts": receipts,
    }


def format_receipt(receipt):
    """One-line, human-readable form of a single annotation receipt."""
    source = "?" if receipt["source_number"] is None else receipt["source_number"]
    line = "source={source} status={status} confirmation={confirmation}".format(
        source=source,
        status=receipt["status"],
        confirmation=receipt["confirmation"],
    )
    details = [
        "{field}#{source_number}({role}, {match}) @0x{offset:x}".format(
            field=candidate["field"],
            source_number=candidate["source_number"],
            role=candidate["role"],
            match=candidate["match"],
            offset=candidate["offset"],
        )
        for candidate in receipt["candidates"]
    ]
    return "{base}: {annotation} -> {details}".format(
        base=line,
        annotation=receipt["annotation"],
        details="; ".join(details) if details else "no candidate field",
    )
