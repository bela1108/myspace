#!/usr/bin/env python3
"""Recovers raw date and time values from merged forensic display tables."""

import argparse
import csv
import dataclasses
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from dfdatetime import recovery


_EVIDENCE_FIELDNAMES = [
    "evidence_id",
    "column",
    "display",
    "display_resolution",
    "rounding",
    "status",
    "candidate_count",
    "candidate_encodings",
    "candidate_counts",
    "candidate_first_encoding",
    "candidate_first_raw",
    "candidate_last_encoding",
    "candidate_last_raw",
    "candidate_first_display",
    "candidate_last_display",
    "crosses_midnight",
    "date_span",
    "encoding",
    "raw_value",
    "raw_hex",
    "original_fingerprint",
    "range_flags",
    "recheck_column",
    "recheck_reason",
    "reason",
    "note",
]


def _FormatRawValue(encoding, raw_value):
    """Formats a raw value for the evidence list."""
    if encoding == "FATDateTime":
        return f"0x{raw_value:08X}"
    if encoding == "Filetime":
        return f"0x{raw_value:016X}"
    return f"0x{raw_value:X}"


def _LoadCards(path):
    """Loads registration cards from a JSON file."""
    data = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    cards = data.get("cards", data) if isinstance(data, dict) else data
    if not isinstance(cards, list):
        raise ValueError("Registration cards must be a list or contain a cards list.")

    normalized_cards = []
    for card in cards:
        if not isinstance(card, dict):
            raise ValueError("Registration card must be a JSON object.")
        if "column" not in card or "encoding" not in card:
            raise ValueError("Registration card requires column and encoding.")

        normalized_card = dict(card)
        normalized_card["encoding"] = recovery.NormalizeEncoding(card["encoding"])
        normalized_cards.append(normalized_card)

    return normalized_cards


def _GetEncodings(cards, column):
    """Retrieves the encodings registered for a column."""
    encodings = []
    for card in cards:
        if card["column"] == column and card["encoding"] not in encodings:
            encodings.append(card["encoding"])
    return encodings


def _GetCandidateSummary(recovery_result):
    """Determines a summary of the candidate sets."""
    candidate_sets = [
        candidate_set
        for candidate_set in recovery_result.candidate_sets
        if candidate_set.count
    ]

    candidate_encodings = []
    candidate_counts = []
    candidate_first_display = None
    candidate_last_display = None
    candidate_first_encoding = None
    candidate_last_encoding = None
    candidate_first_raw = None
    candidate_last_raw = None
    range_flags = []

    for candidate_set in recovery_result.candidate_sets:
        candidate_counts.append(f"{candidate_set.encoding:s}:{candidate_set.count:d}")
        if candidate_set.range_status not in ("within",):
            range_flags.append(
                f"{candidate_set.encoding:s}:{candidate_set.range_status:s}"
            )

    for candidate_set in candidate_sets:
        if candidate_set.encoding not in candidate_encodings:
            candidate_encodings.append(candidate_set.encoding)
        if (
            candidate_first_display is None
            or candidate_set.first_display < candidate_first_display
        ):
            candidate_first_display = candidate_set.first_display
            candidate_first_encoding = candidate_set.encoding
            candidate_first_raw = candidate_set.first_raw
        if (
            candidate_last_display is None
            or candidate_set.last_display > candidate_last_display
        ):
            candidate_last_display = candidate_set.last_display
            candidate_last_encoding = candidate_set.encoding
            candidate_last_raw = candidate_set.last_raw

    return {
        "candidate_encodings": ";".join(candidate_encodings),
        "candidate_counts": ";".join(candidate_counts),
        "candidate_first_display": candidate_first_display,
        "candidate_first_encoding": candidate_first_encoding,
        "candidate_first_raw": candidate_first_raw,
        "candidate_last_display": candidate_last_display,
        "candidate_last_encoding": candidate_last_encoding,
        "candidate_last_raw": candidate_last_raw,
        "range_flags": ";".join(range_flags),
    }


def _RecoverRow(cards, row):
    """Recovers a single evidence row."""
    column = row["column"]
    encodings = _GetEncodings(cards, column)
    if not encodings:
        raise ValueError(f"No registration card for column: {column:s}")

    recovery_result = recovery.RecoverRawValues(
        row["display"],
        encodings,
        display_resolution=row.get("display_resolution") or None,
        rounding=row.get("rounding") or recovery.ROUNDING_TRUNCATE,
    )

    summary = _GetCandidateSummary(recovery_result)

    encoding = ""
    raw_value = ""
    raw_hex = ""
    if recovery_result.status == recovery.STATUS_UNIQUE:
        for candidate_set in recovery_result.candidate_sets:
            if candidate_set.count == 1:
                encoding = candidate_set.encoding
                raw_value = str(candidate_set.first_raw)
                raw_hex = _FormatRawValue(encoding, candidate_set.first_raw)
                break

    recheck_reasons = []
    if recovery_result.status == recovery.STATUS_MULTIPLE:
        recheck_reasons.append("multiple candidates")
    elif recovery_result.status == recovery.STATUS_BEFORE_RANGE:
        recheck_reasons.append("display precedes a representable range")
    elif recovery_result.status == recovery.STATUS_AFTER_RANGE:
        recheck_reasons.append("display exceeds a representable range")
    elif recovery_result.status == recovery.STATUS_NO_CANDIDATE:
        recheck_reasons.append("no consistent encoded value")

    if recovery_result.status != recovery.STATUS_UNIQUE and summary["range_flags"]:
        recheck_reasons.append("range conflict: " + summary["range_flags"])

    recheck_column = "" if not recheck_reasons else column
    recheck_reason = "; ".join(recheck_reasons)

    evidence_row = {
        "evidence_id": row.get("evidence_id", ""),
        "column": column,
        "display": row["display"],
        "display_resolution": recovery_result.display_resolution,
        "rounding": recovery_result.rounding,
        "status": recovery_result.status,
        "candidate_count": recovery_result.candidate_count,
        "candidate_encodings": summary["candidate_encodings"],
        "candidate_counts": summary["candidate_counts"],
        "candidate_first_encoding": summary["candidate_first_encoding"] or "",
        "candidate_first_raw": (
            _FormatRawValue(
                summary["candidate_first_encoding"],
                summary["candidate_first_raw"],
            )
            if summary["candidate_first_raw"] is not None
            else ""
        ),
        "candidate_last_raw": (
            _FormatRawValue(
                summary["candidate_last_encoding"],
                summary["candidate_last_raw"],
            )
            if summary["candidate_last_raw"] is not None
            else ""
        ),
        "candidate_last_encoding": summary["candidate_last_encoding"] or "",
        "candidate_first_display": summary["candidate_first_display"] or "",
        "candidate_last_display": summary["candidate_last_display"] or "",
        "crosses_midnight": "true" if recovery_result.crosses_midnight else "false",
        "date_span": "..".join(recovery_result.date_span),
        "encoding": encoding,
        "raw_value": raw_value,
        "raw_hex": raw_hex,
        "original_fingerprint": recovery_result.original_fingerprint or "",
        "range_flags": summary["range_flags"],
        "recheck_column": recheck_column,
        "recheck_reason": recheck_reason,
        "reason": recovery_result.reason,
        "note": row.get("note", ""),
    }

    detail = dataclasses.asdict(recovery_result)
    detail["evidence_id"] = evidence_row["evidence_id"]
    detail["column"] = column
    detail["recheck_column"] = recheck_column
    detail["recheck_reason"] = recheck_reason
    detail["note"] = evidence_row["note"]
    return evidence_row, detail


def _WriteOutputs(evidence_rows, details, output_evidence, output_details):
    """Writes the evidence list and detailed recovery report."""
    output_evidence = pathlib.Path(output_evidence)
    output_details = pathlib.Path(output_details)

    output_evidence.parent.mkdir(parents=True, exist_ok=True)
    output_details.parent.mkdir(parents=True, exist_ok=True)

    with output_evidence.open("w", encoding="utf-8", newline="") as file_object:
        writer = csv.DictWriter(file_object, fieldnames=_EVIDENCE_FIELDNAMES)
        writer.writeheader()
        writer.writerows(evidence_rows)

    output_details.write_text(
        json.dumps({"results": details}, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def Main(argv=None):
    """Runs the forensic timestamp recovery tool."""
    argument_parser = argparse.ArgumentParser(
        description=(
            "Recover raw FAT or FILETIME values from a merged forensic display table."
        )
    )
    argument_parser.add_argument(
        "--cards", required=True, help="registration cards JSON file"
    )
    argument_parser.add_argument(
        "--evidence", required=True, help="merged display evidence CSV file"
    )
    argument_parser.add_argument(
        "--output-evidence", required=True, help="output evidence list CSV file"
    )
    argument_parser.add_argument(
        "--output-details", required=True, help="output detailed JSON file"
    )
    arguments = argument_parser.parse_args(argv)

    cards = _LoadCards(arguments.cards)

    evidence_rows = []
    details = []
    with pathlib.Path(arguments.evidence).open(
        "r", encoding="utf-8", newline=""
    ) as file_object:
        reader = csv.DictReader(file_object)
        for row in reader:
            evidence_row, detail = _RecoverRow(cards, row)
            evidence_rows.append(evidence_row)
            details.append(detail)

    _WriteOutputs(
        evidence_rows,
        details,
        arguments.output_evidence,
        arguments.output_details,
    )

    unresolved_columns = sorted(
        {
            evidence_row["recheck_column"]
            for evidence_row in evidence_rows
            if evidence_row["recheck_column"]
        }
    )
    print(f"Recovered {len(evidence_rows):d} evidence rows.")
    if unresolved_columns:
        print("Columns that require review: " + ", ".join(unresolved_columns))
    else:
        print("All evidence rows have a unique original value.")

    return 0


if __name__ == "__main__":
    sys.exit(Main())
