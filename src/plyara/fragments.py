"""Read-only YARA rule fragment manifests and approved-subset delivery.

This module implements the downstream hand-off workflow for YARA rule
corpora:

* :func:`segment_source` splits rule source into byte-accurate top-level
  fragments (rules, ``import``/``include`` directives and standalone
  comments).
* :func:`build_manifest` parses every rule fragment in isolation, records
  original byte boundaries, source version fingerprints and dependency
  edges, and separates complete/publishable fragments from incomplete ones.
* :class:`ApprovalSpec` selects the approved subset.  A public rule that
  still depends on an unavailable private dependency is marked blocked and
  the delivery sign-off receipt is not signed.
* :func:`build_delivery` concatenates the exact fragment bytes in any
  requested order (reordering never rewrites fragment bytes) and
  :func:`verify_delivery` proves which bundle bytes originate from the
  recorded current source version.

The module only reads rule sources; outputs are produced only when the
caller explicitly writes a manifest or bundle.
"""

import argparse
import hashlib
import json
import logging
import pathlib
import re
import subprocess
import sys
from datetime import datetime, timezone

from plyara.core import Parser, Plyara

logger = logging.getLogger(__name__)

MANIFEST_SCHEMA = "plyara.fragment-manifest/1"
APPROVAL_SCHEMA = "plyara.approval/1"
DELIVERY_SCHEMA = "plyara.delivery/1"
SIGNOFF_SCHEMA = "plyara.signoff/1"

RULE_KIND = "rule"
DIRECTIVE_KIND = "directive"
COMMENT_KIND = "comment"
UNKNOWN_KIND = "unknown"

COMPLETE = "complete"
INCOMPLETE = "incomplete"

SIGNABLE = "signable"
BLOCKED = "blocked"
NOT_SELECTED = "not_selected"

_NUMERIC_TERM = re.compile(r"^(?:0x[0-9a-fA-F]+|\d+(?:\.\d+)?|[0-9]+[KMG]B?)$")

# External variables provided by the YARA runtime/CLI rather than by a rule
# fragment or module import.
_BUILTIN_EXTERNAL_VARIABLES = {"filename", "filepath", "extension", "filetype"}

# Predicates whose left-hand identifier is a string/external variable.
_STRING_PREDICATES = {
    "matches", "contains", "icontains", "startswith", "istartswith",
    "endswith", "iendswith", "iequals",
}

_STOP_TERMS = (
    set(Parser.KEYWORDS)
    | set(Parser.FUNCTION_KEYWORDS)
    | set(Parser.IMPORT_OPTIONS)
    | set(Parser.COMPARISON_OPERATORS)
    | {
        "(", ")", "[", "]", "{", "}", ",", ":", ";", ".", "?",
        "+", "-", "*", "/", "%", "&", "|", "^", "~", "!", "<", ">", "=",
        "==", "!=", ">=", "<=", ">>", "<<", "..",
    }
    | _BUILTIN_EXTERNAL_VARIABLES
)


def sha256_bytes(data):
    """Return the SHA-256 hex digest of a byte string."""
    return hashlib.sha256(data).hexdigest()


def _is_identifier_byte(byte):
    """Return whether a byte is valid inside a YARA identifier."""
    return (
        65 <= byte <= 90
        or 97 <= byte <= 122
        or 48 <= byte <= 57
        or byte == 95
    )


def _count_lines(data):
    """Count the number of physical lines in source bytes."""
    if not data:
        return 0
    count = data.count(b"\n")
    if not data.endswith(b"\n"):
        count += 1
    return count


def _line_number(data, position):
    """Return the 1-based line number containing a byte position."""
    return data.count(b"\n", 0, position) + 1


class _SegmentScanner:
    """Scan YARA source into byte-accurate top-level fragments."""

    def __init__(self, data):
        """Initialize the scanner with UTF-8 source bytes."""
        self.data = data
        self.length = len(data)
        self.segments = []

    def scan(self):
        """Return the list of top-level fragment dictionaries."""
        index = 0
        while index < self.length:
            byte = self.data[index]
            if byte in b" \t\r\n":
                index += 1
                continue
            if self.data.startswith(b"//", index):
                end = self._consume_newline(self._line_comment_end(index))
                self._add(COMMENT_KIND, index, end, style="line")
                index = end
                continue
            if self.data.startswith(b"/*", index):
                end, well_formed = self._block_comment_end(index)
                end = self._consume_newline(self._skip_horizontal_space(end))
                self._add(COMMENT_KIND, index, end, style="block", well_formed=well_formed)
                index = end
                continue
            keyword = self._keyword_at(index)
            if keyword in ("import", "include"):
                end = self._line_end_including_newline(index)
                name = self._directive_name(index, end)
                self._add(DIRECTIVE_KIND, index, end, directive=keyword, name=name)
                index = end
                continue
            header = self._rule_header_start(index)
            if header is not None:
                start, visibility, rule_keyword = header
                end, name = self._scan_rule(start, rule_keyword)
                self._add(RULE_KIND, start, end, name=name, visibility=visibility)
                index = end
                continue
            end = self._line_end_including_newline(index)
            self._add(UNKNOWN_KIND, index, end)
            index = end
        return self.segments

    def _add(self, kind, start, end, **extra):
        """Append one segment with its exact source slice and line range."""
        segment = {
            "kind": kind,
            "byte_start": start,
            "byte_end": end,
            "start_line": _line_number(self.data, start),
            "stop_line": _line_number(self.data, max(start, end - 1)),
            "text": self.data[start:end].decode("utf-8"),
        }
        segment.update(extra)
        self.segments.append(segment)

    def _word_at(self, index, word):
        """Check whether an ASCII word starts at index with a boundary after it."""
        if not self.data.startswith(word, index):
            return False
        after = index + len(word)
        return after >= self.length or not _is_identifier_byte(self.data[after])

    def _read_word(self, index):
        """Read an identifier word starting at index; return (word, end)."""
        end = index
        while end < self.length and _is_identifier_byte(self.data[end]):
            end += 1
        return self.data[index:end], end

    def _keyword_at(self, index):
        """Return a top-level keyword at index, or None."""
        if index >= self.length or not _is_identifier_byte(self.data[index]):
            return None
        word, _ = self._read_word(index)
        text = word.decode("ascii", errors="ignore")
        return text if text in ("import", "include", "rule", "private", "global") else None

    def _skip_horizontal_space(self, index):
        """Skip spaces and tabs only."""
        while index < self.length and self.data[index] in b" \t":
            index += 1
        return index

    def _skip_whitespace(self, index):
        """Skip all whitespace including line breaks."""
        while index < self.length and self.data[index] in b" \t\r\n":
            index += 1
        return index

    def _consume_newline(self, index):
        """Consume one CRLF, LF or CR line ending at index."""
        if self.data.startswith(b"\r\n", index):
            return index + 2
        if index < self.length and self.data[index] in b"\r\n":
            return index + 1
        return index

    def _line_comment_end(self, index):
        """Return the position of the line ending after a // comment."""
        newline = self.data.find(b"\n", index)
        return self.length if newline == -1 else newline

    def _block_comment_end(self, index):
        """Return (position after the closing */, whether the comment closed)."""
        close = self.data.find(b"*/", index + 2)
        if close == -1:
            return self.length, False
        return close + 2, True

    def _line_end_including_newline(self, index):
        """Return the end of the current physical line including its newline."""
        newline = self.data.find(b"\n", index)
        return self.length if newline == -1 else newline + 1

    def _directive_name(self, start, end):
        """Extract the quoted string argument of an import/include directive."""
        match = re.search(rb'"((?:\\.|[^"\\])*)"', self.data[start:end])
        if match is None:
            return None
        return match.group(1).decode("utf-8", errors="replace")

    def _rule_header_start(self, index):
        """Detect a rule header at index; return header tuple or None."""
        if self._word_at(index, b"rule"):
            return index, None, index
        if self._word_at(index, b"private") or self._word_at(index, b"global"):
            visibility_word, word_end = self._read_word(index)
            rule_keyword = self._skip_whitespace(word_end)
            if self._word_at(rule_keyword, b"rule"):
                return index, visibility_word.decode("ascii"), rule_keyword
        return None

    def _scan_rule(self, start, rule_keyword):
        """Scan a rule from its header through its closing brace and trailing comment."""
        name_position = self._skip_horizontal_space(rule_keyword + len(b"rule"))
        name_start = name_position
        while name_position < self.length and _is_identifier_byte(self.data[name_position]):
            name_position += 1
        name = self.data[name_start:name_position].decode("ascii", errors="replace")

        brace_position = self._find_open_brace(name_position)
        if brace_position >= self.length or self.data[brace_position] != ord("{"):
            return self._line_end_including_newline(start), name

        body_end = self._matching_brace_end(brace_position)
        end = self._extend_after_brace(body_end)
        return end, name

    def _find_open_brace(self, index):
        """Find the rule body opening brace, skipping header comments."""
        while index < self.length:
            if self.data.startswith(b"//", index):
                index = self._line_comment_end(index)
                continue
            if self.data.startswith(b"/*", index):
                index, _ = self._block_comment_end(index)
                continue
            if self.data[index] == ord("{"):
                return index
            index += 1
        return self.length

    def _matching_brace_end(self, open_position):
        """Return the position just after the rule body closing brace."""
        depth = 1
        index = open_position + 1
        section = None
        while index < self.length and depth > 0:
            if self.data.startswith(b"//", index):
                index = self._line_comment_end(index)
                continue
            if self.data.startswith(b"/*", index):
                index, _ = self._block_comment_end(index)
                continue
            byte = self.data[index]
            if byte == ord('"'):
                index = self._string_end(index)
                continue
            if byte == ord("/") and not self.data.startswith((b"//", b"/*"), index):
                if section == "strings":
                    index = self._regex_end(index)
                    continue
                index += 1
                continue
            if _is_identifier_byte(byte):
                word, word_end = self._read_word(index)
                if word in (b"meta", b"strings", b"condition"):
                    colon_position = self._skip_horizontal_space(word_end)
                    if colon_position < self.length and self.data[colon_position] == ord(":"):
                        section = word.decode("ascii")
                index = word_end
                continue
            if byte == ord("{"):
                depth += 1
            elif byte == ord("}"):
                depth -= 1
                if depth == 0:
                    return index + 1
            index += 1
        return self.length

    def _string_end(self, index):
        """Return the position just after a quoted string literal."""
        current = index + 1
        while current < self.length:
            if self.data[current] == ord("\\"):
                current += 2
                continue
            if self.data[current] == ord('"'):
                return current + 1
            current += 1
        return self.length

    def _regex_end(self, index):
        """Return the position just after a regex literal closing slash."""
        current = index + 1
        while current < self.length:
            if self.data[current] == ord("\\"):
                current += 2
                continue
            if self.data[current] == ord("/"):
                return current + 1
            current += 1
        return self.length

    def _extend_after_brace(self, position):
        """Include same-line trailing comments and the line ending after a rule."""
        current = self._skip_horizontal_space(position)
        if self.data.startswith(b"//", current):
            return self._consume_newline(self._line_comment_end(current))
        if self.data.startswith(b"/*", current):
            end, _ = self._block_comment_end(current)
            return self._consume_newline(self._skip_horizontal_space(end))
        current = self._skip_horizontal_space(position)
        return self._consume_newline(current)


def segment_source(source):
    """Split YARA source into byte-accurate top-level fragments.

    Args:
        source: Source text as ``str`` or UTF-8 ``bytes``.

    Returns:
        list: Fragment dictionaries with ``kind``, byte spans, line range
        and the exact decoded ``text`` slice.
    """
    if isinstance(source, str):
        data = source.encode("utf-8")
    else:
        data = bytes(source)
    return _SegmentScanner(data).scan()


class ApprovalSpec:
    """Approved subset selection and private dependency policy."""

    def __init__(self, approved_rules=None, approved_fragments=None,
                 private_modules=None, provided_private_modules=None,
                 include_comment_fragments=False):
        """Initialize an approval specification.

        Args:
            approved_rules: Ordered rule names approved for delivery.
            approved_fragments: Explicit fragment ids approved for delivery.
            private_modules: Module names treated as private dependencies.
            provided_private_modules: Private modules explicitly supplied.
            include_comment_fragments: Include standalone comment fragments.
        """
        self.approved_rules = list(approved_rules or [])
        self.approved_rule_set = set(self.approved_rules)
        self.approved_fragments = set(approved_fragments or [])
        self.private_modules = set(private_modules or [])
        self.provided_private_modules = set(provided_private_modules or [])
        self.include_comment_fragments = bool(include_comment_fragments)

    @classmethod
    def from_dict(cls, data):
        """Build an approval specification from a JSON-compatible dictionary."""
        if not isinstance(data, dict):
            raise ValueError("approval specification must be a JSON object")
        return cls(
            approved_rules=data.get("approved_rules", data.get("rules", [])),
            approved_fragments=data.get("approved_fragments", []),
            private_modules=data.get("private_modules", []),
            provided_private_modules=data.get("provided_private_modules", []),
            include_comment_fragments=data.get("include_comment_fragments", False),
        )

    @classmethod
    def load(cls, path):
        """Load an approval specification from a JSON file."""
        with pathlib.Path(path).open("r", encoding="utf-8") as handle:
            return cls.from_dict(json.load(handle))

    def to_dict(self):
        """Serialize the approval specification to a JSON-compatible dict."""
        return {
            "schema": APPROVAL_SCHEMA,
            "approved_rules": list(self.approved_rules),
            "approved_fragments": sorted(self.approved_fragments),
            "private_modules": sorted(self.private_modules),
            "provided_private_modules": sorted(self.provided_private_modules),
            "include_comment_fragments": self.include_comment_fragments,
        }


def source_from_path(path, source_id=None):
    """Read a rule source file into a normalized source dictionary."""
    source_path = pathlib.Path(path)
    return {
        "source_id": source_id or str(source_path),
        "path": str(source_path),
        "data": source_path.read_bytes(),
    }


def _coerce_approval(approval):
    """Normalize an approval argument to ``ApprovalSpec`` or None."""
    if approval is None or isinstance(approval, ApprovalSpec):
        return approval
    if isinstance(approval, dict):
        return ApprovalSpec.from_dict(approval)
    if isinstance(approval, (str, pathlib.Path)):
        return ApprovalSpec.load(approval)
    raise TypeError("approval must be ApprovalSpec, dict, path or None")


def _normalize_sources(sources):
    """Normalize a source or iterable of sources into source dictionaries."""
    if isinstance(sources, (str, pathlib.Path)):
        source_items = [sources]
    elif isinstance(sources, dict):
        source_items = [sources]
    elif isinstance(sources, tuple) and len(sources) == 2 and isinstance(sources[0], str):
        source_items = [sources]
    else:
        source_items = list(sources)

    normalized = []
    for item in source_items:
        if isinstance(item, (str, pathlib.Path)):
            normalized.append(source_from_path(item))
        elif isinstance(item, dict):
            source = dict(item)
            if "data" in source:
                data = bytes(source["data"])
            elif "text" in source:
                data = source["text"].encode("utf-8")
            elif "path" in source:
                data = pathlib.Path(source["path"]).read_bytes()
            else:
                raise ValueError("source dict must contain path, text or data")
            source.setdefault("source_id", source.get("path") or f"source-{len(normalized)}")
            source["data"] = data
            normalized.append(source)
        elif isinstance(item, (tuple, list)) and len(item) == 2:
            source_id, content = item
            data = content.encode("utf-8") if isinstance(content, str) else bytes(content)
            normalized.append({"source_id": str(source_id), "data": data})
        else:
            raise TypeError(f"unsupported source specification: {item!r}")
    return normalized


def _detect_version(path, data, detect_git):
    """Build a version fingerprint; prefer the git revision, fall back to content hash."""
    version = {"kind": "content-sha256", "sha256": sha256_bytes(data)}
    if not detect_git or not path:
        return version
    try:
        source_path = pathlib.Path(path).resolve()
        repo_directory = source_path.parent
        head = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=repo_directory,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if head.returncode != 0:
            return version
        version = {
            "kind": "git",
            "commit": head.stdout.strip(),
            "content_sha256": sha256_bytes(data),
        }
        status = subprocess.run(
            ["git", "status", "--porcelain", "--", source_path.name],
            cwd=repo_directory,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        version["dirty"] = bool(status.stdout.strip()) if status.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        logger.debug("git version detection unavailable for %s", path)
    return version


def _extract_rule_dependencies(rule):
    """Extract used module names and likely rule references from a parsed rule."""
    terms = rule.get("condition_terms", [])
    imports = list(rule.get("imports", []) or [])
    rule_refs = []
    iteration_variables = set()

    for index, term in enumerate(terms):
        if not isinstance(term, str):
            continue
        module_match = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\.", term)
        if module_match is not None:
            module = module_match.group(1)
            if module not in imports:
                imports.append(module)
            continue
        if term in _STOP_TERMS or term[0] in "$#@!":
            continue
        if term.startswith(('"', "/")) or _NUMERIC_TERM.match(term):
            continue

        previous = terms[index - 1] if index > 0 else None
        following = terms[index + 1] if index + 1 < len(terms) else None

        if previous in ("any", "all") and following == "in":
            iteration_variables.add(term)
            continue
        if term in iteration_variables:
            continue
        if following in _STRING_PREDICATES or previous in _STRING_PREDICATES:
            continue
        if following in Parser.COMPARISON_OPERATORS or previous in Parser.COMPARISON_OPERATORS:
            continue

        if previous is None and following is None:
            rule_refs.append(term)
        elif previous in ("and", "or", "not") or following in ("and", "or", "not"):
            rule_refs.append(term)

    return sorted(set(imports)), sorted(set(rule_refs))


def _parse_rule_fragment(text):
    """Parse one rule fragment in a fresh parser; return (rule, error)."""
    try:
        parsed_rules = Plyara().parse_string(text)
    except Exception as exc:  # noqa: BLE001 - any lexical/parse failure isolates the fragment
        return None, {
            "type": type(exc).__name__,
            "message": str(exc),
            "lineno": getattr(exc, "lineno", None),
            "lexpos": getattr(exc, "lexpos", None),
        }
    if not parsed_rules:
        return None, {"type": "NoRuleProduced", "message": "fragment did not produce a rule"}
    return parsed_rules[0], None


def _include_is_available(include_name, source_records):
    """Check whether an include directive matches a scanned source path."""
    normalized = include_name.replace("\\", "/").lstrip("./")
    base_name = pathlib.PurePosixPath(normalized).name
    for record in source_records:
        candidate = (record.get("path") or record["source_id"]).replace("\\", "/")
        if candidate == normalized or candidate.endswith("/" + normalized):
            return True
        if pathlib.PurePosixPath(candidate).name == base_name:
            return True
    return False


def _evaluate_blockers(fragment, fragments, fragments_by_name, source_records, approval):
    """Evaluate dependency blockers for one selected rule fragment."""
    blockers = []
    dependencies = fragment["dependencies"]
    source_id = fragment["source_id"]

    for reference in dependencies["rule_refs"]:
        providers = fragments_by_name.get(reference, [])
        if not providers:
            blockers.append({
                "kind": "missing_rule", "name": reference, "private": False,
                "reason": f"rule reference {reference!r} is not defined in any scanned source",
            })
            continue
        for provider in providers:
            if provider["fragment_id"] == fragment["fragment_id"]:
                continue
            if provider["parse_status"] == INCOMPLETE:
                blockers.append({
                    "kind": "dependency_incomplete", "name": reference,
                    "fragment_id": provider["fragment_id"],
                    "private": provider["visibility"] == "private",
                    "reason": "referenced rule fragment failed to parse",
                })
            elif not provider["selected"]:
                blockers.append({
                    "kind": "private_rule" if provider["visibility"] == "private" else "unapproved_rule",
                    "name": reference,
                    "fragment_id": provider["fragment_id"],
                    "visibility": provider["visibility"],
                    "private": provider["visibility"] == "private",
                    "reason": "referenced rule is not part of the approved delivery subset",
                })

    directive_names = {
        (item.get("directive"), item.get("name"))
        for item in fragments
        if item["kind"] == DIRECTIVE_KIND and item["source_id"] == source_id
    }
    for module in dependencies["imports"]:
        if ("import", module) not in directive_names:
            blockers.append({
                "kind": "missing_import", "name": module, "private": False,
                "reason": f"module {module!r} is used but no import directive is present in its source",
            })
        if (
            approval is not None
            and module in approval.private_modules
            and module not in approval.provided_private_modules
        ):
            blockers.append({
                "kind": "private_module", "name": module, "private": True,
                "reason": "private module dependency is not supplied to the delivery",
            })

    for include_name in dependencies["includes"]:
        if not _include_is_available(include_name, source_records):
            blockers.append({
                "kind": "missing_include", "name": include_name, "private": False,
                "reason": f"include {include_name!r} has no matching scanned source file",
            })

    return blockers


def build_manifest(sources, approval=None, *, generated_at=None, detect_git=True):
    """Build a read-only fragment manifest for one or more rule sources.

    Args:
        sources: A source path, source dictionary, ``(source_id, text)``
            tuple, or an iterable of those.
        approval: Optional :class:`ApprovalSpec`, dict or JSON path selecting
            the approved subset.  When omitted every rule is selected.
        generated_at: Optional ISO-8601 timestamp; defaults to current UTC.
        detect_git: Record the git revision when the source lives in a repo.

    Returns:
        dict: JSON-serializable manifest with sources, fragments, groups
        and summary counts.  Source files are never modified.
    """
    approval_spec = _coerce_approval(approval)
    normalized_sources = _normalize_sources(sources)

    source_records = []
    source_data = {}
    for source in normalized_sources:
        source_id = source["source_id"]
        data = source["data"]
        source_data[source_id] = data
        source_records.append({
            "source_id": source_id,
            "path": source.get("path"),
            "sha256": sha256_bytes(data),
            "byte_length": len(data),
            "line_count": _count_lines(data),
            "version": source.get("version") or _detect_version(
                source.get("path"), data, detect_git
            ),
        })

    fragments = []
    source_includes = {record["source_id"]: [] for record in source_records}
    for record in source_records:
        source_id = record["source_id"]
        for segment in segment_source(source_data[source_id]):
            fragment_id = _make_fragment_id(source_id, segment)
            fragment = {
                "fragment_id": fragment_id,
                "source_id": source_id,
                "kind": segment["kind"],
                "name": segment.get("name"),
                "directive": segment.get("directive"),
                "visibility": segment.get("visibility"),
                "byte_start": segment["byte_start"],
                "byte_end": segment["byte_end"],
                "start_line": segment["start_line"],
                "stop_line": segment["stop_line"],
                "sha256": sha256_bytes(source_data[source_id][segment["byte_start"]:segment["byte_end"]]),
                "text": segment["text"],
                "selected": False,
                "parse_status": None,
                "parse_error": None,
                "tags": [],
                "scopes": [],
                "well_formed": segment.get("well_formed", True),
                "dependencies": {"imports": [], "includes": [], "rule_refs": []},
                "signoff": {"state": NOT_SELECTED, "signable": False, "blockers": []},
            }
            fragments.append(fragment)
            if segment["kind"] == DIRECTIVE_KIND and segment.get("directive") == "include":
                source_includes[source_id].append(segment.get("name"))

    fragments_by_name = {}
    for fragment in fragments:
        if fragment["kind"] == RULE_KIND and fragment["name"]:
            fragments_by_name.setdefault(fragment["name"], []).append(fragment)

    for fragment in fragments:
        kind = fragment["kind"]
        if kind == DIRECTIVE_KIND:
            fragment["parse_status"] = COMPLETE if fragment["name"] else INCOMPLETE
            fragment["selected"] = approval_spec is None or fragment["fragment_id"] in approval_spec.approved_fragments
            continue
        if kind == COMMENT_KIND:
            fragment["parse_status"] = COMPLETE if fragment["well_formed"] else INCOMPLETE
            fragment["selected"] = (
                approval_spec is None
                or approval_spec.include_comment_fragments
                or fragment["fragment_id"] in approval_spec.approved_fragments
            )
            continue
        if kind == UNKNOWN_KIND:
            fragment["parse_status"] = INCOMPLETE
            fragment["parse_error"] = {
                "type": "UnsegmentedText",
                "message": "top-level bytes outside any rule, directive or comment",
                "lineno": fragment["start_line"],
                "lexpos": fragment["byte_start"],
            }
            fragment["signoff"] = {"state": INCOMPLETE, "signable": False, "blockers": []}
            continue

        approved_by_name = approval_spec is not None and fragment["name"] in approval_spec.approved_rule_set
        approved_by_id = approval_spec is not None and fragment["fragment_id"] in approval_spec.approved_fragments
        fragment["selected"] = approval_spec is None or approved_by_name or approved_by_id

        parsed_rule, parse_error = _parse_rule_fragment(fragment["text"])
        if parse_error is not None:
            fragment["parse_status"] = INCOMPLETE
            fragment["parse_error"] = parse_error
            fragment["signoff"] = {
                "state": INCOMPLETE,
                "signable": False,
                "blockers": [{
                    "kind": "parse_error",
                    "name": fragment["name"],
                    "private": False,
                    "reason": parse_error["message"],
                    "error": parse_error,
                }],
            }
            continue

        fragment["parse_status"] = COMPLETE
        fragment["tags"] = list(parsed_rule.get("tags", []))
        fragment["scopes"] = list(parsed_rule.get("scopes", []))
        imports, rule_refs = _extract_rule_dependencies(parsed_rule)
        fragment["dependencies"] = {
            "imports": imports,
            "includes": list(source_includes[fragment["source_id"]]),
            "rule_refs": rule_refs,
        }

        if not fragment["selected"]:
            fragment["signoff"] = {"state": NOT_SELECTED, "signable": False, "blockers": []}
            continue

        blockers = _evaluate_blockers(
            fragment, fragments, fragments_by_name, source_records, approval_spec
        )
        if blockers:
            fragment["signoff"] = {"state": BLOCKED, "signable": False, "blockers": blockers}
        else:
            fragment["signoff"] = {"state": SIGNABLE, "signable": True, "blockers": []}

    groups = {"publishable": [], "incomplete": [], "blocked": [], "not_approved": []}
    for fragment in fragments:
        if fragment["kind"] != RULE_KIND:
            continue
        if fragment["parse_status"] == INCOMPLETE:
            groups["incomplete"].append(fragment["fragment_id"])
        elif not fragment["selected"]:
            groups["not_approved"].append(fragment["fragment_id"])
        elif fragment["signoff"]["state"] == BLOCKED:
            groups["blocked"].append(fragment["fragment_id"])
        elif fragment["signoff"]["state"] == SIGNABLE:
            groups["publishable"].append(fragment["fragment_id"])

    manifest = {
        "schema": MANIFEST_SCHEMA,
        "mode": "read-only",
        "generated_at": generated_at if generated_at is not None else datetime.now(timezone.utc).isoformat(),
        "approval": approval_spec.to_dict() if approval_spec is not None else None,
        "sources": source_records,
        "fragments": fragments,
        "groups": groups,
        "summary": {
            "sources": len(source_records),
            "fragments": len(fragments),
            "rules": sum(1 for item in fragments if item["kind"] == RULE_KIND),
            "publishable": len(groups["publishable"]),
            "incomplete": len(groups["incomplete"]),
            "blocked": len(groups["blocked"]),
            "not_approved": len(groups["not_approved"]),
        },
    }
    return manifest


def _make_fragment_id(source_id, segment):
    """Build a stable, unique fragment identifier from origin and boundary."""
    origin = source_id
    if segment.get("name"):
        return f"{origin}#{segment['kind']}:{segment['name']}@{segment['byte_start']}"
    return f"{origin}#{segment['kind']}@{segment['byte_start']}"


def _source_order_index(manifest):
    """Map fragment ids to their position in the manifest."""
    return {fragment["fragment_id"]: index for index, fragment in enumerate(manifest["fragments"])}


def _order_rule_ids(manifest, rule_ids, order):
    """Order rule ids according to source, approval list or dependency edges."""
    source_index = _source_order_index(manifest)
    if order == "source":
        return sorted(rule_ids, key=lambda fragment_id: source_index[fragment_id])

    if order == "approval":
        approval = manifest.get("approval") or {}
        ranks = {
            name: index
            for index, name in enumerate(approval.get("approved_rules", []))
        }
        by_id = {fragment["fragment_id"]: fragment for fragment in manifest["fragments"]}
        return sorted(
            rule_ids,
            key=lambda fragment_id: (
                ranks.get(by_id[fragment_id]["name"], len(ranks)),
                source_index[fragment_id],
            ),
        )

    if order == "dependency":
        by_id = {fragment["fragment_id"]: fragment for fragment in manifest["fragments"]}
        name_index = {}
        for fragment in manifest["fragments"]:
            if fragment["kind"] == RULE_KIND and fragment["name"]:
                name_index.setdefault(fragment["name"], []).append(fragment["fragment_id"])
        selected = set(rule_ids)
        dependencies = {fragment_id: set() for fragment_id in rule_ids}
        for fragment_id in rule_ids:
            fragment = by_id[fragment_id]
            for reference in fragment["dependencies"]["rule_refs"]:
                for provider_id in name_index.get(reference, []):
                    if provider_id in selected and provider_id != fragment_id:
                        dependencies[fragment_id].add(provider_id)
        remaining = sorted(rule_ids, key=lambda item: source_index[item])
        ordered = []
        done = set()
        while remaining:
            progressed = False
            for fragment_id in list(remaining):
                if dependencies[fragment_id].issubset(done):
                    ordered.append(fragment_id)
                    done.add(fragment_id)
                    remaining.remove(fragment_id)
                    progressed = True
            if not progressed:
                ordered.extend(remaining)
                break
        return ordered

    raise ValueError(f"unknown order: {order!r}")


def build_delivery(manifest, sequence=None, *, rules=None, order="source", include_support=True):
    """Build a reordered delivery bundle from a manifest.

    Args:
        manifest: Manifest returned by :func:`build_manifest`.
        sequence: Explicit full sequence of fragment ids to emit, in order.
            When provided, no automatic directive/comment preamble is added.
        rules: Ordered rule fragment ids to deliver.  Defaults to all
            selected rule fragments in manifest order.
        order: Ordering used when ``rules`` is not given: ``source``,
            ``approval`` or ``dependency``.
        include_support: Prepend selected comment fragments and required
            import directives when building from rule ids.

    Returns:
        dict: Delivery plan with byte offsets per entry, bundle hash and
        sign-off blockers.  The ``bundle_text`` key carries the exact
        concatenated fragment bytes decoded as UTF-8.
    """
    by_id = {fragment["fragment_id"]: fragment for fragment in manifest["fragments"]}

    if sequence is not None:
        emission = list(sequence)
    else:
        if rules is not None:
            rule_ids = list(rules)
        else:
            rule_ids = [
                fragment["fragment_id"]
                for fragment in manifest["fragments"]
                if fragment["kind"] == RULE_KIND and fragment["selected"]
            ]
        rule_ids = _order_rule_ids(manifest, rule_ids, order)
        emission = list(rule_ids)

        if include_support:
            head = []
            for fragment in manifest["fragments"]:
                if fragment["kind"] == COMMENT_KIND and fragment["selected"]:
                    head.append(fragment["fragment_id"])
            required_directives = []
            for rule_id in rule_ids:
                rule_fragment = by_id[rule_id]
                for module in rule_fragment["dependencies"]["imports"]:
                    for fragment in manifest["fragments"]:
                        if (
                            fragment["kind"] == DIRECTIVE_KIND
                            and fragment.get("directive") == "import"
                            and fragment.get("name") == module
                            and fragment["source_id"] == rule_fragment["source_id"]
                            and fragment["fragment_id"] not in required_directives
                        ):
                            required_directives.append(fragment["fragment_id"])
            head.extend(required_directives)
            head.sort(key=lambda fragment_id: (_source_order_index(manifest)[fragment_id]))
            emission = head + emission

    missing = [fragment_id for fragment_id in emission if fragment_id not in by_id]
    if missing:
        raise KeyError(f"unknown fragment ids in delivery sequence: {missing}")

    parts = []
    entries = []
    cursor = 0
    for fragment_id in emission:
        fragment_bytes = by_id[fragment_id]["text"].encode("utf-8")
        parts.append(fragment_bytes)
        entries.append({
            "fragment_id": fragment_id,
            "bundle_byte_start": cursor,
            "bundle_byte_end": cursor + len(fragment_bytes),
            "sha256": sha256_bytes(fragment_bytes),
        })
        cursor += len(fragment_bytes)

    bundle_bytes = b"".join(parts)
    rule_ids_in_bundle = [
        fragment_id for fragment_id in emission if by_id[fragment_id]["kind"] == RULE_KIND
    ]
    blockers = []
    for fragment_id in rule_ids_in_bundle:
        for blocker in by_id[fragment_id]["signoff"]["blockers"]:
            recorded = dict(blocker)
            recorded["fragment_id"] = fragment_id
            blockers.append(recorded)
    signable = bool(rule_ids_in_bundle) and all(
        by_id[fragment_id]["signoff"]["state"] == SIGNABLE
        for fragment_id in rule_ids_in_bundle
    )

    return {
        "schema": DELIVERY_SCHEMA,
        "order": emission,
        "rule_ids": rule_ids_in_bundle,
        "entries": entries,
        "bundle_sha256": sha256_bytes(bundle_bytes),
        "bundle_text": bundle_bytes.decode("utf-8"),
        "signable": signable,
        "blockers": blockers,
    }


def attach_delivery(manifest, delivery):
    """Attach a delivery plan to a manifest without embedding bundle text."""
    manifest["delivery"] = {
        key: value for key, value in delivery.items() if key != "bundle_text"
    }
    return manifest


def sign_delivery(manifest, delivery=None, *, signed_at=None):
    """Produce the read-only sign-off receipt for a delivery.

    The receipt is unsigned (``signed=False``) whenever any emitted rule is
    incomplete or has unresolved dependencies, including a public rule with
    a missing private dependency.
    """
    active_delivery = delivery or manifest.get("delivery")
    if active_delivery is None:
        raise ValueError("a delivery plan is required before sign-off")
    return {
        "schema": SIGNOFF_SCHEMA,
        "signed": bool(active_delivery.get("signable")),
        "signable": bool(active_delivery.get("signable")),
        "manifest_schema": manifest.get("schema"),
        "bundle_sha256": active_delivery.get("bundle_sha256"),
        "fragment_count": len(active_delivery.get("order", [])),
        "rule_count": len(active_delivery.get("rule_ids", [])),
        "blockers": list(active_delivery.get("blockers", [])),
        "signed_at": signed_at or datetime.now(timezone.utc).isoformat(),
    }


def create_delivery(sources, approval=None, *, order="source", sequence=None):
    """Build a manifest, delivery plan and sign-off receipt in one call."""
    manifest = build_manifest(sources, approval)
    delivery = build_delivery(manifest, sequence=sequence, order=order)
    attach_delivery(manifest, delivery)
    manifest["signoff"] = sign_delivery(manifest, delivery)
    return manifest, delivery


def _load_bundle_bytes(bundle, bundle_path):
    """Resolve bundle bytes from an argument, text or path."""
    if bundle_path is not None:
        return pathlib.Path(bundle_path).read_bytes()
    if bundle is None:
        return None
    if isinstance(bundle, str):
        return bundle.encode("utf-8")
    return bytes(bundle)


def verify_delivery(manifest, bundle=None, *, bundle_path=None, source_root=None):
    """Verify bundle byte regions and source boundaries against the manifest.

    Checks that every bundle region hash matches its manifest entry, that
    the bundle is exactly the concatenation of recorded fragments, that each
    recorded source span still hashes to the fragment, and that the current
    whole-source bytes match the recorded version fingerprint.

    Returns:
        dict: Verification report with ``verified`` and per-check results.
    """
    bundle_bytes = _load_bundle_bytes(bundle, bundle_path)
    delivery = manifest.get("delivery") or {}
    entries = delivery.get("entries", [])
    fragments_by_id = {item["fragment_id"]: item for item in manifest["fragments"]}
    sources_by_id = {item["source_id"]: item for item in manifest["sources"]}

    checks = []
    mismatches = []

    def record(check, ok, detail, fragment_id=None):
        """Append one verification check and collect mismatch text."""
        checks.append({"check": check, "ok": bool(ok), "fragment_id": fragment_id, "detail": detail})
        if not ok:
            mismatches.append(f"{check}: {detail}")

    if bundle_bytes is not None:
        reconstructed = b""
        for entry in entries:
            fragment_id = entry["fragment_id"]
            start = entry["bundle_byte_start"]
            end = entry["bundle_byte_end"]
            region = bundle_bytes[start:end]
            ok = sha256_bytes(region) == entry["sha256"]
            record("bundle_region_sha256", ok,
                   f"{fragment_id} region [{start}:{end}] {sha256_bytes(region)}",
                   fragment_id)
            reconstructed += region
        record("bundle_concatenation", reconstructed == bundle_bytes,
               f"reconstructed {len(reconstructed)} bytes from {len(entries)} entries, "
               f"bundle is {len(bundle_bytes)} bytes")

    for entry in entries:
        fragment = fragments_by_id.get(entry["fragment_id"])
        if fragment is None:
            record("fragment_record", False, f"missing fragment {entry['fragment_id']}",
                   entry["fragment_id"])
            continue
        source_record = sources_by_id.get(fragment["source_id"])
        if source_record is None:
            record("source_record", False, f"missing source {fragment['source_id']}",
                   fragment["fragment_id"])
            continue
        source_path = source_record.get("path")
        if not source_path:
            record("source_available", False, "manifest source has no path to re-read",
                   fragment["fragment_id"])
            continue
        path = pathlib.Path(source_path)
        if source_root is not None and not path.is_absolute():
            path = pathlib.Path(source_root) / path
        if not path.exists():
            record("source_available", False, f"source not found: {path}", fragment["fragment_id"])
            continue
        current_source = path.read_bytes()
        span = current_source[fragment["byte_start"]:fragment["byte_end"]]
        record("fragment_boundary_sha256", sha256_bytes(span) == fragment["sha256"],
               f"{path} [{fragment['byte_start']}:{fragment['byte_end']}]",
               fragment["fragment_id"])
        record("source_version_sha256",
               sha256_bytes(current_source) == source_record["sha256"],
               f"{path} current={sha256_bytes(current_source)[:12]} "
               f"recorded={source_record['sha256'][:12]}",
               fragment["fragment_id"])

    verified = all(check["ok"] for check in checks) if checks else False
    return {
        "verified": verified,
        "bundle_sha256": sha256_bytes(bundle_bytes) if bundle_bytes is not None else None,
        "check_count": len(checks),
        "checks": checks,
        "mismatches": mismatches,
    }


def _write_json(path, payload):
    """Write JSON to a path, creating parent directories as needed."""
    output = pathlib.Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _run_build(arguments):
    """Run the ``build`` CLI subcommand."""
    approval = ApprovalSpec.load(arguments.approval) if arguments.approval else None
    sources = [source_from_path(source_path) for source_path in arguments.sources]
    manifest, delivery = create_delivery(sources, approval, order=arguments.order)

    verification = None
    if arguments.bundle:
        bundle_path = pathlib.Path(arguments.bundle)
        bundle_path.parent.mkdir(parents=True, exist_ok=True)
        bundle_path.write_bytes(delivery["bundle_text"].encode("utf-8"))
        if arguments.verify:
            verification = verify_delivery(manifest, bundle_path=bundle_path)
            manifest["verification"] = verification

    manifest_json = json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"
    if arguments.manifest == "-":
        print(manifest_json, end="")
    else:
        _write_json(arguments.manifest, manifest)

    summary = manifest["summary"]
    receipt = manifest["signoff"]
    logger.info(
        "manifest %s: fragments=%s rules=%s publishable=%s blocked=%s incomplete=%s signoff=%s",
        arguments.manifest, summary["fragments"], summary["rules"],
        summary["publishable"], summary["blocked"], summary["incomplete"],
        "signed" if receipt["signed"] else "denied",
    )
    print(
        f"plyara-fragments: {summary['rules']} rules, "
        f"{summary['publishable']} publishable, {summary['blocked']} blocked, "
        f"{summary['incomplete']} incomplete; sign-off {'signed' if receipt['signed'] else 'denied'}",
        file=sys.stderr,
    )
    if verification is not None and not verification["verified"]:
        return 1
    return 0 if receipt["signed"] else 3


def _run_verify(arguments):
    """Run the ``verify`` CLI subcommand."""
    manifest = json.loads(pathlib.Path(arguments.manifest).read_text(encoding="utf-8"))
    report = verify_delivery(
        manifest,
        bundle_path=arguments.bundle,
        source_root=arguments.source_root,
    )
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0 if report["verified"] else 1


def main(argv=None):
    """Command-line entry point for fragment manifest operations."""
    parser = argparse.ArgumentParser(
        prog="plyara-fragments",
        description="Build read-only provenance manifests for an approved YARA rule subset.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    build_parser = subparsers.add_parser("build", help="Build a manifest and optional bundle.")
    build_parser.add_argument("sources", nargs="+", type=pathlib.Path, help="YARA source files.")
    build_parser.add_argument("--approval", help="JSON file listing approved rule names and policies.")
    build_parser.add_argument("--manifest", required=True, help="Output manifest JSON path, or - for stdout.")
    build_parser.add_argument("--bundle", help="Write the approved-subset bundle to this YARA file.")
    build_parser.add_argument(
        "--order", choices=("source", "approval", "dependency"), default="source",
        help="Rule ordering for the default delivery sequence.",
    )
    build_parser.add_argument("--verify", action="store_true", help="Verify bundle provenance after writing.")

    verify_parser = subparsers.add_parser("verify", help="Verify a bundle against a manifest.")
    verify_parser.add_argument("--manifest", required=True, help="Manifest JSON path.")
    verify_parser.add_argument("--bundle", required=True, help="Bundle YARA file to verify.")
    verify_parser.add_argument("--source-root", help="Root for resolving relative source paths.")

    arguments = parser.parse_args(argv)
    if arguments.command == "verify":
        return _run_verify(arguments)
    return _run_build(arguments)


if __name__ == "__main__":
    sys.exit(main())
