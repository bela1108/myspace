"""
<Program Name>
  handoff.py

<Purpose>
  Analysis entry point for archive handoff investigations.

  An investigation starts from a DSSE envelope recovered from an archive,
  whose payload is a *handoff manifest* of nominal digest references, plus
  one or more backup storage directories holding the physical copies.
  During migration some of the nominal digest references may have been
  rewritten, copies may arrive late, and directories may be unreadable.

  "analyze_handoff" correlates, for each manifest entry:

  * the nominal reference (the digest the manifest claims),
  * the objects that could actually be opened in each readable directory,
  * the signature authentication of the envelope, and
  * the physical copies whose digest matches the nominal reference,

  and reduces them to per-entry conclusions with provenance. A handoff is
  only complete if the envelope is authenticated *and* every nominal
  reference is attributed to a verified physical copy: a claim whose
  signature verifies but which has no correctly attributed copy does not
  count as handed off.

  "reconcile_reports" folds a re-analysis (e.g. after late-arriving copies
  were uploaded) into an earlier report: only entries that were actually
  verified are promoted, all other entries keep their unresolved
  attribution. Analysis is a pure function of the envelope and the current
  directory state, so a report can be regenerated from the same directory
  copy with identical results.
"""

from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass, field
from enum import StrEnum

from securesystemslib import exceptions
from securesystemslib.dsse import Envelope
from securesystemslib.hash import DEFAULT_HASH_ALGORITHM, digest_fileobject
from securesystemslib.signer import Key
from securesystemslib.storage import FilesystemBackend

logger = logging.getLogger(__name__)

HANDOFF_PAYLOAD_TYPE = "application/vnd.securesystemslib.handoff+json"


class HandoffStatus(StrEnum):
    """Attribution status of a single nominal reference."""

    #: An opened physical copy matches the nominal digest reference.
    VERIFIED = "verified"
    #: A copy was opened but its digest differs from the nominal reference
    #: (the reference was rewritten, e.g. during migration).
    REWRITTEN = "rewritten"
    #: No copy could be checked; attribution remains unresolved.
    PENDING = "pending"


@dataclass(frozen=True)
class CopyRecord:
    """Provenance for one physical copy observed in a backup directory.

    Attributes:
        directory: Label of the backup directory the copy was opened from.
        path: Path of the copy relative to that directory.
        digest: Hex digest computed over the opened copy.
        matches_nominal: Whether the digest equals the nominal reference.
    """

    directory: str
    path: str
    digest: str
    matches_nominal: bool


@dataclass
class EntryConclusion:
    """Conclusion for one nominal reference, with its provenance.

    Attributes:
        name: Name of the referenced object.
        nominal_digest: The digest the manifest claims, or None if the
            manifest does not carry a digest for the analyzed algorithm.
        status: A HandoffStatus attribution status.
        copies: CopyRecord provenance for every copy that was opened.
    """

    name: str
    nominal_digest: str | None
    status: HandoffStatus
    copies: list[CopyRecord] = field(default_factory=list)


@dataclass
class HandoffReport:
    """Result of correlating an envelope with backup storage directories.

    Attributes:
        authenticated: Whether the envelope signatures verified against the
            provided keys and threshold.
        accepted_keyids: Keyids of the keys that verified a signature.
        conclusions: Per-entry EntryConclusion list, in manifest order.
        unreadable_directories: Labels of directories that could not be
            read; entries resolvable only there stay pending.
    """

    authenticated: bool
    accepted_keyids: list[str]
    conclusions: list[EntryConclusion]
    unreadable_directories: list[str]

    @property
    def is_complete(self) -> bool:
        """Whether the handoff is complete.

        Completeness requires an authenticated envelope *and* a verified
        physical copy for every nominal reference. Claims that verify
        against the envelope signatures but lack a correctly attributed
        copy do not count as handed off.
        """
        return self.authenticated and all(
            conclusion.status is HandoffStatus.VERIFIED
            for conclusion in self.conclusions
        )

    def conclusion_for(self, name: str) -> EntryConclusion | None:
        """Return the conclusion for the given name, or None if absent."""
        for conclusion in self.conclusions:
            if conclusion.name == name:
                return conclusion
        return None


def manifest_payload(entries: list[dict]) -> bytes:
    """Serialize nominal references into a handoff manifest payload.

    Arguments:
        entries: A list of dicts, each with a "name" string and a "digests"
            dict mapping hash algorithm names to hex digests, e.g.
            {"name": "a.tar.gz", "digests": {"sha256": "..."}}.

    Returns:
        The serialized manifest, suitable as Envelope payload.
    """
    return json.dumps({"entries": entries}, sort_keys=True).encode("utf-8")


def _parse_manifest(envelope: Envelope) -> list[dict]:
    """Extract and validate nominal references from an envelope payload."""
    try:
        manifest = json.loads(envelope.payload.decode("utf-8"))
        entries = manifest["entries"]
    except (UnicodeDecodeError, ValueError, KeyError, TypeError) as e:
        raise exceptions.FormatError(f"Invalid handoff manifest payload: {e}") from e

    if not isinstance(entries, list):
        raise exceptions.FormatError(
            "Invalid handoff manifest payload: entries is not a list"
        )

    for entry in entries:
        if (
            not isinstance(entry, dict)
            or not isinstance(entry.get("name"), str)
            or not isinstance(entry.get("digests"), dict)
        ):
            raise exceptions.FormatError(
                "Invalid handoff manifest entry: expected name (str) and "
                f"digests (dict), got {entry!r}"
            )

    return entries


def analyze_handoff(
    envelope: Envelope,
    directories: dict[str, str],
    keys: list[Key],
    threshold: int = 1,
    hash_algorithm: str = DEFAULT_HASH_ALGORITHM,
) -> HandoffReport:
    """Correlate an archived envelope with backup storage directories.

    The analysis is a pure function of the envelope and the current state
    of the directories: regenerating a report from the same directory copy
    yields an equal report.

    Arguments:
        envelope: A DSSE Envelope whose payload is a handoff manifest as
            produced by manifest_payload.
        directories: A dict mapping a label to the filesystem path of each
            backup storage directory. Unreadable directories are recorded
            in the report and skipped.
        keys: Public keys to authenticate the envelope signatures.
        threshold: Number of signatures needed to authenticate the envelope.
        hash_algorithm: Hash algorithm of the nominal references to check.

    Raises:
        FormatError: If the envelope payload is not a valid handoff
            manifest.
        ValueError: If threshold is not valid.

    Returns:
        A HandoffReport correlating nominal references, opened objects,
        signature authentication and physical copies.
    """
    entries = _parse_manifest(envelope)

    authenticated = False
    accepted_keyids: list[str] = []
    try:
        accepted_keys = envelope.verify(keys, threshold)
        authenticated = True
        accepted_keyids = sorted(accepted_keys)
    except exceptions.VerificationError:
        logger.info("Envelope signature authentication failed")

    backend = FilesystemBackend()
    readable: dict[str, str] = {}
    unreadable: list[str] = []
    for label in sorted(directories):
        path = directories[label]
        if os.path.isdir(path) and os.access(path, os.R_OK | os.X_OK):
            readable[label] = path
        else:
            logger.info("Backup directory %s is not readable", label)
            unreadable.append(label)

    digest_cache: dict[tuple[str, str], str | None] = {}

    def copy_digest(label: str, name: str) -> str | None:
        """Digest of name in directory label, None if it cannot be opened."""
        cache_key = (label, name)
        if cache_key not in digest_cache:
            filepath = os.path.join(readable[label], name)
            try:
                with backend.get(filepath) as fileobj:
                    digest_cache[cache_key] = digest_fileobject(
                        fileobj, hash_algorithm
                    ).hexdigest()
            except exceptions.StorageError:
                digest_cache[cache_key] = None
        return digest_cache[cache_key]

    conclusions = []
    for entry in entries:
        name = entry["name"]
        nominal_digest = entry["digests"].get(hash_algorithm)

        copies = []
        for label in sorted(readable):
            digest = copy_digest(label, name)
            if digest is None:
                continue
            copies.append(
                CopyRecord(
                    directory=label,
                    path=name,
                    digest=digest,
                    matches_nominal=(
                        nominal_digest is not None and digest == nominal_digest
                    ),
                )
            )

        if nominal_digest is None:
            status = HandoffStatus.PENDING
        elif any(copy.matches_nominal for copy in copies):
            status = HandoffStatus.VERIFIED
        elif copies:
            status = HandoffStatus.REWRITTEN
        else:
            status = HandoffStatus.PENDING

        conclusions.append(EntryConclusion(name, nominal_digest, status, copies))

    return HandoffReport(
        authenticated=authenticated,
        accepted_keyids=accepted_keyids,
        conclusions=conclusions,
        unreadable_directories=unreadable,
    )


def reconcile_reports(earlier: HandoffReport, later: HandoffReport) -> HandoffReport:
    """Fold a re-analysis into an earlier report.

    This is used when copies arrive late (e.g. a re-uploaded backup
    directory): only entries that were actually verified in either run are
    promoted to HandoffStatus.VERIFIED; every other entry keeps the
    unresolved attribution of the later run. Provenance (observed copies)
    is accumulated across both runs.

    Arguments:
        earlier: The report from the previous analysis.
        later: The report from re-analyzing the current directory state.

    Returns:
        A new HandoffReport; the inputs are not modified.
    """
    earlier_by_name = {c.name: c for c in earlier.conclusions}

    conclusions = []
    seen = set()
    for later_conclusion in later.conclusions:
        name = later_conclusion.name
        seen.add(name)
        earlier_conclusion = earlier_by_name.get(name)
        if earlier_conclusion is None:
            conclusions.append(later_conclusion)
            continue

        copies = list(
            dict.fromkeys(earlier_conclusion.copies + later_conclusion.copies)
        )
        if HandoffStatus.VERIFIED in (
            earlier_conclusion.status,
            later_conclusion.status,
        ):
            nominal = later_conclusion.nominal_digest
            if nominal is None:
                nominal = earlier_conclusion.nominal_digest
            conclusions.append(
                EntryConclusion(name, nominal, HandoffStatus.VERIFIED, copies)
            )
        else:
            conclusions.append(
                EntryConclusion(
                    name,
                    later_conclusion.nominal_digest,
                    later_conclusion.status,
                    copies,
                )
            )

    for earlier_conclusion in earlier.conclusions:
        if earlier_conclusion.name not in seen:
            conclusions.append(earlier_conclusion)

    return HandoffReport(
        authenticated=earlier.authenticated or later.authenticated,
        accepted_keyids=sorted(
            set(earlier.accepted_keyids) | set(later.accepted_keyids)
        ),
        conclusions=conclusions,
        unreadable_directories=later.unreadable_directories,
    )
