from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from dissect.database.sqlite3.exception import IncompleteRelationError, SourceMismatchError


@dataclass(frozen=True, slots=True)
class SnapshotIdentity:
    """Identity of the SQLite snapshot a table or row was read from.

    The ``source`` uniquely identifies the physical database copy (or file handle) that was opened.
    The ``generation`` identifies the logical state of the database within that copy. Two byte-for-byte
    equivalent offline copies taken from the same generation therefore share a generation, while data
    written at a different time does not.
    """

    source: str
    path: str | None
    change_counter: int
    schema_cookie: int
    page_count: int
    checkpoint: int | None = None
    salt1: int | None = None
    wal_sequence: int | None = None
    digest: str | None = field(default=None, compare=False, repr=False)

    @property
    def token(self) -> str:
        """A compact, human-readable identifier for this physical snapshot."""
        suffix = ""
        if self.checkpoint is not None:
            suffix = f"#checkpoint={self.checkpoint}"
        elif self.salt1 is not None:
            suffix = f"#salt1={self.salt1}"
        return f"{self.source}{suffix}"

    @property
    def id(self) -> str:
        return self.token

    @property
    def generation(self) -> tuple[int, int, int, int | None, int | None, int | None]:
        """Return the logical generation key used to prove a join."""
        return (
            self.change_counter,
            self.schema_cookie,
            self.page_count,
            self.checkpoint,
            self.salt1,
            self.wal_sequence,
        )

    def same_generation(self, other: SnapshotIdentity) -> bool:
        """Return whether two snapshots describe the same logical database generation.

        Snapshots from the same physical source only need matching header/WAL generations. For different
        offline copies the content is also compared, so independently produced databases with coinciding
        header counters are not mistaken for the same generation.
        """
        if self.generation != other.generation:
            return False
        if self.source == other.source:
            return True

        digest = self.content_digest()
        other_digest = other.content_digest()
        return digest is not None and other_digest is not None and digest == other_digest

    def content_digest(self) -> str | None:
        """Return a content digest for this snapshot, or ``None`` when it cannot be proven."""
        if self.digest is not None:
            return self.digest
        if self.path is None:
            return None

        path = Path(self.path)
        if not path.is_file():
            return None

        digest = hashlib.sha256()
        candidates = (path, path.with_name(f"{path.name}-wal"))
        for candidate in candidates:
            if not candidate.is_file():
                continue
            with candidate.open("rb") as fh:
                for chunk in iter(lambda: fh.read(1024 * 1024), b""):
                    digest.update(chunk)

        value = digest.hexdigest()
        object.__setattr__(self, "digest", value)
        return value

    def __str__(self) -> str:
        return self.token


@dataclass(frozen=True, slots=True)
class TableProvenance:
    """Proof of where a table definition was read from."""

    snapshot: SnapshotIdentity
    table: str
    table_page: int
    sql: str = ""

    @property
    def schema_page(self) -> int:
        return self.table_page

    @property
    def table_structure_page(self) -> int:
        return self.table_page

    @property
    def schema_master_page(self) -> int:
        return 1

    @property
    def table_root_page(self) -> int:
        return self.table_page

    @property
    def snapshot_identity(self) -> SnapshotIdentity:
        return self.snapshot

    @property
    def snapshot_id(self) -> str:
        return self.snapshot.token

    @property
    def generation(self) -> tuple[int, int, int, int | None, int | None, int | None]:
        return self.snapshot.generation


@dataclass(frozen=True, slots=True)
class RowLocation:
    """Physical location of a row inside a SQLite page tree."""

    page: int
    offset: int
    cell: int | None = None
    key: int | None = None

    @property
    def page_number(self) -> int:
        return self.page

    @property
    def page_offset(self) -> int:
        return self.offset

    @property
    def position(self) -> tuple[int, int]:
        return (self.page, self.offset)


@dataclass(frozen=True, slots=True)
class JoinProof:
    """The provenance tuple used to prove that a row may participate in a join."""

    snapshot: SnapshotIdentity
    table: str
    table_page: int
    row_page: int
    row_offset: int
    cell_index: int | None = None
    cell_offset: int | None = None
    key: int | None = None

    @property
    def schema_page(self) -> int:
        return self.table_page

    @property
    def table_structure_page(self) -> int:
        return self.table_page

    @property
    def schema_master_page(self) -> int:
        return 1

    @property
    def table_root_page(self) -> int:
        return self.table_page

    @property
    def snapshot_identity(self) -> SnapshotIdentity:
        return self.snapshot

    @property
    def location(self) -> RowLocation:
        return RowLocation(self.row_page, self.row_offset, self.cell_index, self.key)

    @property
    def page(self) -> int:
        return self.row_page

    @property
    def offset(self) -> int:
        return self.row_offset

    @property
    def snapshot_id(self) -> str:
        return self.snapshot.token

    @property
    def row_position(self) -> tuple[int, int]:
        return (self.row_page, self.row_offset)

    @property
    def generation(self) -> tuple[int, int, int, int | None, int | None, int | None]:
        return self.snapshot.generation

    @property
    def read_position(self) -> tuple[int, int]:
        return self.row_position

    @property
    def proof(self) -> JoinProof:
        return self

    def as_tuple(self) -> tuple[str, int, int, int]:
        """Return ``(snapshot, table page, row page, row offset)``."""
        return (self.snapshot.token, self.table_page, self.row_page, self.row_offset)

    def __iter__(self) -> Any:
        yield from self.as_tuple()


@dataclass(frozen=True, slots=True)
class MismatchDiagnostic:
    """A single reason why two sides of a join were not proven to belong together."""

    field: str
    reason: str
    left: Any = None
    right: Any = None
    left_proof: JoinProof | TableProvenance | None = None
    right_proof: JoinProof | TableProvenance | None = None

    @property
    def message(self) -> str:
        return f"{self.field}: {self.reason} (left={self.left!r}, right={self.right!r})"

    @property
    def code(self) -> str:
        return self.field

    def __str__(self) -> str:
        return self.message


@dataclass(frozen=True, slots=True)
class JoinedRow:
    """A matched pair together with the original evidence from both sides."""

    left: Any
    right: Any
    key: Any = None

    @property
    def left_row(self) -> Any:
        return self.left

    @property
    def right_row(self) -> Any:
        return self.right

    @property
    def left_proof(self) -> JoinProof | None:
        return self.left.provenance if self.left is not None else None

    @property
    def right_proof(self) -> JoinProof | None:
        return self.right.provenance if self.right is not None else None

    @property
    def evidence(self) -> tuple[JoinProof | None, JoinProof | None]:
        return (self.left_proof, self.right_proof)

    @property
    def left_evidence(self) -> JoinProof | None:
        return self.left_proof

    @property
    def right_evidence(self) -> JoinProof | None:
        return self.right_proof

    @property
    def proof(self) -> tuple[JoinProof | None, JoinProof | None]:
        return self.evidence

    @property
    def join_proof(self) -> tuple[JoinProof | None, JoinProof | None]:
        return self.evidence

    @property
    def snapshots(self) -> tuple[SnapshotIdentity | None, SnapshotIdentity | None]:
        left = self.left_proof.snapshot if self.left_proof is not None else None
        right = self.right_proof.snapshot if self.right_proof is not None else None
        return (left, right)

    @property
    def provenance(self) -> dict[str, JoinProof | None]:
        return {"left": self.left_proof, "right": self.right_proof}

    @property
    def raw(self) -> tuple[bytes | None, bytes | None]:
        left = self.left.raw if self.left is not None else None
        right = self.right.raw if self.right is not None else None
        return (left, right)

    @property
    def raw_rows(self) -> tuple[Any, Any]:
        return (self.left, self.right)

    def __iter__(self) -> Any:
        yield self.left
        yield self.right

    def __getitem__(self, key: Any) -> Any:
        if key in (0, "left", "left_row"):
            return self.left
        if key in (1, "right", "right_row"):
            return self.right
        raise KeyError(key)


@dataclass(slots=True)
class JoinResult:
    """Result of a proven join.

    A result with diagnostics is deliberately marked incomplete: mismatched sources are never assembled
    into a proven relationship. Valid same-generation pairs, if any, are still available through
    ``matches`` together with the original rows and their provenance.
    """

    left: Any
    right: Any
    matches: list[JoinedRow] = field(default_factory=list)
    diagnostics: list[MismatchDiagnostic] = field(default_factory=list)
    on: tuple[str, ...] = ()
    how: str = "inner"

    @property
    def complete(self) -> bool:
        return not self.diagnostics

    @property
    def rows(self) -> list[JoinedRow]:
        return self.matches

    @property
    def pairs(self) -> list[tuple[Any, Any]]:
        return [(match.left, match.right) for match in self.matches]

    @property
    def raw_rows(self) -> list[tuple[Any, Any]]:
        return self.pairs

    @property
    def relation(self) -> list[JoinedRow] | None:
        return self.matches if self.complete else None

    @property
    def complete_relation(self) -> list[JoinedRow] | None:
        return self.relation

    @property
    def mismatches(self) -> list[MismatchDiagnostic]:
        return self.diagnostics

    @property
    def evidence(self) -> list[tuple[JoinProof | None, JoinProof | None]]:
        return [match.evidence for match in self.matches]

    @property
    def raw_evidence(self) -> list[tuple[JoinProof | None, JoinProof | None]]:
        return self.evidence

    @property
    def left_proof(self) -> TableProvenance | None:
        return getattr(self.left, "provenance", None)

    @property
    def right_proof(self) -> TableProvenance | None:
        return getattr(self.right, "provenance", None)

    def require_complete(self) -> JoinResult:
        """Raise if this result contains any mismatch diagnostics."""
        if self.diagnostics:
            error_type = IncompleteRelationError
            prefix = "Incomplete relation"
            if any(diagnostic.field.startswith(("snapshot", "row.snapshot")) for diagnostic in self.diagnostics):
                error_type = SourceMismatchError
                prefix = "Join source mismatch"
            message = f"{prefix}: " + "; ".join(str(diagnostic) for diagnostic in self.diagnostics)
            raise error_type(message, self.diagnostics, left=self.left, right=self.right, result=self)
        return self

    raise_for_mismatch = require_complete

    def __iter__(self) -> Any:
        return iter(self.matches)

    def __getitem__(self, index: int) -> JoinedRow:
        return self.matches[index]

    def __len__(self) -> int:
        return len(self.matches)

    def __bool__(self) -> bool:
        return self.complete
