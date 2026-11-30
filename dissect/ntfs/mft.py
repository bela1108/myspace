from __future__ import annotations

import ntpath
from functools import cached_property, lru_cache
from io import BytesIO
from operator import itemgetter
from typing import TYPE_CHECKING, BinaryIO

from dissect.ntfs.attr import Attribute, AttributeHeader
from dissect.ntfs.budget import QueryBudget, QueryResult, QueryStatus, as_budget
from dissect.ntfs.c_ntfs import (
    ATTRIBUTE_TYPE_CODE,
    DEFAULT_RECORD_SIZE,
    FILE_FILE_NAME_INDEX_PRESENT,
    FILE_NAME_DOS,
    FILE_NUMBER_MFT,
    FILE_NUMBER_ROOT,
    IO_REPARSE_TAG,
    c_ntfs,
)
from dissect.ntfs.exceptions import (
    BrokenMftError,
    BudgetExceeded,
    Error,
    FileNotFoundError,
    MftNotAvailableError,
    NotADirectoryError,
    NotAReparsePointError,
)
from dissect.ntfs.index import Index
from dissect.ntfs.util import AttributeMap, apply_fixup, segment_reference

if TYPE_CHECKING:
    from collections.abc import Iterator

    from dissect.ntfs.index import IndexEntry
    from dissect.ntfs.ntfs import NTFS
    from dissect.ntfs.util import AttributeCollection


# Convenience names for callers that treat lookup results as MFT-local concepts.
LookupResult = QueryResult
LookupStatus = QueryStatus
Budget = QueryBudget


class Mft:
    """Interact with the ``$MFT`` (Master File Table).

    Args:
        fh: A file-like object of the $MFT file.
        ntfs: An optional NTFS class instance.
    """

    def __init__(self, fh: BinaryIO, ntfs: NTFS | None = None):
        self.fh = fh
        self.ntfs = ntfs

        self._cached_get = lru_cache(4096)(self._get)

    def __call__(self, ref: int | str | c_ntfs._MFT_SEGMENT_REFERENCE, *args, **kwargs) -> MftRecord | QueryResult:
        return self.get(ref, *args, **kwargs)

    @cached_property
    def root(self) -> MftRecord:
        """Return the root directory MFT record."""
        return self.get(FILE_NUMBER_ROOT)

    def _get_path(
        self, path: str, root: MftRecord | None = None, budget: QueryBudget | None = None
    ) -> MftRecord | QueryResult:
        """Resolve a file path to the correct MFT record.

        ``.`` and ``..`` path components are normalized lexically first, like Win32 path normalization does
        (e.g. ``GetFullPathNameW``). This means a ``..`` cancels out the preceding component without that
        component being looked up, and without following any symlinks or mount points. Any leading ``..``
        components are resolved from ``root`` using the parent directory reference of its ``$FILE_NAME``
        attribute. The parent of the root directory is the root directory itself.

        Args:
            path: The path to resolve.
            root: Optional root record to start resolving from. Useful for relative path lookups.
            budget: Optional shared budget. If given, a :class:`~dissect.ntfs.budget.QueryResult` is returned.
        """
        result = self._resolve_path(path, root=root, budget=budget)
        if budget is not None:
            return result

        if result.record is None:
            raise result.error or FileNotFoundError(f"File not found: {path}")
        return result.record

    def _resolve_path(self, path: str, root: MftRecord | None = None, budget: QueryBudget | None = None) -> QueryResult:
        """Resolve ``path`` and describe how much of it was proven."""
        if isinstance(root, QueryResult):
            root = root.record

        visited: list[MftRecord] = []
        resolved_parts: list[str] = []
        node: MftRecord | None = None

        # Programmatically we will often use the `/` separator, so replace it with the native path separator of NTFS
        # `/` is an illegal character in NTFS filenames, so it's safe to replace
        search_path = path.replace("/", "\\")

        # Lexically normalize "." and ".." components
        parts: list[str] = []
        num_parents = 0
        for part in search_path.split("\\"):
            if not part or part == ".":
                continue

            if part == "..":
                if parts:
                    parts.pop()
                else:
                    num_parents += 1
                continue

            parts.append(part)

        try:
            if root is None:
                node = self.root if budget is None else self.get(FILE_NUMBER_ROOT, budget=budget)
            else:
                node = root

            visited.append(node)

            for _ in range(num_parents):
                node = self._get_parent(node, budget=budget)
                visited.append(node)

            for part in parts:
                while node.is_symlink(budget=budget) or node.is_mount_point(budget=budget):
                    node = node.resolve_reparse_point(budget=budget)
                    visited.append(node)

                if not node.is_dir():
                    raise NotADirectoryError(f"Error finding path {path}: {self!r} is not a directory")

                index = node.index("$I30", budget=budget)
                try:
                    entry = index.search(part, budget=budget)
                except KeyError:
                    raise FileNotFoundError(f"File not found: {path}")

                node = entry.dereference(budget=budget)
                visited.append(node)
                resolved_parts.append(part)
        except BudgetExceeded as exc:
            if isinstance(exc.result, QueryResult) and exc.result.record is not None:
                node = exc.result.record
                visited.extend(exc.result.visited)

            if node is None:
                return QueryResult.failure_result(path=path, budget=budget, error=exc, visited=tuple(visited))

            return QueryResult.partial_result(
                node,
                path=path,
                resolved_path="\\".join(resolved_parts) or None,
                resolved_parts=tuple(resolved_parts),
                budget=budget,
                error=exc,
                visited=tuple(visited),
            )

        return QueryResult.complete_result(node, path=path, budget=budget, visited=tuple(visited))

    def _get_parent(self, record: MftRecord, budget: QueryBudget | None = None) -> MftRecord:
        """Return the parent directory record of the given record, using its ``$FILE_NAME`` attribute.

        The root directory (and any record without a ``$FILE_NAME`` attribute) is its own parent.
        Records with multiple hard links have multiple parents, in which case a non-DOS name is preferred.
        """
        if record.segment == FILE_NUMBER_ROOT:
            return record

        attrs = record.attributes_with_budget(budget)[ATTRIBUTE_TYPE_CODE.FILE_NAME]
        if not attrs:
            return record

        attr = next((attr for attr in attrs if attr.flags != FILE_NAME_DOS), attrs[0])
        return self.get(segment_reference(attr.attr.ParentDirectory), budget=budget)

    def get(
        self,
        ref: int | str | c_ntfs._MFT_SEGMENT_REFERENCE,
        root: MftRecord | None = None,
        budget: QueryBudget | int | None = None,
        *,
        category: str = "record",
        max_reads: int | None = None,
        limit: int | None = None,
    ) -> MftRecord | QueryResult:
        """Retrieve an MFT record using a variety of methods.

        Supported references are:
            - ``_MFT_SEGMENT_REFERENCE`` cstruct structure
            - integer segment number
            - string file path

        Args:
            ref: Reference to retrieve the record by.
            root: Optional root record to start resolving from. Useful for relative path lookups.
            budget: Optional shared budget. If provided for a path lookup, a status-bearing result is returned.
            category: Accounting category for budget consumption.
            max_reads: Alias for ``budget`` when passing a plain limit.
            limit: Alias for ``budget`` when passing a plain limit.

        Raises:
            TypeError: If the reference is of an unsupported type.
        """
        if isinstance(root, QueryBudget) and budget is None:
            budget = root
            root = None
        elif isinstance(root, int) and not isinstance(root, bool) and budget is None:
            # Convenience: allow ``get(path, 32)`` to mean a fresh 32 unit budget.
            budget = root
            root = None

        if budget is None:
            budget = max_reads if max_reads is not None else limit

        budget = as_budget(budget)

        if budget is None:
            return self._cached_get(ref, root)

        if isinstance(ref, c_ntfs._MFT_SEGMENT_REFERENCE):
            ref = segment_reference(ref)

        if isinstance(ref, int):
            return self._read_record(ref, budget=budget, category=category)

        if isinstance(ref, str):
            return self._get_path(ref, root, budget=budget)

        raise TypeError(f"Invalid MFT reference: {ref!r}")

    def _get(self, ref: int | str | c_ntfs._MFT_SEGMENT_REFERENCE, root: MftRecord | None = None) -> MftRecord:
        """Unbudgeted implementation used by the internal LRU cache."""
        if isinstance(ref, c_ntfs._MFT_SEGMENT_REFERENCE):
            ref = segment_reference(ref)

        if isinstance(ref, int):
            return self._read_record(ref)

        if isinstance(ref, str):
            record = self._get_path(ref, root)
            return record if isinstance(record, MftRecord) else record.unwrap()

        raise TypeError(f"Invalid MFT reference: {ref!r}")

    def _read_record(self, ref: int, budget: QueryBudget | None = None, category: str = "record") -> MftRecord:
        if budget is not None:
            budget.consume(1, category=category)

        record_size = self.ntfs._record_size if self.ntfs else DEFAULT_RECORD_SIZE
        record = MftRecord.from_fh(self.fh, ref * record_size, ntfs=self.ntfs)
        record.segment = ref
        return record

    def lookup(
        self,
        path: str,
        budget: QueryBudget | int | None = None,
        *,
        root: MftRecord | None = None,
        max_reads: int | None = None,
        limit: int | None = None,
    ) -> QueryResult:
        """Resolve ``path`` with an optional shared budget and return a status-bearing result."""
        budget = as_budget(budget if budget is not None else max_reads if max_reads is not None else limit)
        budget = budget or QueryBudget.unlimited()
        return self._resolve_path(path, root=root, budget=budget)

    def resolve(
        self,
        path: str,
        budget: QueryBudget | int | None = None,
        *,
        root: MftRecord | None = None,
    ) -> QueryResult:
        """Alias for :meth:`lookup`."""
        return self.lookup(path, budget=budget, root=root)

    def query(
        self,
        path: str,
        budget: QueryBudget | int | None = None,
        *,
        root: MftRecord | None = None,
    ) -> QueryResult:
        """Alias for :meth:`lookup`."""
        return self.lookup(path, budget=budget, root=root)

    def get_path(
        self,
        path: str,
        budget: QueryBudget | int | None = None,
        *,
        root: MftRecord | None = None,
    ) -> QueryResult:
        """Alias for :meth:`lookup`."""
        return self.lookup(path, budget=budget, root=root)

    def segments(self, start: int = 0, end: int = -1) -> Iterator[MftRecord]:
        """Yield all valid MFT records, regardless if they're allocated or not.

        Args:
            start: The starting segment number. Use ``-1`` to start from the last segment.
            end: The ending segment number. Use ``-1`` to end with the last segment.
        """
        record_size = self.ntfs._record_size if self.ntfs else DEFAULT_RECORD_SIZE
        last_segment = self.get(FILE_NUMBER_MFT).size() // record_size
        start = last_segment if start == -1 else start
        end = last_segment if end == -1 else end
        step = 1 if start <= end else -1

        for segment in range(start, end + step, step):
            try:
                yield self.get(segment)
            except Error:  # noqa: PERF203
                continue
            except EOFError:
                break


class MftRecord:
    """MFT record parsing and interaction.

    Use the :func:`~MftRecord.from_fh` or :func:`~MftRecord.from_bytes` class methods to instantiate.
    """

    def __init__(self):
        self.ntfs: NTFS | None = None
        self.segment: int | None = None
        self.offset: int | None = None
        self.data: bytes | None = None
        self.header: c_ntfs._FILE_RECORD_SEGMENT_HEADER | None = None

    def __repr__(self) -> str:
        return f"<MftRecord {self.segment}#{self.header.SequenceNumber}>"

    def __eq__(self, other: object) -> bool:
        if isinstance(other, MftRecord):
            return self.segment == other.segment and self.header.SequenceNumber == other.header.SequenceNumber
        if isinstance(getattr(other, "record", None), MftRecord):
            return self == other.record
        return False

    __hash__ = object.__hash__

    @classmethod
    def from_fh(cls, fh: BinaryIO, offset: int, ntfs: NTFS | None = None) -> MftRecord:
        """Parse an MFT record from a file-like object.

        Args:
            fh: The file-like object to parse an MFT record from.
            offset: The offset in the file-like object to parse the MFT record from.
            ntfs: An optional NTFS class instance.
        """
        record_size = ntfs._record_size if ntfs else DEFAULT_RECORD_SIZE

        fh.seek(offset)
        data = fh.read(record_size)

        obj = cls.from_bytes(data, ntfs)
        obj.offset = offset
        return obj

    @classmethod
    def from_bytes(cls, data: bytes, ntfs: NTFS | None = None) -> MftRecord:
        """Parse an MFT record from bytes.

        Args:
            data: The bytes object to parse an MFT record from.
            ntfs: An optional NTFS class instance.

        Raises:
            BrokenMftError: If the MFT record signature is invalid.
        """
        obj = cls()
        obj.ntfs = ntfs

        if data[:4] != b"FILE":
            raise BrokenMftError(f"Invalid MFT record Signature: {data[:4]}")

        obj.data = apply_fixup(data)
        obj.header = c_ntfs._FILE_RECORD_SEGMENT_HEADER(obj.data)
        return obj

    def get(self, path: str, budget: QueryBudget | int | None = None) -> MftRecord | QueryResult:
        """Retrieve a :class:`MftRecord` relative to this one.

        Args:
            path: The path to lookup.
            budget: Optional shared budget for this query.

        Raises:
            MftNotAvailableError: If no MFT is available.
        """
        if not self.ntfs or not self.ntfs.mft:
            raise MftNotAvailableError
        return self.ntfs.mft.get(path, root=self, budget=budget)

    def lookup(self, path: str, budget: QueryBudget | int | None = None) -> QueryResult:
        """Resolve ``path`` relative to this record and return a status-bearing result."""
        if not self.ntfs or not self.ntfs.mft:
            raise MftNotAvailableError
        return self.ntfs.mft.lookup(path, root=self, budget=budget)

    def resolve(self, path: str, budget: QueryBudget | int | None = None) -> QueryResult:
        """Alias for :meth:`lookup`."""
        return self.lookup(path, budget=budget)

    def query(self, path: str, budget: QueryBudget | int | None = None) -> QueryResult:
        """Alias for :meth:`lookup`."""
        return self.lookup(path, budget=budget)

    @cached_property
    def attributes(self) -> AttributeMap:
        """Parse and return the attributes in this MFT record.

        ``$ATTRIBUTE_LIST``'s are only parsed if there's an MFT available on the NTFS object.

        Raises:
            BrokenMftError: If an error occurred parsing the attributes.
        """
        return self.attributes_with_budget(None)

    def attributes_with_budget(self, budget: QueryBudget | None = None) -> AttributeMap:
        """Return the attributes, charging any ``$ATTRIBUTE_LIST`` expansion to ``budget``.

        The parsed attribute map is cached on the record. A budget is only consumed when this call has to perform new
        work; subsequent queries can use the already-proven mapping without spending budget again.

        Args:
            budget: Optional shared query budget.
        """
        cached = self.__dict__.get("attributes")
        if cached is not None:
            return cached

        if budget is not None:
            budget.consume(1, category="attribute")

        fh = BytesIO(self.data)
        offset = self.header.FirstAttributeOffset
        attrs = AttributeMap()

        attr_list = None
        while True:
            try:
                header = AttributeHeader(fh, offset, self)
            except EOFError:
                break

            if header.type == ATTRIBUTE_TYPE_CODE.END:
                break

            if header.record_length == 0:
                raise BrokenMftError("Attribute RecordLength is 0 but end not yet reached")

            attr = Attribute(header, self)
            attrs.add(attr)

            # If we encounter an attribute list, store it for later use
            # The attribute list can be non-resident, so we need to check if parsing succeeded
            # by checking if attr.attribute exists, in the case we don't have a volume
            if header.type == ATTRIBUTE_TYPE_CODE.ATTRIBUTE_LIST and attr.attribute:
                attr_list = attr

            offset += header.record_length

        if attr_list and self.ntfs and self.ntfs.mft:
            for attr in attr_list.attributes(budget=budget):
                attrs.add(attr)

        self.__dict__["attributes"] = attrs
        return attrs

    @cached_property
    def resident(self) -> bool:
        """Return whether this record's default ``$DATA`` attribute is resident."""
        return any(attr.header.resident for attr in self.attributes[ATTRIBUTE_TYPE_CODE.DATA])

    @cached_property
    def filename(self) -> str | None:
        """Return the first file name, or ``None`` if this record has no file names."""
        filenames = self.filenames()
        return filenames[0] if filenames else None

    def filenames(self, ignore_dos: bool = False, budget: QueryBudget | None = None) -> list[str]:
        """Return all file names of this record.

        Args:
            ignore_dos: Ignore DOS file name entries.
            budget: Optional shared query budget.
        """
        result = []
        for attr in self.attributes_with_budget(budget)[ATTRIBUTE_TYPE_CODE.FILE_NAME]:
            if ignore_dos and attr.flags == FILE_NAME_DOS:
                continue
            result.append((attr.flags, attr.file_name))
        return [item[1] for item in sorted(result, key=itemgetter(0))]

    def full_path(self, ignore_dos: bool = False, budget: QueryBudget | None = None) -> str | None:
        """Return the first full path, or ``None`` if this record has no file names.

        Args:
            ignore_dos: Ignore DOS file name entries.
            budget: Optional shared query budget.
        """
        paths = self.full_paths(ignore_dos, budget=budget)
        return paths[0] if paths else None

    def full_paths(self, ignore_dos: bool = False, budget: QueryBudget | None = None) -> list[str]:
        """Return all full paths of this record.

        Args:
            ignore_dos: Ignore DOS file name entries.
            budget: Optional shared query budget.
        """
        result = []

        for attr in self.attributes_with_budget(budget)[ATTRIBUTE_TYPE_CODE.FILE_NAME]:
            if ignore_dos and attr.flags == FILE_NAME_DOS:
                continue
            result.append((attr.flags, attr.full_path(budget=budget)))

        return [item[1] for item in sorted(result, key=itemgetter(0))]

    def is_dir(self) -> bool:
        """Return whether this record is a directory."""
        return bool(self.header.Flags & FILE_FILE_NAME_INDEX_PRESENT)

    def is_file(self) -> bool:
        """Return whether this record is a file."""
        return not self.is_dir()

    def is_reparse_point(self, budget: QueryBudget | None = None) -> bool:
        """Return whether this record is a reparse point."""
        return ATTRIBUTE_TYPE_CODE.REPARSE_POINT in self.attributes_with_budget(budget)

    def is_symlink(self, budget: QueryBudget | None = None) -> bool:
        """Return whether this record is a symlink reparse point."""
        attr = self.attributes_with_budget(budget)[ATTRIBUTE_TYPE_CODE.REPARSE_POINT]
        return bool(attr) and attr.tag == IO_REPARSE_TAG.SYMLINK

    def is_mount_point(self, budget: QueryBudget | None = None) -> bool:
        """Return whether this record is a mount point reparse point."""
        attr = self.attributes_with_budget(budget)[ATTRIBUTE_TYPE_CODE.REPARSE_POINT]
        return bool(attr) and attr.tag == IO_REPARSE_TAG.MOUNT_POINT

    def is_cloud_file(self, budget: QueryBudget | None = None) -> bool:
        """Return whether this record is a cloud reparse point."""
        attr = self.attributes_with_budget(budget)[ATTRIBUTE_TYPE_CODE.REPARSE_POINT]
        return bool(attr) and attr.tag in (
            IO_REPARSE_TAG.CLOUD,
            IO_REPARSE_TAG.CLOUD_1,
            IO_REPARSE_TAG.CLOUD_2,
            IO_REPARSE_TAG.CLOUD_3,
            IO_REPARSE_TAG.CLOUD_4,
            IO_REPARSE_TAG.CLOUD_5,
            IO_REPARSE_TAG.CLOUD_6,
            IO_REPARSE_TAG.CLOUD_7,
            IO_REPARSE_TAG.CLOUD_8,
            IO_REPARSE_TAG.CLOUD_9,
            IO_REPARSE_TAG.CLOUD_A,
            IO_REPARSE_TAG.CLOUD_B,
            IO_REPARSE_TAG.CLOUD_C,
            IO_REPARSE_TAG.CLOUD_D,
            IO_REPARSE_TAG.CLOUD_E,
            IO_REPARSE_TAG.CLOUD_F,
        )

    @cached_property
    def reparse_point_name(self) -> str:
        """Return the (printable) name of this reparse point."""
        if not self.is_reparse_point():
            raise NotAReparsePointError(f"{self!r} is not a reparse point")
        return self.attributes[ATTRIBUTE_TYPE_CODE.REPARSE_POINT].print_name

    @cached_property
    def reparse_point_substitute_name(self) -> str:
        """Return the substitute name of this reparse point."""
        if not self.is_reparse_point():
            raise NotAReparsePointError(f"{self!r} is not a reparse point")
        return self.attributes[ATTRIBUTE_TYPE_CODE.REPARSE_POINT].substitute_name

    @cached_property
    def reparse_point_record(self) -> MftRecord:
        """Resolve a reparse point and return the target record.

        Note: absolute links (such as directory junctions) will *always* fail in the context of a single filesystem.
        Absolute links include the drive letter, of which we have no knowledge here.
        """
        return self.resolve_reparse_point()

    def resolve_reparse_point(self, budget: QueryBudget | None = None) -> MftRecord:
        """Resolve a reparse point and charge the re-addressing work to ``budget``.

        Args:
            budget: Optional shared query budget.

        Raises:
            NotAReparsePointError: If this record is not a reparse point or has no target.
            MftNotAvailableError: If no MFT is available.
            BudgetExceeded: If resolving the target exhausts the budget.
        """
        if not self.is_reparse_point(budget=budget):
            raise NotAReparsePointError(f"{self!r} is not a reparse point")

        if not self.ntfs or not self.ntfs.mft:
            raise MftNotAvailableError

        reparse_point = self.attributes_with_budget(budget)[ATTRIBUTE_TYPE_CODE.REPARSE_POINT]

        target_name = reparse_point.print_name
        if reparse_point.relative:
            target_name = ntpath.join(ntpath.dirname(self.full_path(budget=budget)), target_name)

        if not target_name:
            raise NotAReparsePointError(f"{self!r} does not have a valid reparse target")

        target = self.ntfs.mft.get(target_name, budget=budget, category="readdress")
        if isinstance(target, QueryResult):
            if target.record is None:
                exc = BudgetExceeded(
                    "Budget exhausted while re-addressing a reparse point", budget=budget, result=target
                )
                raise exc
            if target.status is not QueryStatus.COMPLETE:
                raise BudgetExceeded(
                    "Budget exhausted while re-addressing a reparse point", budget=budget, result=target
                )
            return target.record
        return target

    def _get_stream_attributes(
        self,
        name: str,
        attr_type: ATTRIBUTE_TYPE_CODE = ATTRIBUTE_TYPE_CODE.DATA,
        budget: QueryBudget | None = None,
    ) -> AttributeCollection[Attribute]:
        """Return the :class:`~dissect.ntfs.util.AttributeCollection` of all attributes with the given name and attribute type.

        Args:
            name: The attribute name, often an empty string.
            attr_type: The attribute type to find.

        Raises:
            FileNotFoundError: If there are no attributes with the given name and type.
        """  # noqa: E501
        attrs = self.attributes_with_budget(budget).find(name, attr_type)
        if not attrs:
            raise FileNotFoundError(f"No such stream on record {self}: ({name!r}, {attr_type})")
        return attrs

    def open(
        self,
        name: str = "",
        attr_type: ATTRIBUTE_TYPE_CODE = ATTRIBUTE_TYPE_CODE.DATA,
        allocated: bool = False,
        budget: QueryBudget | None = None,
    ) -> BinaryIO:
        """Open a stream on the given stream name and type.

        Args:
            name: The stream name, an empty string for the "default" data stream.
            attr_type: The attribute type to open a stream on.
            allocated: Whether to use the real stream size or the allocated stream size (i.e. include slack space).
            budget: Optional shared query budget for attribute-map expansion.

        Raises:
            FileNotFoundError: If there are no attributes with the given name and type.
        """
        return self._get_stream_attributes(name, attr_type, budget=budget).open(allocated)

    def size(
        self,
        name: str = "",
        attr_type: ATTRIBUTE_TYPE_CODE = ATTRIBUTE_TYPE_CODE.DATA,
        allocated: bool = False,
        budget: QueryBudget | None = None,
    ) -> int:
        """Return the stream size of the given stream name and type.

        Args:
            name: The stream name, an empty string for the "default" data stream.
            attr_type: The attribute type to find the stream size of.
            allocated: Whether to use the real stream size or the allocated stream size (i.e. include slack space).
            budget: Optional shared query budget for attribute-map expansion.

        Raises:
            FileNotFoundError: If there are no attributes with the given name and type.
        """
        return self._get_stream_attributes(name, attr_type, budget=budget).size(allocated)

    def dataruns(
        self,
        name: str = "",
        attr_type: ATTRIBUTE_TYPE_CODE = ATTRIBUTE_TYPE_CODE.DATA,
        budget: QueryBudget | None = None,
    ) -> list[tuple[int, int]]:
        """Return the dataruns of the given stream name and type.

        Args:
            name: The stream name, an empty string for the "default" data stream.
            attr_type: The attribute type to get the dataruns of.
            budget: Optional shared query budget for attribute-map expansion.

        Raises:
            FileNotFoundError: If there are no attributes with the given name and type.
        """
        return self._get_stream_attributes(name, attr_type, budget=budget).dataruns()

    def has_stream(
        self,
        name: str = "",
        attr_type: ATTRIBUTE_TYPE_CODE = ATTRIBUTE_TYPE_CODE.DATA,
        budget: QueryBudget | None = None,
    ) -> bool:
        """Return whether or not this record has attributes with the given name and type."""
        return bool(self.attributes_with_budget(budget).find(name, attr_type))

    def index(self, name: str, budget: QueryBudget | None = None) -> Index:
        """Open an index on this record.

        Args:
            name: The index name to open. For example, ``"$I30"``.
            budget: Optional shared query budget.
        """
        return Index(self, name, budget=budget)

    def iterdir(
        self, dereference: bool = False, ignore_dos: bool = False, budget: QueryBudget | None = None
    ) -> Iterator[IndexEntry | MftRecord]:
        """Yield directory entries of this record.

        Args:
            dereference: Determines whether to resolve the :class:`~dissect.ntfs.index.IndexEntry`'s to :class:`MftRecord`'s. This impacts performance.
            ignore_dos: Ignore DOS file name entries.
            budget: Optional shared query budget.

        Raises:
            NotADirectoryError: If this record is not a directory.
        """  # noqa: E501
        if not self.is_dir():
            raise NotADirectoryError(f"{self!r} is not a directory")

        for entry in self.index("$I30", budget=budget).entries(budget=budget):
            if ignore_dos and entry.attribute.flags == FILE_NAME_DOS:
                continue
            yield entry.dereference(budget=budget) if dereference else entry

    def listdir(
        self, dereference: bool = False, ignore_dos: bool = False, budget: QueryBudget | None = None
    ) -> dict[str, IndexEntry | MftRecord]:
        """Return a dictionary of the directory entries of this record.

        Args:
            dereference: Determines whether to resolve the :class:`~dissect.ntfs.index.IndexEntry`'s to :class:`MftRecord`'s. This impacts performance.
            ignore_dos: Ignore DOS file name entries.
            budget: Optional shared query budget.

        Raises:
            NotADirectoryError: If this record is not a directory.
        """  # noqa: E501
        result = {}
        for entry in self.iterdir(dereference, ignore_dos, budget=budget):
            filenames = entry.filenames(ignore_dos) if dereference else [entry.attribute.file_name]
            for filename in filenames:
                result[filename] = entry

        return result
