# References:
# - https://ogris.de/fatrepair/fat.c
# - https://github.com/nathanhi/pyfatfs
# - https://download.microsoft.com/download/1/6/1/161ba512-40e2-4cc9-843a-923143f3456c/fatgen103.doc
from __future__ import annotations

import datetime
import struct
from functools import lru_cache, reduce
from operator import itemgetter
from typing import TYPE_CHECKING, BinaryIO

from dissect.util.stream import RangeStream, RunlistStream
from dissect.util.ts import dostimestamp

from dissect.fat.c_fat import (
    BAD_CLUSTER,
    DATA_CLUSTER_MAX,
    DATA_CLUSTER_MIN,
    END_OF_CLUSTER_MAX,
    END_OF_CLUSTER_MIN,
    FAT12_EOC,
    FREE_CLUSTER,
    VALID_BPB_MEDIA,
    Fattype,
    c_fat,
)
from dissect.fat.exceptions import (
    BadClusterError,
    EmptyDirectoryError,
    FileNotFoundError,
    FreeClusterError,
    InvalidBPB,
    InvalidDirectoryError,
    LastEmptyDirectoryError,
    NotADirectoryError,
)

if TYPE_CHECKING:
    from collections.abc import Iterator


class FATFS:
    def __init__(
        self,
        fh: BinaryIO,
        encoding: str = "ibm437",
        offset: int = 0,
        partition_offset: int | None = None,
    ):
        if partition_offset is not None:
            offset = partition_offset

        self.fh = RangeStream(fh, offset, None) if offset else fh
        self.encoding = encoding

        # The offset of the volume inside the containing image. BPB_HiddSec is
        # also surfaced below, but it is a claim made by the boot sector and is
        # not necessarily the offset this stream was opened at.
        self.offset = offset
        self.base_offset = offset

        self.fh.seek(0)
        sector = self.fh.read(512)
        bpb_size = len(c_fat.Bpb)
        self.bpb = c_fat.Bpb(sector[:bpb_size])
        bpb16 = c_fat.Bpb16(sector[bpb_size:])
        bpb32 = c_fat.Bpb32(sector[bpb_size:])

        validate_bpb(self.bpb)

        self.fat_size = self.bpb.BPB_FATSz16 or bpb32.BPB_FATSz32
        self.total_sectors = self.bpb.BPB_TotSec16 or self.bpb.BPB_TotSec32

        # Taken from FAT32 spec
        root_dir_sectors = ((self.bpb.BPB_RootEntCnt * 32) + (self.bpb.BPB_BytsPerSec - 1)) // self.bpb.BPB_BytsPerSec
        self.first_data_sector = self.bpb.BPB_RsvdSecCnt + (self.bpb.BPB_NumFATs * self.fat_size) + root_dir_sectors

        data_sec = self.total_sectors - self.first_data_sector
        count_of_clusters = data_sec // self.bpb.BPB_SecPerClus
        if count_of_clusters < 4085:
            self.type = Fattype.FAT12
            self.bpb_ext = bpb16
        elif count_of_clusters < 65525:
            self.type = Fattype.FAT16
            self.bpb_ext = bpb16
        else:
            self.type = Fattype.FAT32
            self.bpb_ext = bpb32

        self.sector_size = self.bpb.BPB_BytsPerSec
        self.cluster_size = self.bpb.BPB_BytsPerSec * self.bpb.BPB_SecPerClus

        # FAT starts after reserved sectors
        # Only parse the first FAT for now
        fat_stream = RangeStream(
            self.fh,
            self.bpb.BPB_RsvdSecCnt * self.sector_size,
            self.fat_size * self.sector_size,
        )
        self.fat = FAT(fat_stream, self.type)
        self.data_stream = RangeStream(
            self.fh, self.first_data_sector * self.sector_size, data_sec * self.sector_size
        )

        # The boot sector and the root directory each contain a volume label.  Keep
        # both claims (and their provenance) instead of silently treating either
        # one as the identity of the volume.
        self.boot_sector_offset = offset
        self.boot_volume_label = _decode_volume_label(self.bpb_ext.BS_VolLab, encoding)
        label_field = (c_fat.Bpb32 if self.type == Fattype.FAT32 else c_fat.Bpb16).fields["BS_VolLab"]
        self.boot_label_offset = offset + bpb_size + label_field.offset
        self.hidden_sectors = self.bpb.BPB_HiddSec
        self.hidden_offset = self.bpb.BPB_HiddSec * self.bpb.BPB_BytsPerSec
        self.partition_offset = offset
        self.partition_start = offset
        self.partition_hidden_offset = self.hidden_offset
        self.partition_sector = self.bpb.BPB_HiddSec
        self.partition_record = {
            "offset": offset,
            "hidden_sectors": self.bpb.BPB_HiddSec,
            "total_sectors": self.total_sectors,
            "bytes_per_sector": self.bpb.BPB_BytsPerSec,
            "sectors_per_cluster": self.bpb.BPB_SecPerClus,
            "fat_count": self.bpb.BPB_NumFATs,
            "root_entry_count": self.bpb.BPB_RootEntCnt,
            "media": self.bpb.BPB_Media,
            "fat_size": self.fat_size,
        }

        # volume serial number, hex encoded
        self.volume_id = f"{self.bpb_ext.BS_VolID:x}"

        self.root = RootDirectory(self)

        self._root_volume_label: str | None = None
        self._root_volume_labels: list[tuple[str, int]] | None = None
        self._root_volume_label_error: Exception | None = None
        self._root_volume_label_conflict = False

        # FAT32 can carry a backup boot sector.  It is not part of the root
        # directory testimony, but it is useful corroboration when the primary
        # boot sector was only partially captured.
        self.backup_boot_volume_label: str | None = None
        if self.type == Fattype.FAT32 and bpb32.BPB_BkBootSec:
            try:
                start = bpb32.BPB_BkBootSec * self.bpb.BPB_BytsPerSec
                self.fh.seek(start)
                backup = self.fh.read(512)
                if backup:
                    backup_bpb = c_fat.Bpb(backup[:bpb_size])
                    backup_bpb32 = c_fat.Bpb32(backup[bpb_size:])
                    if backup_bpb32.BS_BootSig == 0x29:
                        self.backup_boot_volume_label = _decode_volume_label(backup_bpb32.BS_VolLab, encoding)
            except Exception:
                self.backup_boot_volume_label = None

    @property
    def volume_label(self) -> str:
        """The best available volume label claim.

        This keeps the historical boot sector label as the primary value and
        falls back to the root directory when the boot field is empty.  Use
        :attr:`confirmed_volume_label` when a label should only be accepted if
        both sources agree, and :attr:`volume_label_sources` to retain both
        testimonies.
        """
        return self.boot_volume_label or self.root_volume_label or ""

    @property
    def volume_label_boot(self) -> str:
        """Volume label claim from the FAT boot sector."""
        return self.boot_volume_label

    @property
    def volume_label_from_boot_sector(self) -> str:
        """Volume label claim from the FAT boot sector."""
        return self.boot_volume_label

    @property
    def root_volume_label(self) -> str | None:
        """Volume label claim from a non-deleted root directory entry."""
        self._scan_root_volume_labels()
        return self._root_volume_label

    @property
    def volume_label_root(self) -> str | None:
        """Volume label claim from the root directory."""
        return self.root_volume_label

    @property
    def volume_label_from_root_directory(self) -> str | None:
        """Volume label claim from the root directory."""
        return self.root_volume_label

    @property
    def root_directory_volume_label(self) -> str | None:
        """Volume label claim from the root directory."""
        return self.root_volume_label

    @property
    def boot_sector_volume_label(self) -> str:
        """Volume label claim from the FAT boot sector."""
        return self.boot_volume_label

    @property
    def root_volume_labels(self) -> list[tuple[str, int]]:
        """All volume label entries found in the root directory, with offsets."""
        self._scan_root_volume_labels()
        return list(self._root_volume_labels or [])

    @property
    def root_volume_label_error(self) -> Exception | None:
        """The exception that interrupted the root directory scan, if any."""
        self._scan_root_volume_labels()
        return self._root_volume_label_error

    @property
    def root_volume_label_conflict(self) -> bool:
        """Whether the root directory contains more than one distinct volume label."""
        self._scan_root_volume_labels()
        return self._root_volume_label_conflict

    @property
    def volume_label_verified(self) -> bool:
        """Whether both sources independently agree on the volume label."""
        return self.volume_label_consistent

    @property
    def volume_label_mismatch(self) -> bool:
        """Whether the boot sector and root directory expose different labels."""
        boot = self.boot_volume_label
        root = self.root_volume_label
        return bool(boot and root and boot != root)

    @property
    def volume_label_source(self) -> str | None:
        """Human readable description of the sources supporting the label."""
        boot = self.boot_volume_label
        root = self.root_volume_label
        if self.root_volume_label_conflict or (boot and root and boot != root):
            return None
        if boot and root:
            return "boot_sector+root_directory"
        if boot:
            return "boot_sector"
        if root:
            return "root_directory"
        return None

    @property
    def volume_labels(self) -> dict[str, str | None]:
        """Alias for :attr:`volume_label_sources`."""
        return self.volume_label_sources

    @property
    def partition(self) -> dict[str, int]:
        """Alias for :attr:`partition_record`."""
        return self.partition_record

    @property
    def boot_volume_labels(self) -> list[tuple[str, int]]:
        """Boot sector label copies (primary boot sector and FAT32 backup)."""
        labels = [(self.boot_volume_label, self.boot_label_offset)]
        if self.backup_boot_volume_label is not None:
            backup_sector = self.bpb_ext.BPB_BkBootSec if self.type == Fattype.FAT32 else 0
            labels.append(
                (
                    self.backup_boot_volume_label,
                    self.boot_label_offset + backup_sector * self.sector_size,
                )
            )
        return labels

    @property
    def confirmed_volume_label(self) -> str | None:
        """The label, but only when both sources independently agree."""
        return self.volume_label if self.volume_label_consistent else None

    @property
    def volume_label_consistent(self) -> bool:
        """Whether both sources are readable and agree with each other."""
        return bool(self.boot_volume_label and self.root_volume_label == self.boot_volume_label)

    @property
    def volume_label_sources(self) -> dict[str, str | None]:
        """Volume label claims keyed by their source."""
        return {
            "boot_sector": self.boot_volume_label or None,
            "root_directory": self.root_volume_label,
        }

    @property
    def volume_label_claims(self) -> list[dict[str, str | int | None]]:
        """Structured volume label claims with their provenance."""
        root_scan_offset = self._root_directory_offset()
        claims: list[dict[str, str | int | None]] = [
            {
                "source": "boot_sector",
                "label": self.boot_volume_label or None,
                "offset": self.boot_label_offset,
            }
        ]
        for label, entry_offset in self.root_volume_labels:
            claims.append(
                {
                    "source": "root_directory",
                    "label": label,
                    "offset": root_scan_offset + entry_offset if root_scan_offset is not None else entry_offset,
                }
            )
        return claims

    @property
    def volume_label_report(self) -> dict[str, object]:
        """A reviewable report that keeps incomplete sources separate."""
        error = self.root_volume_label_error
        return {
            "claims": self.volume_label_claims,
            "sources": self.volume_label_sources,
            "consistent": self.volume_label_consistent,
            "confirmed_label": self.confirmed_volume_label,
            "root_directory_conflict": self.root_volume_label_conflict,
            "root_directory_error": repr(error) if error is not None else None,
            "partition": self.partition_record,
        }

    def _root_directory_offset(self) -> int | None:
        if self.type in (Fattype.FAT12, Fattype.FAT16):
            root_dir_sector = self.bpb.BPB_RsvdSecCnt + (self.fat_size * self.bpb.BPB_NumFATs)
            return self.offset + root_dir_sector * self.sector_size
        return None

    def _scan_root_volume_labels(self) -> None:
        if self._root_volume_labels is not None:
            return

        labels: list[tuple[str, int]] = []
        self._root_volume_label_error = None
        try:
            for entry in self.root.iterdir():
                if entry.is_volume_id():
                    # Volume labels live in the raw 11 byte name field; the
                    # regular short-name rendering inserts a dot between the
                    # 8.3 components and must not be used here.
                    label = _decode_volume_label(entry.dirent.DIR_Name, self.encoding)
                    if label:
                        labels.append((label, entry.offset))
        except Exception as exc:  # noqa: BLE001
            # A truncated or gapped offline image can end in the middle of the
            # root directory. Keep every complete volume-label entry we saw.
            self._root_volume_label_error = exc

        distinct = {label for label, _ in labels}
        self._root_volume_label_conflict = len(distinct) > 1
        self._root_volume_label = next(iter(distinct)) if len(distinct) == 1 else None
        self._root_volume_labels = labels

    def get(self, path: str, dirent: DirectoryEntry | RootDirectory | None = None) -> DirectoryEntry | RootDirectory:
        dirent = dirent if dirent else self.root

        # Programmatically we will often use the `/` separator, so replace it with the native path separator of FAT
        # `/` is an illegal character in FAT filenames, so it's safe to replace
        parts = path.replace("/", "\\").split("\\")
        for part in parts:
            if not part:
                continue

            if dirent is self.root and part in (".", ".."):
                continue

            part_upper = part.upper()
            for child in dirent.iterdir():
                if part_upper in (child.name.upper(), child.short_name.upper()):
                    dirent = child
                    break
            else:
                raise FileNotFoundError(f"File not found: {path}")

        return dirent


def validate_bpb(bpb: c_fat.Bpb | bytes) -> None:
    if isinstance(bpb, bytes):
        bpb = c_fat.Bpb(bpb[: len(c_fat.Bpb)])

    # Detect a valid x86 JMP opcode
    if not (bpb.BS_jmpBoot[0] == 0xEB and bpb.BS_jmpBoot[2] == 0x90) and bpb.BS_jmpBoot[0] != 0xE9:
        raise InvalidBPB(f"Invalid BS_jmpBoot: {bytes(bpb.BS_jmpBoot)!r}")

    if bpb.BPB_BytsPerSec not in [2**x for x in range(9, 13)]:
        raise InvalidBPB(f"Invalid BPB_BytsPerSec: 0x{bpb.BPB_BytsPerSec:x}")

    if bpb.BPB_SecPerClus not in [2**x for x in range(8)]:
        raise InvalidBPB(f"Invalid BPB_SecPerClus: 0x{bpb.BPB_SecPerClus:x}")

    if bpb.BPB_RsvdSecCnt == 0:
        raise InvalidBPB(f"Invalid BPB_RsvdSecCnt, must not be 0: 0x{bpb.BPB_RsvdSecCnt:x}")

    if bpb.BPB_Media not in VALID_BPB_MEDIA:
        raise InvalidBPB(f"Invalid BPB_Media: 0x{bpb.BPB_Media:x}")

    if bpb.BPB_NumFATs < 1:
        raise InvalidBPB(f"Invalid BPB_NumFATs, must be at least 1: 0x{bpb.BPB_NumFATs:x}")

    root_entry_count = bpb.BPB_RootEntCnt * 32
    root_entry_count %= bpb.BPB_BytsPerSec
    if bpb.BPB_RootEntCnt != 0 and root_entry_count != 0:
        raise InvalidBPB("Root entry count does not align with bytes per sector")

    if bpb.BPB_TotSec16 == 0 and bpb.BPB_TotSec32 == 0:
        raise InvalidBPB(f"Invalid BPB_TotSec16 and BPB_TotSec32: 0x{bpb.BPB_TotSec16:x}, 0x{bpb.BPB_TotSec32:x}")


class FAT:
    def __init__(self, fh: BinaryIO, fattype: Fattype):
        self.fh = fh

        if fattype == Fattype.FAT12:
            self.bits_per_entry = 12
        elif fattype == Fattype.FAT16:
            self.bits_per_entry = 16
        elif fattype == Fattype.FAT32:
            self.bits_per_entry = 32
        else:
            raise TypeError("Unsupported FAT type")

        self.entry_count = int(self.fh.size // (self.bits_per_entry / 8))

        self.get = lru_cache(4096)(self.get)

    def get(self, cluster: int) -> int | None:
        if cluster >= self.entry_count:
            raise ValueError(f"Cluster exceeds FAT entry count: {cluster} >= {self.entry_count}")

        if self.bits_per_entry == 12:
            offset_in_fat = cluster + (cluster // 2)
            self.fh.seek(offset_in_fat)
            value = struct.unpack("<H", self.fh.read(2))[0]

            return value >> 4 if cluster & 1 else value & 0x0FFF

        if self.bits_per_entry == 16:
            offset_in_fat = cluster * 2
            self.fh.seek(offset_in_fat)
            return struct.unpack("<H", self.fh.read(2))[0]

        if self.bits_per_entry == 32:
            offset_in_fat = cluster * 4
            self.fh.seek(offset_in_fat)
            return struct.unpack("<I", self.fh.read(4))[0] & 0x0FFFFFFF  # FAT32 clusters are 28 bits

        raise ValueError("Unsupported FAT type")

    def chain(self, cluster: int) -> Iterator[int]:
        bits = self.bits_per_entry
        while True:
            value = self.get(cluster)

            if DATA_CLUSTER_MIN <= value <= mask(DATA_CLUSTER_MAX, bits):
                yield cluster

            # FAT12 special EOC
            if self.bits_per_entry == 12 and value == FAT12_EOC:
                yield cluster
                break

            if mask(END_OF_CLUSTER_MIN, bits) <= value <= mask(END_OF_CLUSTER_MAX, bits):
                yield cluster
                break

            if value == mask(BAD_CLUSTER, bits):
                raise BadClusterError(cluster)

            if value == FREE_CLUSTER:
                raise FreeClusterError(cluster)

            cluster = value

    def runlist(self, cluster: int) -> Iterator[tuple[int, int]]:
        """Create a runlist from a cluster chain.

        First two clusters are reserved, so substract those.
        Also combine consecutive clusters for a more efficient runlist.
        """
        chain = self.chain(cluster)

        run_start = next(chain) - 2
        run_size = 1

        for cl in chain:
            if cl == run_start + run_size:
                run_size += 1
            else:
                yield (run_start, run_size)
                run_start = cl - 2
                run_size = 1
        else:
            yield (run_start, run_size)


class DirectoryEntry:
    def __init__(self, fs: FATFS, fh: BinaryIO, parent: DirectoryEntry | RootDirectory | None = None):
        self.fs = fs
        self.parent = parent

        self.dirent = None
        self.ldirents = []

        self.name = None
        self.short_name = None

        self.offset = fh.tell()
        buf = fh.read(32)
        dirent = c_fat.Dirent(buf)

        if dirent.DIR_Name[0] == 0xE5:
            raise EmptyDirectoryError("Dirent is an empty entry")

        if dirent.DIR_Name[0] == 0x0:
            raise LastEmptyDirectoryError("Dirent is the last empty entry")

        if dirent.DIR_Attr & c_fat.ATTR_LONG_NAME_MASK == c_fat.ATTR_LONG_NAME:
            ldirent = c_fat.Ldirent(buf)
            found_last = False
            while ldirent.LDIR_Attr == c_fat.ATTR_LONG_NAME:
                self.ldirents.append(ldirent)
                if ldirent.LDIR_Ord & c_fat.LAST_LONG_ENTRY:
                    if found_last:
                        raise InvalidDirectoryError("Dirent contains multiple last-long entries")
                    found_last = True

                buf = fh.read(32)
                ldirent = c_fat.Ldirent(buf)

            self.dirent = c_fat.Dirent(buf)

            self.ldirents.sort(key=lambda e: e.LDIR_Ord & 0x3F)
            name_map = (e.LDIR_Name1 + e.LDIR_Name2 + e.LDIR_Name3 for e in self.ldirents)
            name_reduce = bytes(reduce(lambda a, b: a + b, name_map))
            self.name = c_fat.wchar[None](name_reduce + b"\x00\x00")
        else:
            self.dirent = dirent

        dir_name = bytearray(self.dirent.DIR_Name)
        if dir_name[0] == 0x05:
            dir_name[0] = 0xE5

        base = dir_name[:8].decode(self.fs.encoding).rstrip("\x00").rstrip()
        ext = dir_name[8:].decode(self.fs.encoding).rstrip("\x00").rstrip()

        self.short_name = f"{base}.{ext}" if ext else base
        if not self.name:
            self.name = self.short_name

        self._runlist = None
        self._entries = None

    def __repr__(self) -> str:
        return f"<DirectoryEntry name={self.name}>"

    @property
    def path(self) -> str:
        return "\\".join([self.parent.path if self.parent else "", self.name]).lstrip("\\")

    @property
    def size(self) -> size:
        if self.is_directory():
            return sum(map(itemgetter(1), self.dataruns())) * self.fs.cluster_size
        return self.dirent.DIR_FileSize

    @property
    def cluster(self) -> int:
        return (self.dirent.DIR_FstClusHI << 16) | self.dirent.DIR_FstClusLO

    @property
    def ctime(self) -> datetime.datetime:
        if self.dirent.DIR_CrtDate and self.dirent.DIR_CrtTime:
            return dostimestamp(
                (self.dirent.DIR_CrtDate << 16) | self.dirent.DIR_CrtTime,
                self.dirent.DIR_CrtTimeTenth,
            )
        return datetime.datetime(1980, 1, 1)  # noqa: DTZ001

    @property
    def atime(self) -> datetime.datetime:
        if self.dirent.DIR_LstAccDate:
            return dostimestamp(self.dirent.DIR_LstAccDate << 16)
        return datetime.datetime(1980, 1, 1)  # noqa: DTZ001

    @property
    def mtime(self) -> datetime.datetime:
        return dostimestamp((self.dirent.DIR_WrtDate << 16) | self.dirent.DIR_WrtTime)

    def is_readonly(self) -> bool:
        return bool(self.dirent.DIR_Attr & c_fat.ATTR_READ_ONLY)

    def is_hidden(self) -> bool:
        return bool(self.dirent.DIR_Attr & c_fat.ATTR_HIDDEN)

    def is_system(self) -> bool:
        return bool(self.dirent.DIR_Attr & c_fat.ATTR_SYSTEM)

    def is_volume_id(self) -> bool:
        return bool(self.dirent.DIR_Attr & c_fat.ATTR_VOLUME_ID)

    def is_directory(self) -> bool:
        return bool(self.dirent.DIR_Attr & c_fat.ATTR_DIRECTORY)

    def is_archive(self) -> bool:
        return bool(self.dirent.DIR_Attr & c_fat.ATTR_ARCHIVE)

    def iterdir(self) -> Iterator[DirectoryEntry]:
        if not self.is_directory():
            raise NotADirectoryError(self.name)

        if not self._entries:
            entries = []
            for entry in _iter_dirent(self.fs, self.open(), self):
                yield entry
                entries.append(entry)

            self._entries = entries
        else:
            yield from self._entries

    def dataruns(self) -> list[tuple[int, int]]:
        if self._runlist is None:
            self._runlist = [] if self.cluster == FREE_CLUSTER else list(self.fs.fat.runlist(self.cluster))
        return self._runlist

    def open(self) -> RunlistStream:
        return RunlistStream(self.fs.data_stream, self.dataruns(), self.size, self.fs.cluster_size)


class RootDirectory(DirectoryEntry):
    def __init__(self, fs: FATFS):
        self.fs = fs
        self.name = "\\"
        self.short_name = self.name

        self._runlist = None
        self._entries = None

    @property
    def path(self) -> str:
        return ""

    @property
    def size(self) -> int:
        if self.fs.type in (Fattype.FAT12, Fattype.FAT16):
            return self.fs.bpb.BPB_RootEntCnt * 32
        return sum(map(itemgetter(1), self.dataruns())) * self.fs.cluster_size

    @property
    def cluster(self) -> int | None:
        if self.fs.type == Fattype.FAT32:
            return self.fs.bpb_ext.BPB_RootClus
        return None

    @property
    def ctime(self) -> datetime.datetime:
        return datetime.datetime(1980, 1, 1)  # noqa: DTZ001

    @property
    def atime(self) -> datetime.datetime:
        return datetime.datetime(1980, 1, 1)  # noqa: DTZ001

    @property
    def mtime(self) -> datetime.datetime:
        return datetime.datetime(1980, 1, 1)  # noqa: DTZ001

    def is_readonly(self) -> bool:
        return False

    def is_hidden(self) -> bool:
        return False

    def is_system(self) -> bool:
        return False

    def is_volume_id(self) -> bool:
        return False

    def is_directory(self) -> bool:
        return True

    def is_archive(self) -> bool:
        return False

    def iterdir(self) -> Iterator[DirectoryEntry]:
        if not self._entries:
            entries = []
            for entry in _iter_dirent(self.fs, self.open(), self):
                yield entry
                entries.append(entry)

            self._entries = entries
        else:
            yield from self._entries

    def dataruns(self) -> list[tuple[int, int]]:
        if self._runlist is None:
            self._runlist = [] if self.cluster == FREE_CLUSTER else list(self.fs.fat.runlist(self.cluster))
        return self._runlist

    def open(self) -> RangeStream | RunlistStream:
        if self.fs.type in (Fattype.FAT12, Fattype.FAT16):
            root_dir_sector = self.fs.bpb.BPB_RsvdSecCnt + (self.fs.fat_size * self.fs.bpb.BPB_NumFATs)
            offset = root_dir_sector * self.fs.sector_size
            return RangeStream(self.fs.fh, offset, self.size)
        return RunlistStream(self.fs.data_stream, self.dataruns(), self.size, self.fs.cluster_size)


def mask(v: int, bits: int) -> int:
    return v & ((1 << bits) - 1)


def _decode_volume_label(raw: bytes, encoding: str) -> str:
    """Decode an 11 byte FAT volume label field.

    Empty fields are padded with either spaces or NUL bytes.  Invalid bytes are
    replaced instead of aborting a forensic parser over a damaged image.
    """
    return bytes(raw).split(b"\x00", 1)[0].strip(b" ").decode(encoding, errors="replace")


def _iter_dirent(
    fs: FATFS, fh: BinaryIO, parent: DirectoryEntry | RootDirectory | None = None
) -> Iterator[DirectoryEntry]:
    while True:
        try:
            yield DirectoryEntry(fs, fh, parent)
        except EmptyDirectoryError:  # noqa: PERF203
            continue
        except LastEmptyDirectoryError:
            break
        except EOFError:
            break
