from __future__ import annotations

import logging
import os
import struct
from collections import OrderedDict
from itertools import groupby
from operator import itemgetter
from typing import BinaryIO

from dissect.util.stream import RangeStream, RunlistStream

from dissect.fat.c_exfat import (
    BITMAP_ENTRY,
    DIR_ENTRY_SIZE,
    EOC,
    FAT_ENTRY_SIZE,
    FILE_ENTRY,
    NO_VOLUME_LABEL_ENTRY,
    UPCASE_TABLE_ENTRY,
    VOLUME_LABEL_ENTRY,
    c_exfat,
)
from dissect.fat.coordinates import resolve_volume_length, resolve_volume_start
from dissect.fat.exceptions import InvalidHeaderMagic

__all__ = ["ExFAT"]

log = logging.getLogger(__name__)
log.setLevel(os.getenv("DISSECT_LOG_EXFAT", "CRITICAL"))


class ExFAT:
    def __init__(
        self,
        fh: BinaryIO,
        offset: int | None = None,
        *,
        sector_offset: int | None = None,
        image_offset: int = 0,
        image_sector: int | None = None,
        partition_offset: int | None = None,
        partition_sector: int | None = None,
        logical_sector_size: int = 512,
        partition_length: int | None = None,
        sector_count: int | None = None,
    ):
        self.image = fh

        (
            self.offset,
            self.image_offset,
            self.partition_offset,
            self.sector_offset,
            self.partition_sector,
        ) = resolve_volume_start(
            offset,
            sector_offset,
            image_offset=image_offset,
            image_sector=image_sector,
            partition_offset=partition_offset,
            partition_sector=partition_sector,
            logical_sector_size=logical_sector_size,
        )
        self.logical_sector_size = logical_sector_size
        self.partition_length = resolve_volume_length(partition_length, sector_count, logical_sector_size)

        self.volume = RangeStream(fh, self.offset, self.partition_length)
        self.filesystem = self.volume
        self.volume.seek(0)

        self.vbr = c_exfat.EXFAT_HEADER(self.volume.read(512))
        self.fs_name = self.vbr.fs_name
        if self.fs_name != b"EXFAT   ":
            raise InvalidHeaderMagic("Invalid exFAT header magic")

        # These get stored as exponents
        self.sector_size = 2**self.vbr.bytes_per_sector_exp
        self.cluster_size = self.sector_size * (2**self.vbr.sectors_per_cluster_exp)

        if self.volume.size is None:
            self.volume.size = self.vbr.volume_sector_count * self.sector_size

        self.fat_sector = self.vbr.fat_sector  # Almost always sector 128 (absolute)
        self.fat_sector_count = self.vbr.fat_sector_count
        self.fat_size = self.fat_sector_count * self.sector_size
        self.fat = RangeStream(self.volume, (self.fat_sector * self.sector_size), self.fat_size)

        self.fat_offset = self.sector_to_offset(self.fat_sector)

        self.cluster_heap_sector = self.vbr.cluster_heap_sector
        self.cluster_count = self.vbr.cluster_heap_count
        self.root_dir_cluster = self.vbr.root_dir_cluster
        self.root_dir_sector = self.cluster_to_sector(self.root_dir_cluster)
        self.cluster_heap_offset = self.sector_to_offset(self.cluster_heap_sector)
        self.root_dir_offset = self.sector_to_offset(self.root_dir_sector)
        self.root_directory = RootDirectory(self.volume, self.root_dir_cluster, self)
        self.files = self.root_directory.dict  # maybe linked list to be able to traverse sub directories easier?

        self.alloc_bitmap = self.root_directory.bitmap_entry
        self.upcase_table = self.root_directory.upcase_entry
        self.volume_label = self.root_directory.volume_entry.volume_label.strip("\x00")

    @property
    def volume_offset(self) -> int:
        """Physical byte offset of the volume start in the original image."""
        return self.partition_offset

    def cluster_to_sector(self, cluster: int) -> int | None:
        """Returns the clusters' corresponding sector address.

        Args:
            cluster (int): cluster address

        Returns:
            int: corresponding sector address if available
        """
        sector = ((cluster - 2) * (2**self.vbr.sectors_per_cluster_exp)) + self.cluster_heap_sector
        return sector if sector > 0 else None

    def sector_to_offset(self, sector: int) -> int:
        """Convert a volume-relative sector to a physical byte offset in the original image."""
        return self.partition_offset + sector * self.sector_size

    def cluster_to_offset(self, cluster: int) -> int | None:
        """Convert a cluster to a physical byte offset in the original image."""
        sector = self.cluster_to_sector(cluster)
        return self.sector_to_offset(sector) if sector is not None else None

    def sector_to_cluster(self, sector: int) -> int | None:
        """Returns the sectors' corresponding cluster address.

        Args:
            sector (int): sector address

        Returns:
            int: corresponding cluster address if available
        """
        cluster = ((sector - self.cluster_to_sector(2)) // self.sector_size) + 2
        return cluster if cluster >= 2 else None

    def runlist(
        self, starting_cluster: int, not_fragmented: bool = True, size: int | None = None
    ) -> list[tuple[int, int]]:
        """Creates a RunlistStream compatible runlist from exFAT FAT structures, in sectors.

        Args:
            starting_cluster (int): First cluster of file, folder or location in question

        Returns:
            runlist: [(sector_offset, run_length_in_sectors)]
        """
        # If file is not fragmented clusters will not be present in the FAT
        cluster_chain = [starting_cluster] if not_fragmented else self.get_cluster_chain(starting_cluster)
        runlist = []
        sectors_per_cluster = 2**self.vbr.sectors_per_cluster_exp

        # TODO Graceful way to construct a runlist of non-fragmented streams spanning multiple sectors
        if size:
            run = -(-size // self.cluster_size) * sectors_per_cluster
            runlist.append((self.cluster_to_sector(cluster_chain[0]), run))
        else:
            # This is a somewhat convoluted, but short way to group successive
            # clusters together.
            # As the cluster numbers in the cluster_chain are strictly
            # incrementing, a successive range of clusters will have the same
            # delta with respect to their position in the cluster_chain, which
            # is different from any other successive range, which is what is
            # used in the groupby().
            # Example: [(3, 1), (4, 1), (6, 1)] becomes [(3, 2), (6, 1)]
            for _, cluster_group in groupby(enumerate(cluster_chain), lambda i: i[0] - i[1]):
                run = list(map(itemgetter(1), cluster_group))
                start_cluster = run[0]
                run_len = len(run) * sectors_per_cluster
                runlist.append((self.cluster_to_sector(start_cluster), run_len))

        return runlist

    def get_cluster_chain(self, starting_cluster: int) -> list[int]:
        """Reads the on disk FAT to construct the cluster chain.

        Args:
            starting_cluster (int): cluster to look-up the chain from

        Returns:
            list: Chain of clusters. Including starting_cluster
        """
        next_ = 0x00000000
        chain = []

        if starting_cluster < 2:
            return chain

        while next_ != EOC:
            self.fat.seek(starting_cluster * FAT_ENTRY_SIZE)
            next_ = struct.unpack("<L", self.fat.read(FAT_ENTRY_SIZE))[0]
            chain.append(starting_cluster)
            starting_cluster = next_

        return chain

    def file_runlist(self, file: c_exfat.FILE) -> list[tuple[int, int]]:
        """Create a volume-relative sector runlist for a parsed file or directory entry."""
        stream = file.stream
        if not stream.data_length:
            return []
        if stream.flags.not_fragmented:
            return self.runlist(stream.location, not_fragmented=True, size=stream.data_length)
        return self.runlist(stream.location, not_fragmented=False)

    def file_physical_extents(self, file: c_exfat.FILE) -> list[tuple[int, int]]:
        """File data extents as physical ``(byte_offset, length)`` tuples in the original image."""
        if not file.stream.data_length:
            return []

        extents = []
        remaining = file.stream.data_length

        for sector, sector_count in self.file_runlist(file):
            offset = self.sector_to_offset(sector)
            length = sector_count * self.sector_size
            length = min(length, remaining)
            remaining -= length
            if length <= 0:
                break

            extents.append((offset, length))

        return extents

    def file_physical_offset(self, file: c_exfat.FILE) -> int | None:
        """Physical byte offset of the first file data extent in the original image."""
        extents = self.file_physical_extents(file)
        return extents[0][0] if extents else None

    @staticmethod
    def _utc_timezone(timezone: int) -> dict[str, str | int]:
        """Converts a Microsoft exFAT timezone byte to its UTC timezone equivalent.

        Args:
            timezone (int): exFAT timezone byte

        Returns:
            dict: UTC name (str), UTC offset in minutes (int)
        """
        #    utc_bool -64 32 16 : 8 4 2 1
        #              ^ sign
        TIMEZONE_MINUTE_INCREMENT = 15
        utc_enabled = timezone >> 7
        signed = (timezone >> 6) & 0x11  # Check if the second bit is set

        if utc_enabled:
            if signed:
                utc_minute_offset = ((timezone & 0x3F) - 64) * TIMEZONE_MINUTE_INCREMENT
            else:
                utc_minute_offset = (timezone & 0x7F) * TIMEZONE_MINUTE_INCREMENT

            hours, minutes = divmod(utc_minute_offset, 60)
            utc_name = f"UTC{hours:+03}:{minutes:02}"

            return {"name": utc_name, "offset": utc_minute_offset}

        return {"name": "localtime", "offset": 0}


class RootDirectory:
    def __init__(self, fh: BinaryIO, location: int, exfat: ExFAT):
        self.exfat = exfat
        self.location = location
        self.size = 0
        self.root_dir = None
        self.volume_entry = None
        self.upcase_entry = None
        self.bitmap_entry = None
        self.dict = OrderedDict()
        self._parse_root_dir(fh)

    def _parse_root_dir(self, fh: BinaryIO) -> None:
        """Parses the passed fh to construct the Root directory object."""
        # Root dir is always present in FAT so we pass False to traverse the FAT table
        # thus root dir is per definition fragmented
        runlist = self.exfat.runlist(self.location, False)
        size = 0  # in bytes

        # Calculate size of rootdir from runlist since rootdir has no size attribute
        for run in runlist:
            size += run[1] * self.exfat.sector_size

        self.size = size
        self.root_dir = RunlistStream(fh, runlist, self.size, self.exfat.sector_size)
        self.dict = self._create_root_dir(self.root_dir)

    def _parse_subdir(self, entry: c_exfat.FILE) -> OrderedDict:
        """Parses the given sub directory file directory entry for containing files.

        Args:
            entry (FILE): Directory FILE entry

        Returns:
            OrderedDict: Containing files in sub directory
        """
        folder_location = entry.stream.location
        folder_size = entry.stream.data_length  # in bytes
        folder_runlist = self.exfat.runlist(folder_location, not_fragmented=entry.stream.flags.not_fragmented)

        fh = RunlistStream(self.exfat.volume, folder_runlist, folder_size, self.exfat.sector_size)
        return self._parse_file_entries(fh)

    @staticmethod
    def _construct_filename(fn_entries: list[c_exfat.FILENAME_DIRECTORY_ENTRY], is_dir: bool = False) -> str:
        """Assembles the filename from given file name directory entries.

        Args:
            fn_entries (list): A list of exFAT file name directory entries

        Returns:
            str: Name of file or folder stripped from trailing null values
        """
        filename = []
        if len(fn_entries) == 1:
            filename = fn_entries[0].filename.strip("\x00")
        else:
            for fn_entry in fn_entries:
                filename.append(fn_entry.filename)

            filename = "".join(filename).strip("\x00")

        return filename if not is_dir else filename + "/"

    def _parse_file_entries(self, fh: BinaryIO) -> OrderedDict:
        """Finds and parses file entries in a given file handle (file like object).

        Args:
            fh (Stream object): Any stream object

        Returns:
            OrderedDict: Found and parsed file directory entries
        """
        entries = OrderedDict()

        while fh.tell() < fh.size:
            entry = c_exfat.FILE_DIRECTORY_ENTRY(fh.read(DIR_ENTRY_SIZE))

            if entry.entry_type == FILE_ENTRY:  # Or entry.entry_type == 0x05:
                # Entry is a file so we reuse it
                metadata = entry

                # -1 because the metadata entry includes the stream dir entry in its count
                fnentry_count = metadata.subentry_count - 1

                stream = c_exfat.STREAM_DIRECTORY_ENTRY(fh.read(DIR_ENTRY_SIZE))
                fn_entries = [c_exfat.FILENAME_DIRECTORY_ENTRY(fh.read(DIR_ENTRY_SIZE)) for _ in range(fnentry_count)]

                file_ = c_exfat.FILE(metadata=metadata, stream=stream, fn_entries=fn_entries)
                if file_.metadata.attributes.directory:
                    # A directory will have its own file entry as its first element and an ordered dict
                    # of file entry contained in it which can be accessed by their corresponding keys
                    filename = self._construct_filename(file_.fn_entries)
                    entries[filename] = (file_, self._parse_subdir(file_))
                else:
                    filename = self._construct_filename(file_.fn_entries)
                    entries[filename] = (file_, None)
            elif entry.entry_type == 0x00:
                # We could break early on entry_type==0x00 (end-of-directory)
                # since all following entries are expected to be 0x00 as well.
                pass
            else:
                self._non_file_entries(entry)

        return entries

    def _non_file_entries(self, entry: c_exfat.FILE_DIRECTORY_ENTRY) -> None:
        if entry.entry_type == VOLUME_LABEL_ENTRY or entry.entry_type == NO_VOLUME_LABEL_ENTRY:
            self.volume_entry = c_exfat.VOLUME_DIRECTORY_ENTRY(entry.dumps())
        elif entry.entry_type == BITMAP_ENTRY:
            self.bitmap_entry = c_exfat.BITMAP_DIRECTORY_ENTRY(entry.dumps())
        elif entry.entry_type == UPCASE_TABLE_ENTRY:
            self.upcase_entry = c_exfat.UPCASE_DIRECTORY_ENTRY(entry.dumps())

    def _create_root_dir(self, root_dir: BinaryIO) -> OrderedDict:
        """Since exFAT does not have a dedicated root directory entry
        one has to be constructed form available parameters during filesystem parsing.

        This is ballpark so no real forensic conclusions should be based on the information of the root entry
        """
        metadata = c_exfat.FILE_DIRECTORY_ENTRY(
            entry_type=0x85, subentry_count=2, attributes=c_exfat.ATTRIBUTES(directory=0b1)
        )

        stream = c_exfat.STREAM_DIRECTORY_ENTRY(
            entry_type=0xC0,
            flags=c_exfat.FILE_FLAGS(allocation_possible=0b0, not_fragmented=0b0),
            filename_length=1,
            location=self.location,
            data_length=self.size,
        )

        fn_entries = [
            c_exfat.FILENAME_DIRECTORY_ENTRY(
                entry_type=0xC1, flags=0x00, filename="/\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            )
        ]

        root_entry = OrderedDict()
        root_entry["/"] = (
            c_exfat.FILE(metadata=metadata, stream=stream, fn_entries=fn_entries),
            self._parse_file_entries(root_dir),
        )

        return root_entry
