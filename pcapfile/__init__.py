
class Error(Exception):
    pass


class InvalidEncoding(Error):
    pass


class UnknownMagicNumber(Error):
    pass


class InvalidHeader(Error):
    pass


class SourceChangedError(Error, ValueError):
    """The source capture no longer matches the file an index was built from."""

    def __init__(self, message, expected_size=None, actual_size=None,
                 expected_sha256=None, actual_sha256=None):
        super(SourceChangedError, self).__init__(message)
        self.expected_size = expected_size
        self.actual_size = actual_size
        self.expected_sha256 = expected_sha256
        self.actual_sha256 = actual_sha256
        self.expected = (expected_size, expected_sha256)
        self.actual = (actual_size, actual_sha256)


class EvidenceMismatchError(Error, ValueError):
    """The record read back at the indexed offset does not match its index."""

    pass


# Readable aliases: callers commonly name these after the condition they
# encounter rather than after the exception style used internally.
SourceChanged = SourceChangedError
SourceMismatchError = SourceChangedError
StaleIndexError = SourceChangedError
StaleSourceError = SourceChangedError
EvidenceMismatch = EvidenceMismatchError


# The index is a read-only companion to the existing loaders; importing these
# names does not alter savefile parsing behaviour.
from pcapfile.index import (  # noqa: E402
    PacketIndex, PcapIndex, PcapFileIndex, build_index, index_savefile,
    load_index, pcap_index, pcapfile_index, create_index, index_pcap,
    scan_index, IndexEntry, IndexHeader, RecordHeader, ReopenedRecord,
    Status, Reason, STATUS_OK, STATUS_FILTERED, STATUS_UNKNOWN_LINKTYPE,
    STATUS_TRUNCATED)
