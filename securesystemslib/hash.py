"""
<Program Name>
  hash.py

<Author>
  Vladimir Diaz <vladimir.v.diaz@gmail.com>

<Started>
  February 28, 2012.  Based on a previous version of this module.

<Copyright>
  See LICENSE for licensing information.

<Purpose>
  Support secure hashing and message digests. Any hash-related routines that
  securesystemslib requires should be located in this module.  Simplifying the
  creation of digest objects, and providing a central location for hash
  routines are the main goals of this module.  Support routines implemented
  include functions to create digest objects given a filename or file object.
  Only the standard hashlib library is currently supported, but
  pyca/cryptography support will be added in the future.
"""

import hashlib
from dataclasses import dataclass
from enum import Enum

from securesystemslib import exceptions
from securesystemslib.storage import FilesystemBackend

DEFAULT_CHUNK_SIZE = 4096
DEFAULT_HASH_ALGORITHM = "sha256"
DEFAULT_HASH_LIBRARY = "hashlib"
SUPPORTED_LIBRARIES = ["hashlib"]


class HashStatus(Enum):
    """Outcome of an explicit file/stream hash verification.

    STABLE:
      The hashed byte range could be shown not to have changed while it was
      read (the observed size before and after reading matches the number of
      hashed bytes). The digest may be registered as a confirmed artifact.

    UNSTABLE:
      The source was modified, or could not be proven stable, while it was
      read. The digest only describes the bytes that were actually read and
      must not be treated as a confirmed artifact.

    FAILED:
      The source could not be read or its size could not be determined. No
      digest is produced.
    """

    STABLE = "stable"
    UNSTABLE = "unstable"
    FAILED = "failed"


@dataclass
class VerifiedHash:
    """Result of an explicit hash verification.

    The result never raises for an unstable or unreadable source: callers
    inspect 'status' (or 'is_stable()') instead of catching exceptions. The
    'algorithm' and the actual hashed byte range ('start', 'end') are always
    recorded so that a non-stable digest remains attributable to the exact
    bytes it was computed over.

    Attributes:
      status: One of HashStatus.STABLE, HashStatus.UNSTABLE or
        HashStatus.FAILED.
      algorithm: The hash algorithm that was requested (e.g. 'sha256').
      start: Offset of the first hashed byte.
      end: Offset one past the last hashed byte, i.e. the number of bytes
        that were hashed when 'start' is 0.
      digest: Hex digest of the hashed bytes, or None when the read failed.
    """

    status: HashStatus
    algorithm: str
    start: int = 0
    end: int = 0
    digest: str | None = None

    def is_stable(self):
        """Return True only if the digest covers a proven-stable byte range."""
        return self.status is HashStatus.STABLE

    def hexdigest(self):
        """Return the hex digest.

        Raises:
          securesystemslib.exceptions.Error, if no digest was produced
          (HashStatus.FAILED) or the source could not be proven stable
          (HashStatus.UNSTABLE): such a digest must not be registered as a
          confirmed artifact.
        """
        if self.status is HashStatus.FAILED:
            raise exceptions.Error("No digest available: reading the source failed")
        if self.status is HashStatus.UNSTABLE:
            raise exceptions.Error(
                "Digest covers an unstable byte range and is not confirmed"
            )
        return self.digest


# If `pyca_crypto` is installed, add it to supported libraries
try:
    import binascii

    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives import hashes as _pyca_hashes

    # Dictionary of `pyca/cryptography` supported hash algorithms.
    PYCA_DIGEST_OBJECTS_CACHE = {
        "sha224": _pyca_hashes.SHA224,
        "sha256": _pyca_hashes.SHA256,
        "sha384": _pyca_hashes.SHA384,
        "sha512": _pyca_hashes.SHA512,
    }

    SUPPORTED_LIBRARIES.append("pyca_crypto")

    class PycaDiggestWrapper:
        """
        <Purpose>
          A wrapper around `cryptography.hazmat.primitives.hashes.Hash` which adds
          additional methods to meet expected interface for digest objects:

            digest_object.digest_size
            digest_object.hexdigest()
            digest_object.update('data')
            digest_object.digest()

        <Properties>
          algorithm:
            Specific for `cryptography.hazmat.primitives.hashes.Hash` object.

          digest_size:
            Returns original's object digest size.

        <Methods>
          digest(self) -> bytes:
            Calls original's object `finalize` method and returns digest as bytes.
            NOTE: `cryptography.hazmat.primitives.hashes.Hash` allows calling
            `finalize` method just once on the same instance, so everytime `digest`
            methods is called, we replace internal object (`_digest_obj`).

          hexdigest(self) -> str:
            Returns a string hex representation of digest.

          update(self, data) -> None:
            Updates digest object data by calling the original's object `update`
            method.
        """

        def __init__(self, digest_obj):
            self._digest_obj = digest_obj

        @property
        def algorithm(self):
            return self._digest_obj.algorithm

        @property
        def digest_size(self):
            return self._digest_obj.algorithm.digest_size

        def digest(self):
            digest_obj_copy = self._digest_obj.copy()
            digest = self._digest_obj.finalize()
            self._digest_obj = digest_obj_copy
            return digest

        def hexdigest(self):
            return binascii.hexlify(self.digest()).decode("utf-8")

        def update(self, data):
            self._digest_obj.update(data)

except ImportError:  # pragma: no cover
    pass


def digest(algorithm=DEFAULT_HASH_ALGORITHM, hash_library=DEFAULT_HASH_LIBRARY):
    """
    <Purpose>
      Provide the caller with the ability to create digest objects without having
      to worry about crypto library availability or which library to use.  The
      caller also has the option of specifying which hash algorithm and/or
      library to use.

      # Creation of a digest object using defaults or by specifying hash
      # algorithm and library.
      digest_object = securesystemslib.hash.digest()
      digest_object = securesystemslib.hash.digest('sha384')
      digest_object = securesystemslib.hash.digest('sha256', 'hashlib')

      # The expected interface for digest objects.
      digest_object.digest_size
      digest_object.hexdigest()
      digest_object.update('data')
      digest_object.digest()

      # Added hash routines by this module.
      digest_object = securesystemslib.hash.digest_fileobject(file_object)
      digest_object = securesystemslib.hash.digest_filename(filename)

    <Arguments>
      algorithm:
        The hash algorithm (e.g., 'sha256', 'sha512').

      hash_library:
        The crypto library to use for the given hash algorithm (e.g., 'hashlib').

    <Exceptions>
      securesystemslib.exceptions.UnsupportedAlgorithmError, if an unsupported
      hashing algorithm is specified, or digest could not be generated with given
      the algorithm.

      securesystemslib.exceptions.UnsupportedLibraryError, if an unsupported
      library was requested via 'hash_library'.

    <Side Effects>
      None.

    <Returns>
      Digest object

      e.g.
        hashlib.new(algorithm) or
        PycaDiggestWrapper object
    """

    # Was a hashlib digest object requested and is it supported?
    # If so, return the digest object.
    if hash_library == "hashlib" and hash_library in SUPPORTED_LIBRARIES:
        try:
            if algorithm == "blake2b-256":
                return hashlib.new("blake2b", digest_size=32)
            else:
                return hashlib.new(algorithm)

        except (ValueError, TypeError):
            # ValueError: the algorithm value was unknown
            # TypeError: unexpected argument digest_size (on old python)
            raise exceptions.UnsupportedAlgorithmError(algorithm)

    # Was a pyca_crypto digest object requested and is it supported?
    elif hash_library == "pyca_crypto" and hash_library in SUPPORTED_LIBRARIES:
        try:
            hash_algorithm = PYCA_DIGEST_OBJECTS_CACHE[algorithm]()
            return PycaDiggestWrapper(
                _pyca_hashes.Hash(hash_algorithm, default_backend())
            )

        except KeyError:
            raise exceptions.UnsupportedAlgorithmError(algorithm)

    # The requested hash library is not supported.
    else:
        raise exceptions.UnsupportedLibraryError(
            "Unsupported"
            " library requested.  Supported hash"
            " libraries: " + repr(SUPPORTED_LIBRARIES)
        )


def digest_fileobject(
    file_object,
    algorithm=DEFAULT_HASH_ALGORITHM,
    hash_library=DEFAULT_HASH_LIBRARY,
    normalize_line_endings=False,
):
    """
    <Purpose>
      Generate a digest object given a file object.  The new digest object
      is updated with the contents of 'file_object' prior to returning the
      object to the caller.

    <Arguments>
      file_object:
        File object whose contents will be used as the data
        to update the hash of a digest object to be returned.

      algorithm:
        The hash algorithm (e.g., 'sha256', 'sha512').

      hash_library:
        The library providing the hash algorithms (e.g., 'hashlib').

      normalize_line_endings: (default False)
        Whether or not to normalize line endings for cross-platform support.
        Note that this results in ambiguous hashes (e.g. 'abc\n' and 'abc\r\n'
        will produce the same hash), so be careful to only apply this to text
        files (not binary), when that equivalence is desirable and cannot result
        in easily-maliciously-corrupted files producing the same hash as a valid
        file.

    <Exceptions>
      securesystemslib.exceptions.FormatError, if the arguments are
      improperly formatted.

      securesystemslib.exceptions.UnsupportedAlgorithmError, if an unsupported
      hashing algorithm was specified via 'algorithm'.

      securesystemslib.exceptions.UnsupportedLibraryError, if an unsupported
      crypto library was specified via 'hash_library'.

    <Side Effects>
      None.

    <Returns>
      Digest object

      e.g.
        hashlib.new(algorithm) or
        PycaDiggestWrapper object
    """
    # Digest object returned whose hash will be updated using 'file_object'.
    # digest() raises:
    # securesystemslib.exceptions.UnsupportedAlgorithmError
    # securesystemslib.exceptions.UnsupportedLibraryError
    digest_object = digest(algorithm, hash_library)

    # Defensively seek to beginning, as there's no case where we don't
    # intend to start from the beginning of the file.
    file_object.seek(0)

    # Read the contents of the file object in at most 4096-byte chunks.
    # Update the hash with the data read from each chunk and return after
    # the entire file is processed.
    while True:
        data = file_object.read(DEFAULT_CHUNK_SIZE)
        if not data:
            break

        if normalize_line_endings:
            while data[-1:] == b"\r":
                c = file_object.read(1)
                if not c:
                    break

                data += c

            data = (
                data
                # First Windows
                .replace(b"\r\n", b"\n")
                # Then Mac
                .replace(b"\r", b"\n")
            )

        if not isinstance(data, bytes):
            digest_object.update(data.encode("utf-8"))

        else:
            digest_object.update(data)

    return digest_object


def digest_filename(
    filename,
    algorithm=DEFAULT_HASH_ALGORITHM,
    hash_library=DEFAULT_HASH_LIBRARY,
    normalize_line_endings=False,
    storage_backend=None,
):
    """
    <Purpose>
      Generate a digest object, update its hash using a file object
      specified by filename, and then return it to the caller.

    <Arguments>
      filename:
        The filename belonging to the file object to be used.

      algorithm:
        The hash algorithm (e.g., 'sha256', 'sha512').

      hash_library:
        The library providing the hash algorithms (e.g., 'hashlib').

      normalize_line_endings:
        Whether or not to normalize line endings for cross-platform support.

      storage_backend:
        An object which implements
        securesystemslib.storage.StorageBackendInterface. When no object is
        passed a FilesystemBackend will be instantiated and used.

    <Exceptions>
      securesystemslib.exceptions.UnsupportedAlgorithmError, if the given
      'algorithm' is unsupported.

      securesystemslib.exceptions.UnsupportedLibraryError, if the given
      'hash_library' is unsupported.

      securesystemslib.exceptions.StorageError, if the file cannot be opened.

    <Side Effects>
      None.

    <Returns>
      Digest object

      e.g.
        hashlib.new(algorithm) or
        PycaDiggestWrapper object
    """
    digest_object = None

    if storage_backend is None:
        storage_backend = FilesystemBackend()

    # Open 'filename' in read+binary mode.
    with storage_backend.get(filename) as file_object:
        # Create digest_object and update its hash data from file_object.
        # digest_fileobject() raises:
        # securesystemslib.exceptions.UnsupportedAlgorithmError
        # securesystemslib.exceptions.UnsupportedLibraryError
        digest_object = digest_fileobject(
            file_object, algorithm, hash_library, normalize_line_endings
        )

    return digest_object


def verify_fileobject(
    file_object,
    algorithm=DEFAULT_HASH_ALGORITHM,
    hash_library=DEFAULT_HASH_LIBRARY,
    normalize_line_endings=False,
    on_data_read=None,
):
    """
    <Purpose>
      Explicitly hash a readable stream while distinguishing a proven-stable
      stream from one that cannot be proven stable and from a read failure.

      A stream cannot be proven stable on its own: there is no size to compare
      against the number of bytes read. The result therefore has status
      HashStatus.UNSTABLE unless 'on_data_read' reports a reference final
      size (see verify_filename, which does this for files). The digest, when
      available, is always reported together with the algorithm and the
      actual byte range it was computed over.

    <Arguments>
      file_object:
        File object whose contents are hashed. It is read from its current
        position without seeking, so the reported range starts at the current
        offset.

      algorithm:
        The hash algorithm (e.g., 'sha256', 'sha512').

      hash_library:
        The library providing the hash algorithms (e.g., 'hashlib').

      normalize_line_endings: (default False)
        Whether or not to normalize line endings. Note that the reported byte
        range still refers to the raw bytes read from 'file_object', not the
        normalized data that feeds the digest.

      on_data_read: (default None)
        Optional callable invoked after every read as
        'on_data_read(file_object, data, bytes_read)'. A storage backend uses
        it to observe (or, in tests, modify) the source while it is being
        read. It may return the size the source is expected to reach to enable
        stability checking; returning None means stability cannot be proven.

    <Exceptions>
      securesystemslib.exceptions.UnsupportedAlgorithmError, if an unsupported
      hashing algorithm was specified via 'algorithm'.

      securesystemslib.exceptions.UnsupportedLibraryError, if an unsupported
      crypto library was specified via 'hash_library'.

    <Side Effects>
      Reads 'file_object' and may invoke 'on_data_read'.

    <Returns>
      VerifiedHash. Read errors are reported with HashStatus.FAILED instead of
      being raised; an unprovable stream is reported with HashStatus.UNSTABLE.
    """
    try:
        start = file_object.tell()
    except (OSError, exceptions.StorageError):
        return VerifiedHash(status=HashStatus.FAILED, algorithm=algorithm)

    # digest() raises:
    # securesystemslib.exceptions.UnsupportedAlgorithmError
    # securesystemslib.exceptions.UnsupportedLibraryError
    digest_object = digest(algorithm, hash_library)

    expected_size = None
    bytes_read = 0
    status = HashStatus.UNSTABLE

    try:
        while True:
            data = file_object.read(DEFAULT_CHUNK_SIZE)
            if not data:
                break

            chunk = data
            if normalize_line_endings:
                while data[-1:] == b"\r":
                    c = file_object.read(1)
                    if not c:
                        break

                    data += c

                chunk = (
                    data
                    # First Windows
                    .replace(b"\r\n", b"\n")
                    # Then Mac
                    .replace(b"\r", b"\n")
                )

            if not isinstance(chunk, bytes):
                digest_object.update(chunk.encode("utf-8"))
            else:
                digest_object.update(chunk)

            bytes_read += len(data)

            if on_data_read is not None:
                observed_size = on_data_read(file_object, data, bytes_read)
                if expected_size is None and observed_size is not None:
                    expected_size = observed_size

    except (OSError, exceptions.StorageError):
        return VerifiedHash(
            status=HashStatus.FAILED,
            algorithm=algorithm,
            start=start,
            end=start + bytes_read,
        )

    end = start + bytes_read
    if expected_size is not None and end == expected_size:
        status = HashStatus.STABLE

    return VerifiedHash(
        status=status,
        algorithm=algorithm,
        start=start,
        end=end,
        digest=digest_object.hexdigest(),
    )


def verify_filename(  # noqa: PLR0913
    filename,
    algorithm=DEFAULT_HASH_ALGORITHM,
    hash_library=DEFAULT_HASH_LIBRARY,
    normalize_line_endings=False,
    storage_backend=None,
    on_data_read=None,
):
    """
    <Purpose>
      Explicitly hash the file at 'filename' and state whether the hashed byte
      range is stable. The file size is recorded before reading and compared
      with the number of bytes actually read and the size observed while the
      file is being read (e.g. when another stage appends to it). A matching
      size is reported as HashStatus.STABLE; any growth or other change that
      invalidates the proof is reported as HashStatus.UNSTABLE, and a file
      that cannot be opened, sized or read is reported as HashStatus.FAILED.

      Unlike digest_filename(), this function never presents a digest computed
      over a changing file as an unqualified result: the algorithm and the
      actual hashed range accompany every digest, and unstable/absent digests
      cannot be retrieved via VerifiedHash.hexdigest().

    <Arguments>
      filename:
        The filename belonging to the file object to be hashed.

      algorithm:
        The hash algorithm (e.g., 'sha256', 'sha512').

      hash_library:
        The library providing the hash algorithms (e.g., 'hashlib').

      normalize_line_endings:
        Whether or not to normalize line endings. The reported byte range
        refers to the raw file bytes, not the normalized hashed data.

      storage_backend:
        An object which implements
        securesystemslib.storage.StorageBackendInterface. When no object is
        passed a FilesystemBackend will be instantiated and used.

      on_data_read: (default None)
        Optional callable invoked after every read as
        'on_data_read(file_object, data, bytes_read)'. It may modify the file
        (useful to simulate a concurrently writing stage). Its return value is
        ignored: stability is decided by comparing the size recorded before
        reading began with the bytes actually read and the size after reading
        completes.

    <Exceptions>
      securesystemslib.exceptions.UnsupportedAlgorithmError, if the given
      'algorithm' is unsupported.

      securesystemslib.exceptions.UnsupportedLibraryError, if the given
      'hash_library' is unsupported.

    <Side Effects>
      Opens and reads 'filename' and may invoke 'on_data_read'.

    <Returns>
      VerifiedHash. Opening, sizing or read errors are reported with
      HashStatus.FAILED instead of being raised.
    """
    if storage_backend is None:
        storage_backend = FilesystemBackend()

    try:
        expected_size = storage_backend.getsize(filename)
    except (OSError, exceptions.StorageError):
        return VerifiedHash(status=HashStatus.FAILED, algorithm=algorithm)

    def _observe(file_object, data, bytes_read):
        if on_data_read is not None:
            on_data_read(file_object, data, bytes_read)
        # The stability reference is the size observed before reading began.
        # The current size is checked again after reading completes.
        return expected_size

    try:
        with storage_backend.get(filename) as file_object:
            result = verify_fileobject(
                file_object,
                algorithm,
                hash_library,
                normalize_line_endings,
                _observe,
            )
    except (OSError, exceptions.StorageError):
        return VerifiedHash(status=HashStatus.FAILED, algorithm=algorithm)

    if result.status is HashStatus.STABLE:
        try:
            final_size = storage_backend.getsize(filename)
        except (OSError, exceptions.StorageError):
            result.status = HashStatus.FAILED
        else:
            if final_size != expected_size:
                result.status = HashStatus.UNSTABLE

    return result
