"""Serve approved downloads without exposing stored file names.

An archive often stores files under internal names such as case numbers, but
the download page must use the names customers already know. A
:class:`DownloadRegistry` keeps that mapping explicit: only approved records
can be resolved, the physical name is used to read the file, and only the
approved display name is written to ``Content-Disposition``.

.. versionadded:: 3.2
"""

from __future__ import annotations

import collections.abc as cabc
import dataclasses
import hashlib
import mimetypes
import os
import re
import stat
import typing as t
import wsgiref.types as wt

from .exceptions import NotFound
from .utils import send_file

if t.TYPE_CHECKING:
    from .wrappers.response import Response

_suffix_re = re.compile(r"\.([A-Za-z0-9_.-]+)$")


def _check_name(name: str) -> str:
    if any(ord(char) < 32 or ord(char) == 127 for char in name):
        raise ValueError("Download names must not contain control characters.")

    return name


@dataclasses.dataclass(frozen=True, slots=True)
class DownloadRecord:
    """A stored file and its approved customer-facing name.

    An empty or whitespace-only ``public_name`` is treated the same as
    ``None``: the record has no name that may be published. Such a record can
    only be served by passing the record itself, not by looking it up by name.

    :param public_name: The approved name shown to customers. This is the only
        name written to ``Content-Disposition``. ``None`` means no name may be
        published.
    :param path: The physical path of the stored file. It is never written to
        a response header.
    :param approved: Whether this record may be served. Unapproved records are
        ignored during lookup and produce a not found error when passed
        directly.
    :param mimetype: An explicit MIME type. If not given, it is guessed from
        the approved display name, then from the stored file name.

    .. versionadded:: 3.2
    """

    public_name: str | None
    path: os.PathLike[str] | str
    approved: bool = True
    mimetype: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "path", os.fspath(self.path))

        if self.public_name is None:
            return

        if not isinstance(self.public_name, str):
            raise TypeError("public_name must be a string or None.")

        name = self.public_name.strip()

        if not name:
            object.__setattr__(self, "public_name", None)
            return

        object.__setattr__(self, "public_name", _check_name(name))


class DownloadRegistry:
    """Resolve approved download names to stored files and build responses.

    Records with the same public name may be registered with different
    approval states. Lookup always selects the approved record, regardless of
    registration order. Registering two approved records with the same public
    name is ambiguous and raises :class:`ValueError`.

    :param records: An iterable of :class:`DownloadRecord` objects.

    .. versionadded:: 3.2
    """

    def __init__(self, records: cabc.Iterable[DownloadRecord] = ()) -> None:
        self._records: list[DownloadRecord] = []
        self._approved_by_name: dict[str, DownloadRecord] = {}

        for record in records:
            self.add(record)

    def add(self, record: DownloadRecord) -> DownloadRecord:
        """Add a record and return it.

        Two approved records may not use the same public name.
        """
        if not isinstance(record, DownloadRecord):
            raise TypeError("records must be DownloadRecord instances.")

        if record.approved and record.public_name is not None:
            if record.public_name in self._approved_by_name:
                raise ValueError(
                    "An approved download is already registered for"
                    f" {record.public_name!r}."
                )

            self._approved_by_name[record.public_name] = record

        self._records.append(record)
        return record

    def get(self, public_name: str) -> DownloadRecord | None:
        """Return the approved record with this public name, or ``None``."""
        if not public_name:
            return None

        return self._approved_by_name.get(public_name.strip())

    @property
    def records(self) -> tuple[DownloadRecord, ...]:
        """All registered records, in registration order."""
        return tuple(self._records)

    @property
    def approved_records(self) -> tuple[DownloadRecord, ...]:
        """Records approved for download, in registration order."""
        return tuple(record for record in self._records if record.approved)

    def send(
        self,
        download: DownloadRecord | str,
        environ: wt.WSGIEnvironment,
        *,
        as_attachment: bool = False,
        conditional: bool = True,
        max_age: int
        | t.Callable[[os.PathLike[str] | str | None], int | None]
        | None = None,
        response_class: type[Response] | None = None,
    ) -> Response:
        """Build a response for an approved record or public name.

        The stored path is only used to read the file and to fall back to its
        suffix when the approved name has no extension. It is never copied to
        a response header. Missing, unapproved, and non-file records produce a
        :class:`~werkzeug.exceptions.NotFound` error, which contains no
        download metadata.

        ``Content-Type`` is guessed from the approved display name first, then
        from the stored suffix. ``ETag`` is derived from the approved display
        name, MIME type, size, and modification time, so the same stored file
        served under different approved names does not share a cache entry.

        :param download: A record, or the public name of an approved record.
        :param environ: The WSGI environ for the current request.
        :param as_attachment: Offer the file for saving instead of displaying
            it. This requires a public name.
        :param conditional: Enable conditional and range responses.
        :param max_age: Cache lifetime in seconds, as for :func:`send_file`.
        :param response_class: The response class, as for :func:`send_file`.

        .. versionadded:: 3.2
        """
        record = self._resolve(download)

        if as_attachment and record.public_name is None:
            raise ValueError(
                "Cannot send an attachment without an approved public name."
            )

        path = os.fspath(record.path)

        try:
            file_stat = os.stat(path)
        except OSError:
            raise NotFound() from None

        if not stat.S_ISREG(file_stat.st_mode):
            raise NotFound()

        display_name, mimetype, encoding = self._metadata(record, path)
        etag = self._etag(display_name, mimetype, file_stat)

        try:
            response = send_file(
                path,
                environ,
                mimetype=mimetype,
                as_attachment=as_attachment,
                download_name=display_name or "",
                conditional=conditional,
                etag=etag,
                last_modified=file_stat.st_mtime,
                max_age=max_age,
                response_class=response_class,
            )
        except OSError:
            raise NotFound() from None

        if encoding is not None and not as_attachment and response.status_code != 304:
            response.headers.setdefault("Content-Encoding", encoding)

        return response

    def _resolve(self, download: DownloadRecord | str) -> DownloadRecord:
        if isinstance(download, DownloadRecord):
            record: DownloadRecord | None = download
        elif isinstance(download, str):
            record = self.get(download)
        else:
            raise TypeError("download must be a DownloadRecord or public name.")

        if record is None or not record.approved:
            raise NotFound()

        return record

    @staticmethod
    def _metadata(
        record: DownloadRecord, path: str
    ) -> tuple[str | None, str, str | None]:
        name = record.public_name

        if name is None:
            display_name = None
        else:
            display_name = name

            if not os.path.splitext(display_name)[1]:
                suffix = os.path.splitext(os.path.basename(path))[1]

                if suffix and _suffix_re.fullmatch(suffix):
                    display_name = _check_name(f"{display_name}{suffix}")

        type_name = display_name or os.path.basename(path)
        guessed, encoding = mimetypes.guess_type(type_name)
        mimetype = record.mimetype or guessed or "application/octet-stream"
        return display_name, mimetype, encoding

    @staticmethod
    def _etag(
        display_name: str | None, mimetype: str, file_stat: os.stat_result
    ) -> str:
        digest = hashlib.sha256()

        for value in (
            display_name or "",
            mimetype,
            str(file_stat.st_size),
            str(file_stat.st_mtime_ns),
        ):
            digest.update(value.encode("utf-8", "surrogatepass"))
            digest.update(b"\0")

        return digest.hexdigest()


def send_download(
    registry: DownloadRegistry,
    download: DownloadRecord | str,
    environ: wt.WSGIEnvironment,
    **kwargs: t.Any,
) -> Response:
    """Send a download resolved by a :class:`DownloadRegistry`.

    This is a convenience wrapper around :meth:`DownloadRegistry.send`.

    .. versionadded:: 3.2
    """
    return registry.send(download, environ, **kwargs)
