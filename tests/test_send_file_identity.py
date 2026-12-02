from __future__ import annotations

import os
import pathlib
import typing as t

import pytest
from werkzeug.exceptions import RequestedRangeNotSatisfiable
from werkzeug.test import Client
from werkzeug.test import create_environ
from werkzeug.utils import FileIdentityCredential
from werkzeug.utils import FileIdentityMismatch
from werkzeug.utils import send_file
from werkzeug.utils import send_from_directory

APPROVED_BYTES = bytes(range(256)) * 4
DECOY_BYTES = b"B" * len(APPROVED_BYTES)
RANGE_START = 128
RANGE_STOP = 255
RANGE_HEADER = f"bytes={RANGE_START}-{RANGE_STOP}"


class RecordingCredential:
    def __init__(self, credential: FileIdentityCredential) -> None:
        self.credential = credential
        self.file: t.IO[bytes] | None = None
        self.stat_result: os.stat_result | None = None

    def verify_file(
        self, file: t.IO[bytes], stat_result: os.stat_result | None
    ) -> bool:
        self.file = file
        self.stat_result = stat_result
        return self.credential.verify(file, stat_result)


def swap_directory_entries(approved: pathlib.Path, decoy: pathlib.Path) -> None:
    staging = approved.with_name(".identity-swap-staging")
    os.rename(approved, staging)
    os.rename(decoy, approved)
    os.rename(staging, decoy)


def range_environ() -> dict[str, str]:
    return create_environ(headers={"Range": RANGE_HEADER})


def test_approved_path_swap_fails_then_restored_range_succeeds(
    tmp_path: pathlib.Path,
) -> None:
    approved = tmp_path / "contract-attachment.bin"
    decoy = tmp_path / "harmless-note.bin"
    approved.write_bytes(APPROVED_BYTES)
    decoy.write_bytes(DECOY_BYTES)
    credential = FileIdentityCredential.capture(approved)

    def application(environ: dict[str, t.Any], start_response: t.Any) -> t.Any:
        try:
            response = send_file(approved, environ, file_identity=credential)
        except FileIdentityMismatch as error:
            return error(environ, start_response)

        return response(environ, start_response)

    client = Client(application)

    swap_directory_entries(approved, decoy)
    failed = client.get("/contract", headers={"Range": RANGE_HEADER})

    assert failed.status_code == 409
    assert "Content-Range" not in failed.headers
    assert "X-Sendfile" not in failed.headers

    swap_directory_entries(approved, decoy)
    success = client.get("/contract", headers={"Range": RANGE_HEADER})

    assert success.status_code == 206
    assert success.headers["Content-Range"] == (
        f"bytes {RANGE_START}-{RANGE_STOP}/{len(APPROVED_BYTES)}"
    )
    assert success.headers["Content-Length"] == str(RANGE_STOP - RANGE_START + 1)
    assert success.data == APPROVED_BYTES[RANGE_START : RANGE_STOP + 1]


def test_send_from_directory_identity_swap_and_range(
    tmp_path: pathlib.Path,
) -> None:
    approved = tmp_path / "contract-attachment.bin"
    decoy = tmp_path / "harmless-note.bin"
    approved.write_bytes(APPROVED_BYTES)
    decoy.write_bytes(DECOY_BYTES)
    credential = FileIdentityCredential.capture(approved)

    swap_directory_entries(approved, decoy)

    with pytest.raises(FileIdentityMismatch):
        send_from_directory(
            tmp_path,
            approved.name,
            create_environ(),
            file_identity=credential,
        )

    swap_directory_entries(approved, decoy)

    with send_from_directory(
        tmp_path,
        approved.name,
        range_environ(),
        file_identity=credential,
    ) as response:
        assert response.status_code == 206
        assert (
            b"".join(response.response) == APPROVED_BYTES[RANGE_START : RANGE_STOP + 1]
        )


def test_path_credential_uses_verified_descriptor_for_range(
    tmp_path: pathlib.Path,
) -> None:
    approved = tmp_path / "contract-attachment.bin"
    approved.write_bytes(APPROVED_BYTES)
    credential = FileIdentityCredential.capture(approved)
    recorder = RecordingCredential(credential)

    with send_file(approved, range_environ(), file_identity=recorder) as response:
        assert response.status_code == 206
        range_wrapper = response.response
        file_wrapper = range_wrapper.iterable

        assert getattr(file_wrapper, "file", None) is recorder.file
        assert (
            b"".join(response.response) == APPROVED_BYTES[RANGE_START : RANGE_STOP + 1]
        )

    assert recorder.file is not None
    assert recorder.file.closed


def test_mismatched_path_descriptor_is_closed(tmp_path: pathlib.Path) -> None:
    approved = tmp_path / "contract-attachment.bin"
    decoy = tmp_path / "harmless-note.bin"
    approved.write_bytes(APPROVED_BYTES)
    decoy.write_bytes(DECOY_BYTES)
    credential = FileIdentityCredential.capture(approved)
    recorder = RecordingCredential(credential)
    decoy_stat = decoy.stat()

    swap_directory_entries(approved, decoy)

    with pytest.raises(FileIdentityMismatch):
        send_file(approved, create_environ(), file_identity=recorder)

    assert recorder.file is not None
    assert recorder.file.closed
    assert recorder.stat_result is not None
    assert (
        recorder.stat_result.st_dev,
        recorder.stat_result.st_ino,
    ) == (decoy_stat.st_dev, decoy_stat.st_ino)


def test_file_handle_credential_uses_same_object_for_range(
    tmp_path: pathlib.Path,
) -> None:
    approved = tmp_path / "contract-attachment.bin"
    decoy = tmp_path / "harmless-note.bin"
    approved.write_bytes(APPROVED_BYTES)
    decoy.write_bytes(DECOY_BYTES)
    credential = FileIdentityCredential.capture(approved)

    with approved.open("rb") as approved_handle:
        swap_directory_entries(approved, decoy)
        recorder = RecordingCredential(credential)

        with send_file(
            approved_handle, range_environ(), file_identity=recorder
        ) as response:
            assert response.status_code == 206
            assert response.response.iterable.file is approved_handle
            assert (
                b"".join(response.response)
                == APPROVED_BYTES[RANGE_START : RANGE_STOP + 1]
            )

        assert approved_handle.closed


def test_mismatched_file_handle_is_closed(tmp_path: pathlib.Path) -> None:
    approved = tmp_path / "contract-attachment.bin"
    decoy = tmp_path / "harmless-note.bin"
    approved.write_bytes(APPROVED_BYTES)
    decoy.write_bytes(DECOY_BYTES)
    credential = FileIdentityCredential.capture(approved)

    swap_directory_entries(approved, decoy)

    with approved.open("rb") as wrong_handle:
        recorder = RecordingCredential(credential)

        with pytest.raises(FileIdentityMismatch):
            send_file(wrong_handle, create_environ(), file_identity=recorder)

        assert wrong_handle.closed
        assert recorder.file is wrong_handle


def test_failed_range_after_identity_check_closes_file(
    tmp_path: pathlib.Path,
) -> None:
    approved = tmp_path / "contract-attachment.bin"
    approved.write_bytes(APPROVED_BYTES)
    credential = FileIdentityCredential.capture(approved)
    recorder = RecordingCredential(credential)
    environ = create_environ(headers={"Range": "bytes=9999-"})

    with pytest.raises(RequestedRangeNotSatisfiable):
        send_file(approved, environ, file_identity=recorder)

    assert recorder.file is not None
    assert recorder.file.closed


def test_callable_and_stat_credentials(tmp_path: pathlib.Path) -> None:
    approved = tmp_path / "contract-attachment.bin"
    approved.write_bytes(APPROVED_BYTES)
    stat_credential = approved.stat()

    with send_file(
        approved, range_environ(), file_identity=stat_credential
    ) as response:
        assert response.status_code == 206
        assert (
            b"".join(response.response) == APPROVED_BYTES[RANGE_START : RANGE_STOP + 1]
        )

    seen: dict[str, int] = {}

    def credential(file: t.IO[bytes], stat_result: os.stat_result) -> bool:
        seen["inode"] = stat_result.st_ino
        seen["fileno"] = file.fileno()
        return True

    with send_file(approved, create_environ(), file_identity=credential) as response:
        response.direct_passthrough = False
        assert response.data == APPROVED_BYTES

    assert seen["inode"] == approved.stat().st_ino
    assert seen["fileno"] >= 0


class SimpleIdentityCredential:
    def __init__(self, stat_result: os.stat_result) -> None:
        self.device = stat_result.st_dev
        self.inode = stat_result.st_ino
        self.size = stat_result.st_size
        self.modified_ns = stat_result.st_mtime_ns


def test_plain_attribute_credential(tmp_path: pathlib.Path) -> None:
    approved = tmp_path / "contract-attachment.bin"
    approved.write_bytes(APPROVED_BYTES)
    credential = SimpleIdentityCredential(approved.stat())

    with send_file(approved, range_environ(), file_identity=credential) as response:
        assert response.status_code == 206
        assert (
            b"".join(response.response) == APPROVED_BYTES[RANGE_START : RANGE_STOP + 1]
        )


@pytest.mark.parametrize(
    "keyword",
    [
        "identity",
        "identity_credential",
        "file_identity_credential",
        "credential",
    ],
)
def test_identity_keyword_aliases(tmp_path: pathlib.Path, keyword: str) -> None:
    approved = tmp_path / "contract-attachment.bin"
    approved.write_bytes(APPROVED_BYTES)
    credential = FileIdentityCredential.capture(approved)

    with send_file(approved, range_environ(), **{keyword: credential}) as response:
        assert response.status_code == 206
        assert (
            b"".join(response.response) == APPROVED_BYTES[RANGE_START : RANGE_STOP + 1]
        )


def test_multiple_identity_credentials_are_rejected(
    tmp_path: pathlib.Path,
) -> None:
    approved = tmp_path / "contract-attachment.bin"
    approved.write_bytes(APPROVED_BYTES)
    credential = FileIdentityCredential.capture(approved)

    with pytest.raises(TypeError, match="Only one"):
        send_file(
            approved,
            create_environ(),
            file_identity=credential,
            identity=credential,
        )


def test_x_sendfile_identity_match_closes_verified_descriptor(
    tmp_path: pathlib.Path,
) -> None:
    approved = tmp_path / "contract-attachment.bin"
    approved.write_bytes(APPROVED_BYTES)
    credential = FileIdentityCredential.capture(approved)
    recorder = RecordingCredential(credential)

    with send_file(
        approved,
        create_environ(),
        file_identity=recorder,
        use_x_sendfile=True,
    ) as response:
        assert response.headers["X-Sendfile"] == str(approved)
        assert response.response == []

    assert recorder.file is not None
    assert recorder.file.closed


def test_x_sendfile_identity_mismatch_fails_before_offload_header(
    tmp_path: pathlib.Path,
) -> None:
    approved = tmp_path / "contract-attachment.bin"
    decoy = tmp_path / "harmless-note.bin"
    approved.write_bytes(APPROVED_BYTES)
    decoy.write_bytes(DECOY_BYTES)
    credential = FileIdentityCredential.capture(approved)
    recorder = RecordingCredential(credential)

    swap_directory_entries(approved, decoy)

    with pytest.raises(FileIdentityMismatch):
        send_file(
            approved,
            create_environ(),
            file_identity=recorder,
            use_x_sendfile=True,
        )

    assert recorder.file is not None
    assert recorder.file.closed
