from __future__ import annotations

import pathlib

import pytest
from werkzeug.downloads import DownloadRecord
from werkzeug.downloads import DownloadRegistry
from werkzeug.downloads import send_download
from werkzeug.exceptions import NotFound
from werkzeug.test import Client
from werkzeug.test import create_environ


def make_file(path: pathlib.Path, data: bytes = b"content") -> pathlib.Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def make_app(registry: DownloadRegistry, unnamed: DownloadRecord | None = None):
    def app(environ, start_response):
        name = environ["PATH_INFO"].removeprefix("/downloads/")

        try:
            if unnamed is not None and name == "unnamed":
                response = registry.send(unnamed, environ)
            else:
                response = registry.send(name, environ)
        except NotFound as e:
            response = e.get_response()

        return response(environ, start_response)

    return app


def assert_private_name_absent(response, name: str) -> None:
    for header_name, value in response.headers.items():
        assert name not in header_name
        assert name not in value

    response.direct_passthrough = False
    assert name.encode() not in response.get_data()


def test_approved_name_and_extension_fallback(tmp_path: pathlib.Path) -> None:
    stored = make_file(tmp_path / "internal-2024-001.pdf", b"%PDF-1.4")
    registry = DownloadRegistry([DownloadRecord("annual-report", stored)])

    with send_download(registry, "annual-report", create_environ()) as rv:
        assert rv.mimetype == "application/pdf"
        assert "filename=annual-report.pdf" in rv.headers["Content-Disposition"]
        assert_private_name_absent(rv, "internal-2024-001.pdf")


def test_duplicate_name_uses_approved_record(tmp_path: pathlib.Path) -> None:
    pending = make_file(tmp_path / "pending" / "internal-9.txt", b"pending")
    published = make_file(tmp_path / "published" / "internal-9.txt", b"published")
    registry = DownloadRegistry(
        [
            DownloadRecord("statement.txt", pending, approved=False),
            DownloadRecord("statement.txt", published),
        ]
    )

    assert registry.get("statement.txt").path == str(published)

    with send_download(registry, "statement.txt", create_environ()) as rv:
        assert_private_name_absent(rv, "internal-9.txt")
        assert rv.data == b"published"
        assert "filename=statement.txt" in rv.headers["Content-Disposition"]


def test_approved_record_wins_in_any_order(tmp_path: pathlib.Path) -> None:
    pending = make_file(tmp_path / "pending" / "internal-8.txt", b"pending")
    published = make_file(tmp_path / "published" / "internal-8.txt", b"published")
    registry = DownloadRegistry(
        [
            DownloadRecord("notice.txt", published),
            DownloadRecord("notice.txt", pending, approved=False),
        ]
    )

    with send_download(registry, "notice.txt", create_environ()) as rv:
        assert_private_name_absent(rv, "internal-8.txt")
        assert rv.data == b"published"


def test_unapproved_record_is_not_served(tmp_path: pathlib.Path) -> None:
    stored = make_file(tmp_path / "internal-3.txt")
    record = DownloadRecord("draft.txt", stored, approved=False)
    registry = DownloadRegistry([record])

    with pytest.raises(NotFound):
        registry.send("draft.txt", create_environ())

    with pytest.raises(NotFound):
        registry.send(record, create_environ())


def test_no_public_name_does_not_leak_stored_name(tmp_path: pathlib.Path) -> None:
    stored = make_file(tmp_path / "internal-77.txt", b"unnamed content")
    record = DownloadRecord(None, stored)
    registry = DownloadRegistry([record])

    with registry.send(record, create_environ()) as rv:
        assert_private_name_absent(rv, "internal-77.txt")
        assert rv.mimetype == "text/plain"
        assert "Content-Disposition" not in rv.headers
        assert rv.data == b"unnamed content"


def test_whitespace_public_name_is_not_published(tmp_path: pathlib.Path) -> None:
    stored = make_file(tmp_path / "internal-4.txt")
    record = DownloadRecord("   ", stored)

    assert record.public_name is None

    with DownloadRegistry([record]).send(record, create_environ()) as rv:
        assert "Content-Disposition" not in rv.headers


def test_non_ascii_name_and_suffix_fallback(tmp_path: pathlib.Path) -> None:
    stored = make_file(tmp_path / "internal-5.pdf", b"%PDF-1.4")
    registry = DownloadRegistry([DownloadRecord("Résumé", stored)])

    with send_download(registry, "Résumé", create_environ()) as rv:
        disposition = rv.headers["Content-Disposition"]
        assert_private_name_absent(rv, "internal-5.pdf")

    assert "filename=Resume.pdf" in disposition
    assert "filename*=UTF-8''R%C3%A9sum%C3%A9.pdf" in disposition


def test_public_extension_is_not_replaced(tmp_path: pathlib.Path) -> None:
    stored = make_file(tmp_path / "internal-6.txt", b"plain")
    registry = DownloadRegistry([DownloadRecord("report.pdf", stored)])

    with send_download(registry, "report.pdf", create_environ()) as rv:
        assert rv.mimetype == "application/pdf"
        assert "filename=report.pdf" in rv.headers["Content-Disposition"]


def test_cache_key_follows_public_name(tmp_path: pathlib.Path) -> None:
    stored = make_file(tmp_path / "internal-7.bin")
    registry = DownloadRegistry(
        [
            DownloadRecord("first.bin", stored),
            DownloadRecord("second.bin", stored),
        ]
    )

    first = registry.send("first.bin", create_environ())
    second = registry.send("second.bin", create_environ())

    assert first.headers["ETag"] != second.headers["ETag"]
    assert_private_name_absent(first, "internal-7.bin")
    assert_private_name_absent(second, "internal-7.bin")


def test_head_keeps_headers_without_body(tmp_path: pathlib.Path) -> None:
    stored = make_file(tmp_path / "internal-10.pdf", b"%PDF-1.4")
    registry = DownloadRegistry([DownloadRecord("manual", stored)])
    environ = create_environ()
    head_environ = create_environ(method="HEAD")

    with registry.send("manual", environ) as get_response:
        get_headers = get_response.headers

    with registry.send("manual", head_environ) as head_response:
        for header in (
            "Content-Type",
            "Content-Disposition",
            "Content-Length",
            "ETag",
            "Last-Modified",
        ):
            assert head_response.headers[header] == get_headers[header]

        app_iter, _status, headers = head_response.get_wsgi_response(head_environ)
        assert b"".join(app_iter) == b""
        assert_private_name_absent(head_response, "internal-10.pdf")


def test_error_response_has_no_download_fields(tmp_path: pathlib.Path) -> None:
    stored = make_file(tmp_path / "internal-11.txt")
    registry = DownloadRegistry([DownloadRecord("public.txt", stored)])
    client = Client(make_app(registry))

    response = client.get("/downloads/missing")

    assert response.status_code == 404
    assert "Content-Disposition" not in response.headers
    assert "ETag" not in response.headers
    assert "Last-Modified" not in response.headers
    assert "X-Sendfile" not in response.headers
    assert "internal-11.txt" not in str(response.headers)
    assert "internal-11.txt" not in response.get_data(as_text=True)


def test_missing_stored_file_is_not_found(tmp_path: pathlib.Path) -> None:
    registry = DownloadRegistry([DownloadRecord("gone.txt", tmp_path / "gone.txt")])

    with pytest.raises(NotFound):
        registry.send("gone.txt", create_environ())

    error = NotFound().get_response()
    assert "Content-Disposition" not in error.headers


def test_attachment_requires_public_name(tmp_path: pathlib.Path) -> None:
    stored = make_file(tmp_path / "internal-12.bin")
    record = DownloadRecord(None, stored)

    with pytest.raises(ValueError, match="public name"):
        DownloadRegistry([record]).send(record, create_environ(), as_attachment=True)


def test_duplicate_approved_name_is_rejected(tmp_path: pathlib.Path) -> None:
    first = make_file(tmp_path / "first.bin")
    second = make_file(tmp_path / "second.bin")

    with pytest.raises(ValueError, match="already registered"):
        DownloadRegistry(
            [DownloadRecord("same.bin", first), DownloadRecord("same.bin", second)]
        )
