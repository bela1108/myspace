import json
import logging

import pytest

import webob
import webob.form_receipt as form_receipt
from webob import Request, Response
from webob.form_validation import FormReceipt as AliasFormReceipt

BOUNDARY = "form-receipt-fixture-boundary"
CRLF = bytes([13, 10])
SHARED_DISPLAY_NAME = "披露负责人姓名"

CLAUSE_DIRECTOR = "DISCLOSURE-4.1"
CLAUSE_AUTHORIZED = "DISCLOSURE-4.2"
CLAUSE_CONTACT = "DISCLOSURE-5.1"
CLAUSE_FILE = "DISCLOSURE-6.2"
CLAUSE_ENCODING = "DISCLOSURE-7.3"

DIRECTOR_VALUE = "董事长受控原值-049".encode("utf-8")
AUTHORIZED_VALUE = "授权代表受控原值-049".encode("utf-8")
PHONE_VALUE_1 = b"13800000001"
PHONE_VALUE_2 = b"13800000002"
FILE_VALUE = b"%PDF-1.4" + CRLF + b"controlled-file-secret-049" + CRLF
INVALID_ENCODING_VALUE = (
    b"encoding-note-" + bytes([0xFF, 0xFE, 0x80]) + b"-encoding-secret-049"
)

SECRET_MARKERS = [
    "董事长受控原值-049",
    "授权代表受控原值-049",
    "controlled-file-secret-049",
    "encoding-secret-049",
]


def _part(name, value, filename=None, content_type=None):
    headers = f'Content-Disposition: form-data; name="{name}"'
    if filename is not None:
        headers += f'; filename="{filename}"'
    if content_type is not None:
        headers += CRLF.decode("ascii") + f"Content-Type: {content_type}"
    return (
        b"--"
        + BOUNDARY.encode("ascii")
        + CRLF
        + headers.encode("utf-8")
        + CRLF
        + CRLF
        + value
        + CRLF
    )


def _fixture_body():
    return b"".join(
        [
            _part("director_name", DIRECTOR_VALUE),
            _part("authorized_name", AUTHORIZED_VALUE),
            _part("contact_phone", PHONE_VALUE_1),
            _part("contact_phone", PHONE_VALUE_2),
            _part(
                "supporting_file",
                FILE_VALUE,
                filename="annual-disclosure.pdf",
                content_type="application/pdf",
            ),
            _part("encoding_note", INVALID_ENCODING_VALUE),
            b"--" + BOUNDARY.encode("ascii") + b"--" + CRLF,
        ]
    )


@pytest.fixture
def catalog():
    return form_receipt.FormCatalog(
        [
            form_receipt.FieldBinding(
                "director_name",
                SHARED_DISPLAY_NAME,
                form_receipt.DisclosureClause(CLAUSE_DIRECTOR, "董事披露条款"),
            ),
            form_receipt.FieldBinding(
                "authorized_name",
                SHARED_DISPLAY_NAME,
                form_receipt.DisclosureClause(CLAUSE_AUTHORIZED, "授权代表披露条款"),
            ),
            form_receipt.FieldBinding(
                "contact_phone",
                "联系电话",
                form_receipt.DisclosureClause(CLAUSE_CONTACT, "联系方式条款"),
            ),
            form_receipt.FieldBinding(
                "supporting_file",
                "证明文件",
                form_receipt.DisclosureClause(CLAUSE_FILE, "附件披露条款"),
            ),
            form_receipt.FieldBinding(
                "encoding_note",
                "编码异常说明",
                form_receipt.DisclosureClause(CLAUSE_ENCODING, "编码披露条款"),
            ),
        ],
        shared_display_severity="error",
    )


@pytest.fixture
def archive():
    return form_receipt.InMemoryControlledArchive()


@pytest.fixture
def fixture_request():
    return Request.blank(
        "/disclosure/submit",
        POST=_fixture_body(),
        headers={"Content-Type": f"multipart/form-data; boundary={BOUNDARY}"},
    )


def _authorize_reviewer(request, receipt):
    return request.headers.get("X-Review-Role") == "reviewer"


def test_stable_identities_handle_shared_display_duplicates_and_files(
    fixture_request, catalog, archive
):
    receipt = form_receipt.build_form_receipt(
        fixture_request,
        catalog=catalog,
        archive=archive,
        receipt_id="receipt-049",
    )
    by_id = {field.field_id: field for field in receipt.fields}

    assert list(by_id) == [
        "director_name#0",
        "authorized_name#0",
        "contact_phone#0",
        "contact_phone#1",
        "supporting_file#0",
        "encoding_note#0",
    ]

    director = by_id["director_name#0"]
    authorized = by_id["authorized_name#0"]
    assert director.display_name == SHARED_DISPLAY_NAME
    assert authorized.display_name == SHARED_DISPLAY_NAME
    assert director.clause_id == CLAUSE_DIRECTOR
    assert authorized.clause_id == CLAUSE_AUTHORIZED
    assert director.identity.stable_key != authorized.identity.stable_key

    first_phone = by_id["contact_phone#0"]
    second_phone = by_id["contact_phone#1"]
    assert first_phone.identity.occurrence == 0
    assert second_phone.identity.occurrence == 1
    assert first_phone.occurrence_count == 2
    assert second_phone.occurrence_count == 2
    assert first_phone.archive.ref != second_phone.archive.ref
    assert archive.get(first_phone.archive.ref) == PHONE_VALUE_1
    assert archive.get(second_phone.archive.ref) == PHONE_VALUE_2

    upload = by_id["supporting_file#0"]
    assert upload.identity.kind == "file"
    assert upload.identity.filename == "annual-disclosure.pdf"
    assert upload.archive.media_type == "application/pdf"
    assert archive.get(upload.archive.ref) == FILE_VALUE

    encoding_field = by_id["encoding_note#0"]
    assert encoding_field.status == "ok"
    assert encoding_field.encoding_error is not None
    assert archive.get(encoding_field.archive.ref) == INVALID_ENCODING_VALUE

    second_receipt = form_receipt.build_form_receipt(
        Request.blank(
            "/disclosure/submit",
            POST=_fixture_body(),
            headers={"Content-Type": f"multipart/form-data; boundary={BOUNDARY}"},
        ),
        catalog=catalog,
        archive=form_receipt.InMemoryControlledArchive(),
    )
    assert [field.field_id for field in second_receipt.fields] == list(by_id)


def test_public_report_locates_both_required_conditions_without_values(
    fixture_request, catalog, archive
):
    receipt = form_receipt.build_form_receipt(
        fixture_request,
        catalog=catalog,
        archive=archive,
        receipt_id="receipt-049",
    )
    report = receipt.public_report()
    errors = {issue["code"]: issue for issue in report["errors"]}

    assert set(errors) == {"ENCODING_ERROR", "DISPLAY_NAME_SHARED"}

    collision = errors["DISPLAY_NAME_SHARED"]
    assert collision["severity"] == "error"
    assert collision["related_field_ids"] == [
        "director_name#0",
        "authorized_name#0",
    ]
    assert collision["details"]["wire_field_names"] == [
        "authorized_name",
        "director_name",
    ]
    assert collision["details"]["clause_ids"] == [
        CLAUSE_DIRECTOR,
        CLAUSE_AUTHORIZED,
    ]

    encoding_error = errors["ENCODING_ERROR"]
    assert encoding_error["field_id"] == "encoding_note#0"
    assert encoding_error["clause_id"] == CLAUSE_ENCODING
    assert encoding_error["details"]["encoding"] == "utf-8"
    assert encoding_error["details"]["reason"] == "invalid start byte"

    public_json = json.dumps(report, ensure_ascii=False)
    for marker in SECRET_MARKERS:
        assert marker not in public_json
    assert (
        bytes([0xFF, 0xFE, 0x80]).decode("utf-8", errors="replace") not in public_json
    )

    response = receipt.public_response()
    assert response.status_code == 422
    assert response.headers["X-Form-Receipt-Id"] == "receipt-049"
    assert response.headers["Cache-Control"] == "no-store"
    for marker in SECRET_MARKERS:
        assert marker not in response.text


def test_normal_request_post_still_works_after_receipt(
    fixture_request, catalog, archive
):
    form_receipt.build_form_receipt(fixture_request, catalog=catalog, archive=archive)
    post = fixture_request.POST

    assert post.getall("contact_phone") == ["13800000001", "13800000002"]
    assert post["director_name"] == DIRECTOR_VALUE.decode("utf-8")
    assert post["authorized_name"] == AUTHORIZED_VALUE.decode("utf-8")
    upload = post["supporting_file"]
    assert upload.filename == "annual-disclosure.pdf"
    assert upload.file.read() == FILE_VALUE
    assert "encoding_note" in post


def test_wsgi_entry_serves_public_error_and_authorized_internal_view(
    fixture_request, catalog, archive, caplog
):
    caplog.set_level(logging.WARNING, logger="webob.form_receipt")
    app = form_receipt.FormReceiptApplication(
        catalog=catalog,
        archive=archive,
        authorizer=_authorize_reviewer,
    )

    response = fixture_request.get_response(app)
    assert response.status_code == 422
    public_report = response.json
    receipt_id = public_report["receipt_id"]
    assert response.headers["X-Form-Receipt-Id"] == receipt_id
    assert {error["code"] for error in public_report["errors"]} == {
        "ENCODING_ERROR",
        "DISPLAY_NAME_SHARED",
    }
    for marker in SECRET_MARKERS:
        assert marker not in response.text
    assert not any(marker in caplog.text for marker in SECRET_MARKERS)

    forbidden = Request.blank(f"/_internal/form-receipts/{receipt_id}").get_response(
        app
    )
    assert forbidden.status_code == 403
    assert forbidden.json["errors"][0]["code"] == "RECEIPT_FORBIDDEN"

    internal_response = Request.blank(
        f"/_internal/form-receipts/{receipt_id}",
        headers={"X-Review-Role": "reviewer"},
    ).get_response(app)
    assert internal_response.status_code == 200
    internal = internal_response.json
    assert internal["internal"] is True
    alias_internal_response = Request.blank(
        f"/_internal/form-receipts/receipts/{receipt_id}",
        headers={"X-Review-Role": "reviewer"},
    ).get_response(app)
    assert alias_internal_response.status_code == 200
    fields = {field["field_id"]: field for field in internal["fields"]}
    assert fields["director_name#0"]["clause_id"] == CLAUSE_DIRECTOR
    assert fields["authorized_name#0"]["clause_id"] == CLAUSE_AUTHORIZED
    assert fields["encoding_note#0"]["archive_ref"].startswith("archive://memory/")
    assert archive.get(fields["encoding_note#0"]["archive_ref"]) == (
        INVALID_ENCODING_VALUE
    )
    for marker in SECRET_MARKERS:
        assert marker not in internal_response.text

    confirmation_response = Request.blank(
        f"/_internal/form-receipts/{receipt_id}/clause-confirmation",
        method="POST",
        headers={"X-Review-Role": "reviewer"},
        json={
            "field_id": "encoding_note#0",
            "clause_id": CLAUSE_ENCODING,
            "reviewer": "reviewer-049",
            "note": "Clause confirmed from archive evidence.",
        },
    ).get_response(app)
    assert confirmation_response.status_code == 200
    assert confirmation_response.json["confirmation"]["reviewer"] == "reviewer-049"
    stored_receipt = app.registry.get(receipt_id)
    assert (
        stored_receipt.field("encoding_note#0").confirmed_clause_id == CLAUSE_ENCODING
    )

    invalid_clause_response = Request.blank(
        f"/_internal/form-receipts/{receipt_id}/clause-confirmation",
        method="POST",
        headers={"X-Review-Role": "reviewer"},
        json={"field_id": "encoding_note#0", "clause_id": "NOT-A-CLAUSE"},
    ).get_response(app)
    assert invalid_clause_response.status_code == 400
    assert invalid_clause_response.json["errors"][0]["code"] == (
        "CLAUSE_CONFIRMATION_ERROR"
    )


def test_middleware_continues_valid_form_and_exposes_receipt():
    seen = {}

    def downstream(environ, start_response):
        request = Request(environ)
        seen["post_name"] = request.POST["name"]
        seen["receipt_id"] = environ["webob.form_receipt"].receipt_id
        response = Response(json={"ok": True})
        return response(environ, start_response)

    middleware = form_receipt.FormReceiptMiddleware(downstream)
    request = Request.blank("/submit", POST={"name": "Ada"})
    response = request.get_response(middleware)

    assert response.status_code == 200
    assert response.json == {"ok": True}
    assert response.headers["X-Form-Receipt-Id"] == seen["receipt_id"]
    assert seen["post_name"] == "Ada"


def test_urlencoded_encoding_failure_and_undecodable_name_identity():
    request = Request.blank(
        "/submit",
        POST=b"display_field=ok&bad_note=%FF%FE&display_field=second",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    catalog = form_receipt.FormCatalog(
        [form_receipt.FieldBinding("bad_note", "坏值", CLAUSE_ENCODING)]
    )
    archive = form_receipt.InMemoryControlledArchive()
    receipt = form_receipt.build_form_receipt(request, catalog=catalog, archive=archive)

    assert [field.field_id for field in receipt.fields] == [
        "display_field#0",
        "bad_note#0",
        "display_field#1",
    ]
    encoding_issue = receipt.field("bad_note#0").encoding_error
    assert encoding_issue["reason"] == "invalid start byte"
    assert archive.get(receipt.field("bad_note#0").archive.ref) == bytes([0xFF, 0xFE])
    assert request.POST.getall("display_field") == ["ok", "second"]

    bad_name_request = Request.blank(
        "/submit",
        POST=b"%FF=value",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    bad_name_receipt = form_receipt.build_form_receipt(bad_name_request)
    field = bad_name_receipt.fields[0]
    assert field.field_id.startswith("raw-name-")
    assert field.encoding_error["encoding"] == "utf-8"
    assert bad_name_receipt.error_issues[0].code == ("FIELD_NAME_ENCODING_ERROR")


def test_filesystem_archive_uses_controlled_permissions_and_roundtrip(tmp_path):
    archive = form_receipt.FileSystemControlledArchive(tmp_path / "controlled")
    record = archive.put(
        receipt_id="receipt-permissions",
        field_id="supporting_file#0",
        sequence=4,
        data=FILE_VALUE,
        media_type="application/pdf",
    )

    assert archive.get(record.ref) == FILE_VALUE
    receipt_dir = tmp_path / "controlled" / "receipt-permissions"
    stored_file = next(receipt_dir.iterdir())
    assert stored_file.stat().st_mode & 0o777 == 0o600
    assert (tmp_path / "controlled").stat().st_mode & 0o777 == 0o700
    assert receipt_dir.stat().st_mode & 0o777 == 0o700


def test_malformed_multipart_returns_safe_parse_error():
    app = form_receipt.FormReceiptApplication()
    request = Request.blank(
        "/submit",
        POST=b"--broken-boundary" + CRLF + b"not a complete part",
        headers={"Content-Type": "multipart/form-data; boundary=broken-boundary"},
    )
    response = request.get_response(app)
    assert response.status_code == 400
    assert response.json["errors"][0]["code"] == "FORM_PARSE_ERROR"


def test_form_validation_alias_and_package_export_are_same_api():
    assert AliasFormReceipt is form_receipt.FormReceipt
    assert webob.FormReceipt is form_receipt.FormReceipt
    assert webob.build_form_receipt is form_receipt.build_form_receipt

    request = Request.blank("/submit", POST={"name": "Ada"})
    receipt = request.form_validation_receipt()
    assert receipt.public_report()["status"] == "valid"
    assert request.POST["name"] == "Ada"


def test_receipt_registry_stores_and_returns_receipt():
    registry = form_receipt.ReceiptRegistry()
    receipt = form_receipt.FormReceipt(
        receipt_id="registry-049",
        created_at="2026-12-05T00:00:00Z",
        media_type=form_receipt.FORM_URLENCODED,
        charset="utf-8",
    )
    assert registry.add(receipt) is receipt
    assert registry.get("registry-049") is receipt
    assert registry.get("missing") is None
