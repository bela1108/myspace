from datetime import date, datetime, timedelta, timezone

from webob import Request, Response
from webob.datetime_utils import (
    PRECISION_DAY,
    PRECISION_SECOND,
    UNCERTAIN,
    ConditionalDate,
    date_evidence_interval,
    evaluate_unmodified_since,
    is_unmodified_since,
    serialize_date,
)

SHANGHAI = timezone(timedelta(hours=8))
UTC = timezone.utc

DAY = date(2026, 12, 7)
INITIAL_SHANGHAI = datetime(2026, 12, 7, 9, 0, tzinfo=SHANGHAI)
INITIAL_GMT = "Mon, 07 Dec 2026 01:00:00 GMT"
DAY_START_UTC = datetime(2026, 12, 6, 16, 0, tzinfo=UTC)
DAY_END_UTC = datetime(2026, 12, 7, 16, 0, tzinfo=UTC)


def test_serialize_date_normalizes_aware_timezone():
    assert serialize_date(INITIAL_SHANGHAI) == INITIAL_GMT
    assert serialize_date(datetime(2026, 12, 7, 1, 0, tzinfo=UTC)) == INITIAL_GMT
    assert serialize_date(datetime(2026, 12, 7, 1, 0)) == INITIAL_GMT


def test_request_if_unmodified_since_is_conditional_second_evidence():
    request = Request.blank("/archive", headers={"If-Unmodified-Since": INITIAL_GMT})

    condition = request.if_unmodified_since
    assert isinstance(condition, ConditionalDate)
    assert condition.precision == PRECISION_SECOND
    assert condition == datetime(2026, 12, 7, 1, 0, tzinfo=UTC)

    request.if_unmodified_since = INITIAL_SHANGHAI
    assert request.headers["If-Unmodified-Since"] == INITIAL_GMT


def test_day_evidence_interval_uses_registry_timezone():
    start, end = date_evidence_interval(DAY, PRECISION_DAY, timezone=SHANGHAI)
    assert start == DAY_START_UTC
    assert end == DAY_END_UTC

    first_change = datetime(2026, 12, 7, 9, 30, tzinfo=SHANGHAI)
    second_change = datetime(2026, 12, 7, 18, 0, tzinfo=SHANGHAI)
    assert start <= first_change.astimezone(UTC) < end
    assert start <= second_change.astimezone(UTC) < end


def test_day_evidence_timezone_overrides_roundtripped_utc_datetime():
    # A Response Last-Modified header is parsed back as UTC, while the
    # registry's day precision remains expressed in its local timezone.
    roundtripped_utc = datetime(2026, 12, 7, 10, 0, tzinfo=UTC)
    start, end = date_evidence_interval(
        roundtripped_utc, PRECISION_DAY, timezone=SHANGHAI
    )
    assert start == DAY_START_UTC
    assert end == DAY_END_UTC


def test_day_precision_rejects_two_changes_on_same_day():
    first_condition = INITIAL_SHANGHAI
    assert (
        evaluate_unmodified_since(
            DAY, first_condition, PRECISION_DAY, timezone=SHANGHAI
        )
        == UNCERTAIN
    )
    assert (
        is_unmodified_since(DAY, first_condition, PRECISION_DAY, timezone=SHANGHAI)
        is False
    )

    day_start_condition = datetime(2026, 12, 7, 0, 0, tzinfo=SHANGHAI)
    assert (
        is_unmodified_since(DAY, day_start_condition, PRECISION_DAY, timezone=SHANGHAI)
        is False
    )

    next_day_start = datetime(2026, 12, 8, 0, 0, tzinfo=SHANGHAI)
    assert (
        is_unmodified_since(DAY, next_day_start, PRECISION_DAY, timezone=SHANGHAI)
        is True
    )


def test_second_precision_keeps_exact_old_path():
    modified_shanghai = datetime(2026, 12, 7, 9, 0, tzinfo=SHANGHAI)
    condition_utc = datetime(2026, 12, 7, 1, 0, tzinfo=UTC)

    assert (
        is_unmodified_since(modified_shanghai, condition_utc, PRECISION_SECOND) is True
    )
    assert (
        is_unmodified_since(
            modified_shanghai - timedelta(seconds=1),
            condition_utc,
            PRECISION_SECOND,
        )
        is True
    )
    assert (
        is_unmodified_since(
            modified_shanghai + timedelta(seconds=1),
            condition_utc,
            PRECISION_SECOND,
        )
        is False
    )


def test_conditional_date_method_matches_resource_evidence():
    condition = ConditionalDate.parse(INITIAL_GMT)
    assert condition.allows_resource(DAY, PRECISION_DAY, timezone=SHANGHAI) is False
    assert (
        condition.matches(datetime(2026, 12, 7, 1, 0, tzinfo=UTC), PRECISION_SECOND)
        is True
    )


class ArchiveRecord:
    def __init__(self, content, etag, modified, precision, timezone=None):
        self.content = content
        self.etag = etag
        self.modified = modified
        self.precision = precision
        self.timezone = timezone

    def preconditions_allowed(self, request):
        if request.environ.get("HTTP_IF_MATCH"):
            if self.etag not in request.if_match:
                return False

        if request.if_unmodified_since is not None:
            allowed = request.if_unmodified_since_allows(
                self.modified, self.precision, timezone=self.timezone
            )
            if allowed is False:
                return False

        return True


def make_archive_gateway(archives):
    def gateway(environ, start_response):
        request = Request(environ)
        archive = archives[request.path_info]

        if request.method == "PUT":
            if not archive.preconditions_allowed(request):
                error = Response(
                    status=412,
                    headerlist=[
                        ("Content-Type", "text/plain; charset=utf-8"),
                        ("Content-Length", "19"),
                        ("ETag", f'"{archive.etag}"'),
                        ("Last-Modified", serialize_date(archive.modified)),
                    ],
                    body=b"Precondition Failed",
                )
                return error(environ, start_response)

            archive.content = request.body
            archive.etag = "stable-v3"
            return Response(b"stored", status=200)(environ, start_response)

        response = Response(
            archive.content,
            conditional_response=True,
            etag=archive.etag,
            last_modified=archive.modified,
            last_modified_precision=archive.precision,
            last_modified_timezone=archive.timezone,
        )
        return response(environ, start_response)

    return gateway


def test_day_precision_archive_cannot_be_overwritten_and_content_survives():
    day_archive = ArchiveRecord(
        b"annotated-v1",
        "v1",
        INITIAL_SHANGHAI,
        PRECISION_SECOND,
        SHANGHAI,
    )
    # Two later edits happen on the same calendar day. The legacy registry
    # retains only day-level evidence for the final record.
    day_archive.content = b"annotated-v2"
    day_archive.etag = "v2"
    day_archive.modified = datetime(2026, 12, 7, 9, 30, tzinfo=SHANGHAI)
    day_archive.precision = PRECISION_DAY
    day_archive.content = b"annotated-v3"
    day_archive.etag = "v3"
    day_archive.modified = datetime(2026, 12, 7, 18, 0, tzinfo=SHANGHAI)

    gateway = make_archive_gateway({"/archives/day": day_archive})

    stale_put = Request.blank(
        "/archives/day",
        method="PUT",
        headers={
            "If-Match": '"v1"',
            "If-Unmodified-Since": INITIAL_GMT,
        },
        body=b"external-overwrite",
    )
    response = stale_put.get_response(gateway)
    assert response.status_code == 412
    assert day_archive.content == b"annotated-v3"
    assert day_archive.etag == "v3"

    matching_etag_put = Request.blank(
        "/archives/day",
        method="PUT",
        headers={
            "If-Match": '"v3"',
            "If-Unmodified-Since": INITIAL_GMT,
        },
        body=b"another-overwrite",
    )
    response = matching_etag_put.get_response(gateway)
    assert response.status_code == 412
    assert response.body == b"Precondition Failed"
    assert response.headers["ETag"] == '"v3"'
    assert day_archive.content == b"annotated-v3"

    head_request = Request.blank(
        "/archives/day",
        method="HEAD",
        headers={"If-Unmodified-Since": INITIAL_GMT},
    )
    head_response = head_request.get_response(gateway)
    assert head_response.status_code == 412
    assert head_response.body == b""
    assert day_archive.content == b"annotated-v3"


def test_second_precision_archive_accepts_matching_etag_and_ims():
    precise_archive = ArchiveRecord(
        b"stable-v2",
        "stable-v2",
        datetime(2026, 12, 7, 1, 0, tzinfo=UTC),
        PRECISION_SECOND,
    )
    gateway = make_archive_gateway({"/archives/precise": precise_archive})

    put_request = Request.blank(
        "/archives/precise",
        method="PUT",
        headers={
            "If-Match": '"stable-v2"',
            "If-Unmodified-Since": INITIAL_GMT,
        },
        body=b"stable-v3",
    )
    put_response = put_request.get_response(gateway)
    assert put_response.status_code == 200
    assert precise_archive.content == b"stable-v3"
    assert precise_archive.etag == "stable-v3"

    head_request = Request.blank(
        "/archives/precise",
        method="HEAD",
        headers={"If-None-Match": '"stable-v3"'},
    )
    head_response = head_request.get_response(gateway)
    assert head_response.status_code == 304
    assert head_response.body == b""
    assert head_response.headers["ETag"] == '"stable-v3"'
    assert head_response.headers["Last-Modified"] == INITIAL_GMT
    assert precise_archive.content == b"stable-v3"


def test_response_conditional_app_accepts_second_precision_preconditions():
    request = Request.blank(
        "/archive",
        method="PUT",
        headers={
            "If-Match": '"v2"',
            "If-Unmodified-Since": INITIAL_GMT,
        },
    )
    response = Response(
        b"current",
        conditional_response=True,
        etag="v2",
        last_modified=datetime(2026, 12, 7, 1, 0, tzinfo=UTC),
    )

    result = request.get_response(response)
    assert result.status_code == 200
    assert result.body == b"current"


def test_response_conditional_app_day_precision_412_for_head():
    request = Request.blank(
        "/archive",
        method="HEAD",
        headers={
            "If-Match": '"v3"',
            "If-Unmodified-Since": INITIAL_GMT,
        },
    )
    response = Response(
        b"archive-v3",
        conditional_response=True,
        etag="v3",
        last_modified=datetime(2026, 12, 7, 18, 0, tzinfo=SHANGHAI),
        last_modified_precision=PRECISION_DAY,
        last_modified_timezone=SHANGHAI,
    )

    result = request.get_response(response)
    assert result.status_code == 412
    assert result.body == b""
    assert result.headers["ETag"] == '"v3"'
    assert result.headers["Last-Modified"] == "Mon, 07 Dec 2026 10:00:00 GMT"


def test_response_infers_day_precision_from_conditional_date():
    request = Request.blank(
        "/archive",
        method="HEAD",
        headers={"If-Unmodified-Since": INITIAL_GMT},
    )
    response = Response(
        b"archive-v3",
        conditional_response=True,
        etag="v3",
        last_modified=ConditionalDate(DAY, precision=PRECISION_DAY),
    )

    result = request.get_response(response)
    assert result.status_code == 412
    assert result.body == b""
