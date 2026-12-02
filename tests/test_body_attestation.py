from io import BytesIO

from webob import Request


class UnseekableInput:
    def __init__(self, data):
        self.data = data
        self.position = 0
        self.read_count = 0

    def read(self, size=-1):
        self.read_count += 1

        if size < 0:
            size = len(self.data) - self.position

        chunk = self.data[self.position : self.position + size]
        self.position += len(chunk)

        return chunk


def test_attested_copies_are_independent():
    req = Request.blank("/", method="POST", body=b"original")

    assert req.attest_body()

    first = req.copy()
    second = req.copy()

    first.body = b"replacement"

    assert not first.is_body_attested
    assert second.is_body_attested
    assert second.body_attestation == req.body_attestation
    assert second.body_file.read() == b"original"
    assert second.body_file_copy.read() == b"original"


def test_unknown_length_is_not_consumed_or_attested():
    body_file = UnseekableInput(b"chunked")
    req = Request(
        {
            "REQUEST_METHOD": "POST",
            "wsgi.input": body_file,
            "wsgi.input_terminated": True,
        }
    )

    assert req.body_attestation is None
    assert req.is_body_attested is False
    assert body_file.read_count == 0

    assert req.attest_body() is False
    assert body_file.read_count == 0


def test_known_length_unseekable_body_is_made_rewindable():
    req = Request(
        {
            "REQUEST_METHOD": "POST",
            "wsgi.input": UnseekableInput(b"payload"),
            "CONTENT_LENGTH": "7",
        }
    )

    assert req.attest_body()
    assert req.body_file.read() == b"payload"
    assert req.rewind_body()
    assert req.body_file.read() == b"payload"


def test_replacing_body_or_body_file_invalidates_attestation():
    req = Request.blank("/", method="POST", body=b"body")
    assert req.attest_body()

    req.body_file = BytesIO(b"body")
    assert not req.is_body_attested

    req.content_length = 4
    assert req.attest_body()

    req.body = b"body"
    assert not req.is_body_attested


def test_post_cache_is_rechecked_against_current_body():
    req = Request.blank(
        "/",
        method="POST",
        content_type="application/x-www-form-urlencoded",
        body=b"a=1&a=2",
    )

    assert list(req.POST.items()) == [("a", "1"), ("a", "2")]
    assert req.attest_body()
    assert list(req.POST.items()) == [("a", "1"), ("a", "2")]

    req.body = b"a=3"

    assert list(req.POST.items()) == [("a", "3")]
    assert not req.is_body_attested


def test_large_attested_body_copy_remains_readable():
    body = b"x" * (Request.request_body_tempfile_limit + 1)
    req = Request.blank("/", method="POST", body=body)

    assert req.attest_body()
    copied = req.copy()

    assert copied.is_body_attested
    assert copied.body_file.read() == body
