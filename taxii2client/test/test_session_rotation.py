from concurrent.futures import ThreadPoolExecutor
import importlib
import threading

import pytest
import requests
import requests.structures

from taxii2client import MEDIA_TYPE_STIX_V20, MEDIA_TYPE_TAXII_V20, MEDIA_TYPE_TAXII_V21
from taxii2client.common import _HTTPConnection
from taxii2client.exceptions import (
    InvalidArgumentsError, SessionClosedError, SessionExpiredError
)

DISCOVERY_URL = "https://example.com/taxii2/"
API_ROOT_URL = "https://example.com/api1/"
COLLECTIONS_URL = API_ROOT_URL + "collections/"
COLLECTION_ID = "91a7b528-80eb-42ed-a74d-c6fbd5a26116"
COLLECTION_URL = COLLECTIONS_URL + COLLECTION_ID + "/"
OBJECTS_URL = COLLECTION_URL + "objects/"

MEDIA_TYPE_STIX_V21 = "application/stix+json;version=2.1"


class InMemoryAuth(object):
    def __init__(self, token):
        self.token = token

    def __call__(self, request):
        request.headers["Authorization"] = "Token {}".format(self.token)
        return request


class InMemoryResponse(object):
    def __init__(self, url, payload, content_type, status_code=200):
        self.url = url
        self.request = type("Request", (), {"url": url})()
        self.headers = requests.structures.CaseInsensitiveDict({
            "Content-Type": content_type
        })
        self.status_code = status_code
        self._payload = payload

    def json(self):
        return dict(self._payload)

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.exceptions.HTTPError(
                "HTTP {}".format(self.status_code), response=self
            )


class InMemoryTransport(object):
    def __init__(self, token, version):
        self.version = version
        self.current_token = "Token {}".format(token)
        self.lock = threading.Lock()
        self.in_flight_tokens = set()
        self.requests = []
        self.delayed_url = None
        self.request_started = threading.Event()
        self.release_request = threading.Event()

    @property
    def taxii_media_type(self):
        if self.version == "2.0":
            return MEDIA_TYPE_TAXII_V20
        return MEDIA_TYPE_TAXII_V21

    @property
    def stix_media_type(self):
        if self.version == "2.0":
            return MEDIA_TYPE_STIX_V20
        return MEDIA_TYPE_STIX_V21

    @property
    def object_media_type(self):
        if self.version == "2.0":
            return self.stix_media_type
        return self.taxii_media_type

    def rotate(self, token):
        with self.lock:
            self.current_token = "Token {}".format(token)

    def request(self, method, url, headers=None, params=None, **kwargs):
        headers = requests.structures.CaseInsensitiveDict(headers or {})
        token = headers.get("Authorization")

        with self.lock:
            is_active_token = (
                token == self.current_token or token in self.in_flight_tokens
            )
            self.requests.append({
                "method": method,
                "url": url,
                "token": token
            })

        if url == self.delayed_url:
            with self.lock:
                self.in_flight_tokens.add(token)
            self.request_started.set()
            self.release_request.wait(timeout=5)

        try:
            if not is_active_token:
                return InMemoryResponse(
                    url, {"error": "unapproved credential"},
                    "application/json", status_code=401
                )
            return self._respond(url)
        finally:
            with self.lock:
                self.in_flight_tokens.discard(token)

    def _respond(self, url):
        if url == DISCOVERY_URL:
            return InMemoryResponse(url, {
                "title": "Memory Server",
                "api_roots": [API_ROOT_URL]
            }, self.taxii_media_type)

        if url == API_ROOT_URL:
            return InMemoryResponse(url, {
                "title": "Memory API Root",
                "versions": [self.taxii_media_type],
                "max_content_length": 1024
            }, self.taxii_media_type)

        if url == COLLECTIONS_URL:
            return InMemoryResponse(url, {
                "collections": [self.collection_payload()]
            }, self.taxii_media_type)

        if url == COLLECTION_URL:
            return InMemoryResponse(
                url, self.collection_payload(), self.taxii_media_type
            )

        if url == OBJECTS_URL:
            return InMemoryResponse(url, {
                "objects": [{
                    "type": "indicator",
                    "id": "indicator--memory"
                }]
            }, self.object_media_type)

        return InMemoryResponse(
            url, {"error": "unknown endpoint"}, "application/json", 404
        )

    def collection_payload(self):
        return {
            "id": COLLECTION_ID,
            "title": "Memory Collection",
            "can_read": True,
            "can_write": False,
            "media_types": [self.stix_media_type]
        }


class InMemorySession(object):
    def __init__(self, transport):
        self.transport = transport
        self.auth = None
        self.closed = False

    def _authenticate(self, url, headers):
        request = type("Request", (), {
            "url": url,
            "headers": requests.structures.CaseInsensitiveDict(headers or {})
        })()
        if self.auth:
            self.auth(request)
        return request.headers

    def get(self, url, headers=None, params=None, **kwargs):
        headers = self._authenticate(url, headers)
        return self.transport.request("GET", url, headers, params, **kwargs)

    def post(self, url, headers=None, params=None, **kwargs):
        headers = self._authenticate(url, headers)
        return self.transport.request("POST", url, headers, params, **kwargs)

    def delete(self, url, headers=None, params=None, **kwargs):
        headers = self._authenticate(url, headers)
        return self.transport.request("DELETE", url, headers, params, **kwargs)

    def close(self):
        self.closed = True


def make_connection(transport, token, version):
    session = InMemorySession(transport)
    connection = _HTTPConnection(
        auth=InMemoryAuth(token), version=version, session=session
    )
    return connection, session


def load_version(version):
    return importlib.import_module("taxii2client.{}".format(version))


@pytest.mark.parametrize("module_name,version", [("v20", "2.0"), ("v21", "2.1")])
def test_replace_session_updates_nested_handles_and_retires_old(module_name, version):
    module = load_version(module_name)
    transport = InMemoryTransport("shift-one", version)
    old_conn, old_session = make_connection(transport, "shift-one", version)
    new_conn, new_session = make_connection(transport, "shift-two", version)

    api_root = module.ApiRoot(API_ROOT_URL, conn=old_conn)
    api_root.refresh_collections()
    collection = api_root.collections[0]
    report_before_rotation = collection.get_objects()

    transport.rotate("shift-two")
    old_connections = api_root.replace_session(new_conn, close_old=False)

    assert old_connections == (old_conn,)
    assert collection._conn is new_conn
    assert report_before_rotation["objects"][0]["id"] == "indicator--memory"
    assert collection.title == "Memory Collection"

    report_after_rotation = collection.get_objects()
    assert report_after_rotation["objects"][0]["id"] == "indicator--memory"
    assert transport.requests[-1]["token"] == "Token shift-two"

    new_collection = module.Collection(
        COLLECTION_URL, conn=new_conn,
        collection_info=transport.collection_payload()
    )
    assert new_collection.get_objects()["objects"]

    assert old_conn.retired is True
    assert old_conn.closed is False
    assert old_session.closed is False
    with pytest.raises(SessionExpiredError):
        old_conn.get(OBJECTS_URL)

    old_conn.close()
    assert old_session.closed is True
    assert new_session.closed is False
    new_conn.close()
    assert new_session.closed is True


@pytest.mark.parametrize("module_name,version", [("v20", "2.0"), ("v21", "2.1")])
def test_replace_session_waits_for_in_flight_request_before_close(module_name, version):
    module = load_version(module_name)
    transport = InMemoryTransport("shift-one", version)
    transport.delayed_url = OBJECTS_URL
    old_conn, old_session = make_connection(transport, "shift-one", version)
    new_conn, new_session = make_connection(transport, "shift-two", version)

    api_root = module.ApiRoot(API_ROOT_URL, conn=old_conn)
    api_root.refresh_collections()
    collection = api_root.collections[0]

    with ThreadPoolExecutor(max_workers=2) as executor:
        request_future = executor.submit(collection.get_objects)
        transport.request_started.wait(timeout=2)

        transport.rotate("shift-two")
        replace_future = executor.submit(
            api_root.replace_session, new_conn, close_old=True
        )

        threading.Event().wait(0.05)
        assert replace_future.running()
        assert old_conn.closed is False

        transport.release_request.set()
        report = request_future.result(timeout=2)
        old_connections = replace_future.result(timeout=2)

    assert report["objects"][0]["id"] == "indicator--memory"
    assert transport.requests[-2]["token"] == "Token shift-one"
    assert old_connections == (old_conn,)
    assert old_conn.closed is True
    assert old_session.closed is True
    assert new_session.closed is False

    assert collection._conn is new_conn
    collection.get_objects()
    assert transport.requests[-1]["token"] == "Token shift-two"
    with pytest.raises(SessionClosedError):
        old_conn.get(OBJECTS_URL)


@pytest.mark.parametrize("module_name,version", [("v20", "2.0"), ("v21", "2.1")])
def test_replace_session_rejects_invalid_replacement(module_name, version):
    module = load_version(module_name)
    transport = InMemoryTransport("shift-one", version)
    old_conn, _ = make_connection(transport, "shift-one", version)
    api_root = module.ApiRoot(API_ROOT_URL, conn=old_conn)

    with pytest.raises(InvalidArgumentsError):
        api_root.replace_session(old_conn)

    other_version = "2.1" if version == "2.0" else "2.0"
    other_transport = InMemoryTransport("shift-two", other_version)
    other_conn, _ = make_connection(
        other_transport, "shift-two", other_version
    )
    with pytest.raises(InvalidArgumentsError):
        api_root.replace_session(other_conn)

    other_conn.close()
    with pytest.raises(SessionClosedError):
        api_root.replace_session(other_conn)


@pytest.mark.parametrize("module_name,version", [("v20", "2.0"), ("v21", "2.1")])
def test_replace_session_from_server_updates_nested_api_root(module_name, version):
    module = load_version(module_name)
    transport = InMemoryTransport("shift-one", version)
    old_server_conn, old_server_session = make_connection(
        transport, "shift-one", version
    )
    old_root_conn, old_root_session = make_connection(
        transport, "shift-one", version
    )
    new_conn, new_session = make_connection(transport, "shift-two", version)

    server = module.Server(DISCOVERY_URL, conn=old_server_conn)
    server.refresh()
    api_root = server.api_roots[0]
    api_root._conn = old_root_conn
    old_root_conn._register_endpoint(api_root)

    transport.rotate("shift-two")
    old_connections = server.replace_session(new_conn)

    assert set(old_connections) == {old_server_conn, old_root_conn}
    assert server._conn is new_conn
    assert api_root._conn is new_conn
    assert old_server_session.closed is True
    assert old_root_session.closed is True
    assert new_session.closed is False

    with pytest.raises(SessionClosedError):
        old_root_conn.get(API_ROOT_URL)
