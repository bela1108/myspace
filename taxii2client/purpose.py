"""Purpose-preserving handoff adapters for TAXII collection ingestion.

The TAXII client implements the protocol.  This module adds a transport-
agnostic ingestion contract for deployments that pull several collections from
one service but must keep product usage separate at collection, pagination,
and archive handoffs.

Every received object is retained as an immutable event receipt.  Archive
material summaries may be deduplicated by content digest, while the purpose
and collection binding attached to each receipt remains separate.  The general
sample index only accepts receipts whose product policy explicitly permits
that destination.
"""

from __future__ import absolute_import

import json
import re
import uuid
from datetime import datetime, timezone
from hashlib import sha256
from urllib.parse import unquote, urlsplit, urlunsplit

from .exceptions import (
    EntryIdentityError,
    InvalidArgumentsError,
    PageFetchError,
    PaginationError,
    PaginationLoopError,
    PurposeViolationError,
)


PURPOSE_EVENT_PROCESSING = "event_processing"
PURPOSE_GENERAL_SAMPLE_LIBRARY = "general_sample_library"

DESTINATION_EVENT_STORE = "event_store"
DESTINATION_ARCHIVE = "archive"
DESTINATION_GENERAL_SAMPLE_INDEX = "general_sample_index"

DEFAULT_ALLOWED_DESTINATIONS = {
    PURPOSE_EVENT_PROCESSING: frozenset(
        [DESTINATION_EVENT_STORE, DESTINATION_ARCHIVE]
    ),
    PURPOSE_GENERAL_SAMPLE_LIBRARY: frozenset(
        [
            DESTINATION_EVENT_STORE,
            DESTINATION_ARCHIVE,
            DESTINATION_GENERAL_SAMPLE_INDEX,
        ]
    ),
}

_COLLECTION_ID_RE = re.compile(r"/collections/([^/?#]+)")


def utc_now_iso():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def sha256_bytes(data):
    if isinstance(data, str):
        data = data.encode("utf-8")
    return sha256(bytes(data)).hexdigest()


def coerce_bytes(value):
    if isinstance(value, str):
        return value.encode("utf-8")
    return bytes(value)


def canonical_json_bytes(value):
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def ensure_trailing_slash(url):
    text = str(url or "")
    return text if text.endswith("/") else text + "/"


def normalize_entry_url(url):
    if not url:
        return ""
    parsed = urlsplit(str(url).strip())
    scheme = (parsed.scheme or "https").lower()
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = "[{}]".format(host)
    port = parsed.port
    if port and not (
        (scheme == "http" and port == 80)
        or (scheme == "https" and port == 443)
    ):
        netloc = "{}:{}".format(host, port)
    else:
        netloc = host
    path = parsed.path or "/"
    if len(path) > 1 and path.endswith("/"):
        path = path[:-1]
    return urlunsplit((scheme, netloc, path, "", ""))


def collection_id_from_url(url):
    if not url:
        return None
    match = _COLLECTION_ID_RE.search(str(url))
    return unquote(match.group(1)) if match else None


def response_bytes(response):
    content = getattr(response, "content", None)
    if content is None:
        read = getattr(response, "read", None)
        if callable(read):
            content = read()
    if content is None:
        return b""
    if isinstance(content, str):
        return content.encode("utf-8")
    return bytes(content)


def response_json(response):
    json_method = getattr(response, "json", None)
    if callable(json_method):
        try:
            return json_method()
        except (ValueError, TypeError):
            pass
    raw = response_bytes(response)
    if not raw:
        return None
    try:
        return json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None


def header_value(headers, name, default=None):
    if headers is None:
        return default
    getter = getattr(headers, "get", None)
    if callable(getter):
        value = getter(name)
        if value is not None:
            return value
    try:
        items = headers.items()
    except AttributeError:
        return default
    wanted = name.lower()
    for key, value in items:
        if str(key).lower() == wanted:
            return value
    return default


class PurposePolicy(object):
    """Allowed destinations for one product purpose."""

    def __init__(self, purpose, allowed_destinations=None):
        self.purpose = purpose
        if allowed_destinations is None:
            allowed_destinations = DEFAULT_ALLOWED_DESTINATIONS.get(purpose)
        if allowed_destinations is None:
            raise InvalidArgumentsError(
                "Unknown product purpose: {!r}".format(purpose)
            )
        self.allowed_destinations = frozenset(allowed_destinations)

    def allows(self, destination):
        return destination in self.allowed_destinations

    def to_dict(self):
        return {
            "purpose": self.purpose,
            "allowed_destinations": sorted(self.allowed_destinations),
        }


class NameChange(object):
    """A stable collection identity with a changed display title."""

    def __init__(self, old_title, new_title, source, changed_at=None):
        self.old_title = old_title
        self.new_title = new_title
        self.source = source
        self.changed_at = changed_at or utc_now_iso()

    def to_dict(self):
        return {
            "old_title": self.old_title,
            "new_title": self.new_title,
            "source": self.source,
            "changed_at": self.changed_at,
        }


class CollectionBinding(object):
    """Product-purpose identity bound to one stable TAXII collection entry."""

    def __init__(self, collection_id, entry_url, purpose, title=None,
                 allowed_destinations=None, aliases=(), registered_at=None):
        if not collection_id:
            raise InvalidArgumentsError("A collection id is required.")
        if not entry_url:
            raise InvalidArgumentsError("A collection entry URL is required.")
        self.collection_id = str(collection_id)
        self.entry_url = ensure_trailing_slash(entry_url)
        self.entry_key = normalize_entry_url(self.entry_url)
        self.policy = PurposePolicy(purpose, allowed_destinations)
        self.purpose = self.policy.purpose
        self.title = title or self.collection_id
        self.aliases = tuple(
            normalize_entry_url(alias) for alias in aliases if alias
        )
        self.name_history = []
        self.registered_at = registered_at or utc_now_iso()

    @property
    def allowed_destinations(self):
        return self.policy.allowed_destinations

    @property
    def objects_url(self):
        return self.entry_url + "objects/"

    def allows(self, destination):
        return self.policy.allows(destination)

    def add_alias(self, url):
        key = normalize_entry_url(url)
        if key and key not in self.aliases and key != self.entry_key:
            self.aliases = self.aliases + (key,)
        return key

    def rename(self, new_title, source="collection_refresh", changed_at=None):
        if new_title is None:
            return None
        new_title = str(new_title).strip()
        if not new_title or new_title == self.title:
            return None
        change = NameChange(
            self.title, new_title, source, changed_at=changed_at
        )
        self.name_history.append(change)
        self.title = new_title
        return change

    def matches_url(self, url):
        key = normalize_entry_url(url)
        if not key:
            return False
        if key == self.entry_key or key in self.aliases:
            return True
        return collection_id_from_url(url) == self.collection_id

    def to_dict(self):
        return {
            "collection_id": self.collection_id,
            "entry_url": self.entry_url,
            "title": self.title,
            "purpose": self.purpose,
            "allowed_destinations": sorted(self.allowed_destinations),
            "aliases": list(self.aliases),
            "name_history": [change.to_dict() for change in self.name_history],
            "registered_at": self.registered_at,
        }


class CollectionRegistry(object):
    """Registry of purpose bindings keyed by stable collection identity."""

    def __init__(self):
        self._bindings = {}

    def register(self, binding, replace=False):
        existing = self._bindings.get(binding.collection_id)
        if existing is not None and not replace and existing is not binding:
            raise InvalidArgumentsError(
                "Collection {} is already bound to purpose {!r}".format(
                    binding.collection_id, existing.purpose
                )
            )
        self._bindings[binding.collection_id] = binding
        return binding

    def register_collection(self, collection, purpose,
                            allowed_destinations=None, aliases=()):
        collection_id = getattr(collection, "id", None)
        if collection_id is None and isinstance(collection, dict):
            collection_id = collection.get("id")
        url = getattr(collection, "url", None)
        if url is None and isinstance(collection, dict):
            url = collection.get("url") or collection.get("collection_url")
        title = getattr(collection, "title", None)
        if title is None and isinstance(collection, dict):
            title = collection.get("title")
        binding = CollectionBinding(
            collection_id=collection_id,
            entry_url=url,
            purpose=purpose,
            title=title,
            allowed_destinations=allowed_destinations,
            aliases=aliases,
        )
        return self.register(binding)

    def get(self, collection_id):
        try:
            return self._bindings[str(collection_id)]
        except KeyError:
            raise EntryIdentityError(
                "No purpose binding registered for collection {!r}".format(
                    collection_id
                )
            )

    def resolve(self, url):
        for binding in self._bindings.values():
            if binding.matches_url(url):
                return binding
        raise EntryIdentityError(
            "Response entry {!r} does not match a registered collection".format(
                url
            )
        )

    def observe(self, collection):
        collection_id = getattr(collection, "id", None)
        if collection_id is None and isinstance(collection, dict):
            collection_id = collection.get("id")
        binding = self.get(collection_id)
        url = getattr(collection, "url", None)
        if url is None and isinstance(collection, dict):
            url = collection.get("url")
        if url and not binding.matches_url(url):
            raise EntryIdentityError(
                "Refreshed collection {} moved from {} to {}".format(
                    binding.collection_id, binding.entry_url, url
                )
            )
        title = getattr(collection, "title", None)
        if title is None and isinstance(collection, dict):
            title = collection.get("title")
        return binding.rename(title, source="collection_metadata_refresh")

    def bindings(self):
        return list(self._bindings.values())


class CollectionAdapter(object):
    """Collection handoff that binds a TAXII Collection to product purpose."""

    def __init__(self, collection, purpose, registry=None,
                 allowed_destinations=None, aliases=()):
        self.collection = collection
        self.registry = registry or CollectionRegistry()
        self.binding = self.registry.register_collection(
            collection,
            purpose,
            allowed_destinations=allowed_destinations,
            aliases=aliases,
        )

    def refresh_metadata(self):
        return self.registry.observe(self.collection)

    def page_fetcher(self, pagination_mode="cursor"):
        def fetch_page(params):
            return self.collection.get_objects(**params)

        return fetch_page

    def ingest(self, pipeline, pagination_mode="cursor", page_size=50,
               requested_url=None, resume=None, gap=None):
        return pipeline.ingest_binding(
            self.binding,
            page_fetcher=self.page_fetcher(pagination_mode),
            pagination_mode=pagination_mode,
            page_size=page_size,
            requested_url=requested_url or self.binding.objects_url,
            resume=resume,
            gap=gap,
        )


class RedirectTrace(object):
    """Normalized redirect/history evidence for one page response."""

    def __init__(self, requested_url, final_url, chain=(), status_codes=(),
                 same_collection_id=None):
        self.requested_url = requested_url
        self.final_url = final_url
        self.chain = tuple(chain)
        self.status_codes = tuple(status_codes)
        self.same_collection_id = same_collection_id

    @property
    def redirected(self):
        return len(self.chain) > 1 or any(
            status in (301, 302, 303, 307, 308)
            for status in self.status_codes
        )

    def to_dict(self):
        return {
            "requested_url": self.requested_url,
            "final_url": self.final_url,
            "chain": list(self.chain),
            "status_codes": list(self.status_codes),
            "same_collection_id": self.same_collection_id,
            "redirected": self.redirected,
        }


def build_redirect_trace(response, requested_url=None):
    chain = []
    status_codes = []
    history = getattr(response, "history", None) or []
    for historical in history:
        historical_url = getattr(historical, "url", None)
        if historical_url:
            chain.append(str(historical_url))
        status = getattr(historical, "status_code", None)
        if status is not None:
            status_codes.append(int(status))

    explicit_chain = getattr(response, "redirect_chain", None) or ()
    for item in explicit_chain:
        if hasattr(item, "url"):
            chain.append(str(item.url))
        else:
            chain.append(str(item))

    final_url = getattr(response, "url", None) or requested_url or ""
    chain.append(str(final_url))
    status = getattr(response, "status_code", None)
    if status is not None:
        status_codes.append(int(status))

    normalized_chain = []
    for url in chain:
        if not normalized_chain or normalized_chain[-1] != url:
            normalized_chain.append(url)

    requested_id = collection_id_from_url(requested_url)
    final_id = collection_id_from_url(final_url)
    same_id = (
        requested_id is not None
        and final_id is not None
        and requested_id == final_id
    )
    return RedirectTrace(
        requested_url=requested_url or final_url,
        final_url=str(final_url),
        chain=tuple(normalized_chain),
        status_codes=tuple(status_codes),
        same_collection_id=same_id,
    )


class ObjectDelivery(object):
    """One extracted object at a pagination handoff."""

    def __init__(self, index, item, object_id, raw_bytes, digest, duplicate,
                 duplicate_key):
        self.index = index
        self.item = item
        self.object_id = object_id
        self.raw_bytes = raw_bytes
        self.content_sha256 = digest
        self.is_duplicate = duplicate
        self.duplicate_key = duplicate_key


class PageDelivery(object):
    """One fetched TAXII page with purpose and redirect evidence."""

    def __init__(self, page_number, params, response, data, raw_bytes,
                 objects, has_more, next_cursor, trace, same_entry,
                 repeated_page=False):
        self.page_number = page_number
        self.params = dict(params)
        self.response = response
        self.data = data
        self.raw_bytes = raw_bytes
        self.content_sha256 = sha256_bytes(raw_bytes)
        self.objects = objects
        self.has_more = has_more
        self.next_cursor = next_cursor
        self.redirect_trace = trace
        self.same_entry = same_entry
        self.repeated_page = repeated_page


class PageReceipt(object):
    """Append-only evidence for one raw page response."""

    def __init__(self, binding, page):
        self.page_id = "PAGE-{}".format(uuid.uuid4().hex)
        self.collection_id = binding.collection_id
        self.purpose = binding.purpose
        self.page_number = page.page_number
        self.params = dict(page.params)
        self.requested_url = page.redirect_trace.requested_url
        self.final_url = page.redirect_trace.final_url
        self.redirect_chain = page.redirect_trace.chain
        self.same_entry = page.same_entry
        self.raw_bytes = page.raw_bytes
        self.content_sha256 = page.content_sha256
        self.object_count = len(page.objects)
        self.received_at = utc_now_iso()

    def to_dict(self):
        return {
            "page_id": self.page_id,
            "collection_id": self.collection_id,
            "purpose": self.purpose,
            "page_number": self.page_number,
            "params": self.params,
            "requested_url": self.requested_url,
            "final_url": self.final_url,
            "redirect_chain": list(self.redirect_chain),
            "same_entry": self.same_entry,
            "content_sha256": self.content_sha256,
            "object_count": self.object_count,
            "received_at": self.received_at,
        }


class Receipt(object):
    """One original object intake bound to its product purpose."""

    def __init__(self, binding, page, obj):
        self.receipt_id = "RCPT-{}".format(uuid.uuid4().hex)
        self.collection_id = binding.collection_id
        self.collection_title = binding.title
        self.purpose = binding.purpose
        self.allowed_destinations = tuple(sorted(binding.allowed_destinations))
        self.page_number = page.page_number
        self.object_index = obj.index
        self.object_id = obj.object_id
        self.raw_bytes = bytes(obj.raw_bytes)
        self.content_sha256 = obj.content_sha256
        self.is_duplicate = obj.is_duplicate
        self.duplicate_key = obj.duplicate_key
        self.requested_url = page.redirect_trace.requested_url
        self.final_url = page.redirect_trace.final_url
        self.redirect_chain = page.redirect_trace.chain
        self.same_entry = page.same_entry
        self.received_at = utc_now_iso()

    def allows(self, destination):
        return destination in self.allowed_destinations

    def replay_bytes(self):
        return bytes(self.raw_bytes)

    def to_dict(self):
        return {
            "receipt_id": self.receipt_id,
            "collection_id": self.collection_id,
            "collection_title": self.collection_title,
            "purpose": self.purpose,
            "allowed_destinations": list(self.allowed_destinations),
            "page_number": self.page_number,
            "object_index": self.object_index,
            "object_id": self.object_id,
            "content_sha256": self.content_sha256,
            "is_duplicate": self.is_duplicate,
            "duplicate_key": self.duplicate_key,
            "requested_url": self.requested_url,
            "final_url": self.final_url,
            "redirect_chain": list(self.redirect_chain),
            "same_entry": self.same_entry,
            "received_at": self.received_at,
        }


class EventStore(object):
    """Append-only event library used to replay every original receipt."""

    def __init__(self):
        self._pages = []
        self._receipts = []
        self._receipts_by_id = {}

    def append_page(self, page_receipt):
        self._pages.append(page_receipt)
        return page_receipt

    def append_receipt(self, receipt):
        self._receipts.append(receipt)
        self._receipts_by_id[receipt.receipt_id] = receipt
        return receipt

    def pages(self, collection_id=None, purpose=None):
        return [
            page
            for page in self._pages
            if (collection_id is None or page.collection_id == collection_id)
            and (purpose is None or page.purpose == purpose)
        ]

    def receipts(self, collection_id=None, purpose=None):
        return [
            receipt
            for receipt in self._receipts
            if (collection_id is None or receipt.collection_id == collection_id)
            and (purpose is None or receipt.purpose == purpose)
        ]

    def replay(self, collection_id=None, purpose=None):
        return self.receipts(collection_id=collection_id, purpose=purpose)

    def get(self, receipt_id):
        return self._receipts_by_id[receipt_id]

    def __len__(self):
        return len(self._receipts)


class UsageRecord(object):
    """Purpose constraint attached to one archived material occurrence."""

    def __init__(self, receipt):
        self.receipt_id = receipt.receipt_id
        self.collection_id = receipt.collection_id
        self.collection_title = receipt.collection_title
        self.purpose = receipt.purpose
        self.allowed_destinations = list(receipt.allowed_destinations)
        self.page_number = receipt.page_number
        self.object_id = receipt.object_id
        self.is_duplicate = receipt.is_duplicate
        self.received_at = receipt.received_at

    def to_dict(self):
        return self.__dict__.copy()


class MaterialSummary(object):
    """Deduplicated material digest with separately preserved usage scopes."""

    def __init__(self, content_sha256, object_id, byte_size):
        self.content_sha256 = content_sha256
        self.object_id = object_id
        self.byte_size = byte_size
        self.usage_records = []
        self.receipt_ids = []
        self.collection_ids = set()
        self.purposes = set()
        self.first_seen_at = utc_now_iso()
        self.last_seen_at = self.first_seen_at

    def add_receipt(self, receipt):
        self.usage_records.append(UsageRecord(receipt))
        self.receipt_ids.append(receipt.receipt_id)
        self.collection_ids.add(receipt.collection_id)
        self.purposes.add(receipt.purpose)
        self.last_seen_at = receipt.received_at

    def usage_for_purpose(self, purpose):
        return [
            usage for usage in self.usage_records if usage.purpose == purpose
        ]

    def to_dict(self):
        return {
            "content_sha256": self.content_sha256,
            "object_id": self.object_id,
            "byte_size": self.byte_size,
            "receipt_count": len(self.receipt_ids),
            "collection_ids": sorted(self.collection_ids),
            "purposes": sorted(self.purposes),
            "usage_records": [usage.to_dict() for usage in self.usage_records],
            "first_seen_at": self.first_seen_at,
            "last_seen_at": self.last_seen_at,
        }


class ArchiveAdapter(object):
    """Archives material summaries without merging away purpose constraints."""

    def __init__(self):
        self._materials = {}

    def archive(self, receipt):
        material = self._materials.get(receipt.content_sha256)
        if material is None:
            material = MaterialSummary(
                receipt.content_sha256,
                receipt.object_id,
                len(receipt.raw_bytes),
            )
            self._materials[receipt.content_sha256] = material
        material.add_receipt(receipt)
        return material

    def summary(self, content_sha256):
        return self._materials[content_sha256]

    def materials(self):
        return [self._materials[key] for key in sorted(self._materials)]

    def purpose_scoped_summaries(self):
        scoped = {}
        for material in self.materials():
            for purpose in sorted(material.purposes):
                records = material.usage_for_purpose(purpose)
                key = (purpose, material.content_sha256)
                scoped[key] = {
                    "purpose": purpose,
                    "content_sha256": material.content_sha256,
                    "object_id": material.object_id,
                    "receipt_count": len(records),
                    "collection_ids": sorted(
                        {record.collection_id for record in records}
                    ),
                    "receipt_ids": [record.receipt_id for record in records],
                }
        return scoped

    def report(self):
        return {
            "material_summary_count": len(self._materials),
            "purpose_scoped_summary_count": len(
                self.purpose_scoped_summaries()
            ),
            "materials": [material.to_dict() for material in self.materials()],
        }


class IndexedSample(object):
    """One deduplicated general-index sample with source lineage."""

    def __init__(self, receipt):
        self.content_sha256 = receipt.content_sha256
        self.object_id = receipt.object_id
        self.raw_bytes = bytes(receipt.raw_bytes)
        self.source_receipt_ids = [receipt.receipt_id]
        self.source_collection_ids = {receipt.collection_id}
        self.purposes = {receipt.purpose}
        self.indexed_at = utc_now_iso()

    def add_receipt(self, receipt):
        self.source_receipt_ids.append(receipt.receipt_id)
        self.source_collection_ids.add(receipt.collection_id)
        self.purposes.add(receipt.purpose)

    def to_dict(self):
        return {
            "content_sha256": self.content_sha256,
            "object_id": self.object_id,
            "source_receipt_ids": list(self.source_receipt_ids),
            "source_collection_ids": sorted(self.source_collection_ids),
            "purposes": sorted(self.purposes),
            "indexed_at": self.indexed_at,
        }


class IndexResult(object):
    def __init__(self, sample, created):
        self.sample = sample
        self.created = created


class GeneralSampleIndex(object):
    """General sample index guarded by the receipt's product policy."""

    def __init__(self, enforce_purpose=True):
        self.enforce_purpose = enforce_purpose
        self._samples = {}

    def add(self, receipt):
        if self.enforce_purpose and not receipt.allows(
            DESTINATION_GENERAL_SAMPLE_INDEX
        ):
            raise PurposeViolationError(
                "Collection {} with purpose {!r} is not allowed to write "
                "the general sample index".format(
                    receipt.collection_id, receipt.purpose
                )
            )
        sample = self._samples.get(receipt.content_sha256)
        created = sample is None
        if created:
            sample = IndexedSample(receipt)
            self._samples[receipt.content_sha256] = sample
        else:
            sample.add_receipt(receipt)
        return IndexResult(sample, created)

    def get(self, content_sha256):
        return self._samples[content_sha256]

    def samples(self):
        return [self._samples[key] for key in sorted(self._samples)]

    def __len__(self):
        return len(self._samples)


class PaginationAdapter(object):
    """Stateful pagination handoff that preserves collection purpose."""

    def __init__(self, page_fetcher, binding, page_size=50, mode="cursor",
                 max_pages=None, requested_url=None):
        if mode not in ("cursor", "offset"):
            raise InvalidArgumentsError(
                "Pagination mode must be 'cursor' or 'offset', got {!r}".format(
                    mode
                )
            )
        self.page_fetcher = page_fetcher
        self.binding = binding
        self.page_size = int(page_size)
        self.mode = mode
        self.max_pages = max_pages
        self.requested_url = requested_url or binding.objects_url
        self.seen_object_keys = set()
        self.seen_cursors = set()
        self._page_fingerprints = set()

    def initial_params(self):
        if self.mode == "offset":
            return {"start": 0, "per_request": self.page_size}
        return {"limit": self.page_size}

    def _object_key(self, item, object_id, digest):
        if object_id:
            return (self.binding.collection_id, object_id, digest)
        return (self.binding.collection_id, digest)

    def _object_bytes(self, response, item, index, raw_bytes, envelope_kind):
        object_bytes_getter = getattr(response, "get_object_bytes", None)
        if callable(object_bytes_getter):
            try:
                value = object_bytes_getter(index, item)
            except TypeError:
                value = object_bytes_getter(item)
            if value is not None:
                return coerce_bytes(value)
        single_object_bytes = getattr(response, "object_bytes", None)
        if single_object_bytes is not None and envelope_kind == "single":
            return coerce_bytes(single_object_bytes)
        if envelope_kind == "single":
            return raw_bytes
        if isinstance(item, (dict, list)):
            return canonical_json_bytes(item)
        return str(item).encode("utf-8")

    def _offset_progress(self, response, data):
        range_header = header_value(
            getattr(response, "headers", None), "Content-Range"
        )
        if not range_header:
            return False, None
        match = re.match(
            r"^items\s+(\d+)-(\d+)/(\d+|\*)$", str(range_header).strip()
        )
        if not match:
            return False, None
        end = int(match.group(2))
        total_text = match.group(3)
        if total_text == "*":
            return True, None
        total = int(total_text)
        return end + 1 < total, None

    def build_page(self, response, page_number, params):
        raw_bytes = response_bytes(response)
        data = response_json(response)
        trace = build_redirect_trace(response, self.requested_url)
        effective_url = trace.final_url or trace.requested_url
        same_entry = self.binding.matches_url(effective_url)
        if not same_entry:
            raise EntryIdentityError(
                "Pagination response for collection {} redirected to "
                "unregistered entry {}".format(
                    self.binding.collection_id, trace.final_url
                )
            )

        object_items = []
        envelope_kind = "empty"
        if isinstance(data, dict) and isinstance(data.get("objects"), list):
            object_items = data["objects"]
            envelope_kind = "envelope"
        elif isinstance(data, list):
            object_items = data
            envelope_kind = "array"
        elif isinstance(data, dict) and ("id" in data or "type" in data):
            object_items = [data]
            envelope_kind = "single"

        deliveries = []
        for index, item in enumerate(object_items):
            object_id = item.get("id") if isinstance(item, dict) else None
            object_bytes = self._object_bytes(
                response, item, index, raw_bytes, envelope_kind
            )
            digest = sha256_bytes(object_bytes)
            duplicate_key = self._object_key(item, object_id, digest)
            is_duplicate = duplicate_key in self.seen_object_keys
            self.seen_object_keys.add(duplicate_key)
            deliveries.append(
                ObjectDelivery(
                    index=index,
                    item=item,
                    object_id=object_id,
                    raw_bytes=object_bytes,
                    digest=digest,
                    duplicate=is_duplicate,
                    duplicate_key=duplicate_key,
                )
            )

        has_more = False
        next_cursor = ""
        if isinstance(data, dict) and "more" in data:
            has_more = bool(data.get("more"))
            next_cursor = data.get("next") or ""
        elif self.mode == "offset":
            has_more, _ = self._offset_progress(response, data)

        fingerprint = sha256_bytes(raw_bytes or canonical_json_bytes(data))
        repeated_page = fingerprint in self._page_fingerprints
        self._page_fingerprints.add(fingerprint)

        return PageDelivery(
            page_number=page_number,
            params=params,
            response=response,
            data=data,
            raw_bytes=raw_bytes,
            objects=deliveries,
            has_more=has_more,
            next_cursor=next_cursor,
            trace=trace,
            same_entry=same_entry,
            repeated_page=repeated_page,
        )

    def fetch_params(self, params, page_number):
        try:
            response = self.page_fetcher(dict(params))
        except PageFetchError:
            raise
        except Exception as exc:
            raise PageFetchError(
                "Page {} request failed for collection {}: {}".format(
                    page_number, self.binding.collection_id, exc
                ),
                page_number=page_number,
                params=params,
                seen_object_keys=self.seen_object_keys,
                seen_cursors=self.seen_cursors,
            ) from exc
        return self.build_page(response, page_number, params)

    def iter_pages(self, initial_params=None, start_page=1,
                  seed_object_keys=None, seed_cursors=None):
        if seed_object_keys:
            self.seen_object_keys.update(seed_object_keys)
        if seed_cursors:
            self.seen_cursors.update(seed_cursors)

        params = dict(initial_params) if initial_params else self.initial_params()
        page_number = start_page

        while True:
            page = self.fetch_params(params, page_number)
            yield page
            if page.repeated_page:
                raise PaginationLoopError(
                    "Page {} returned identical response bytes again".format(
                        page_number
                    )
                )
            if not page.has_more:
                return
            if self.mode == "cursor":
                cursor = page.next_cursor
                if not cursor:
                    raise PaginationLoopError(
                        "Page {} has more=true but no next cursor".format(
                            page_number
                        )
                    )
                if cursor in self.seen_cursors:
                    raise PaginationLoopError(
                        "Pagination cursor {} repeated at page {}".format(
                            cursor, page_number + 1
                        )
                    )
                self.seen_cursors.add(cursor)
                params = {"limit": self.page_size, "next": cursor}
            else:
                params = {
                    "start": page_number * self.page_size,
                    "per_request": self.page_size,
                }
            page_number += 1
            if self.max_pages is not None and page_number > self.max_pages:
                return


class PageGap(object):
    """A failed page that can be refetched from its recorded checkpoint."""

    def __init__(self, binding, error):
        self.gap_id = "GAP-{}".format(uuid.uuid4().hex[:12])
        self.collection_id = binding.collection_id
        self.purpose = binding.purpose
        self.page_number = error.page_number
        self.params = dict(error.params)
        self.seen_object_keys = list(error.seen_object_keys)
        self.seen_cursors = list(error.seen_cursors)
        self.attempts = 1
        self.backfill_attempts = 0
        self.last_error = "{}: {}".format(type(error).__name__, error)
        self.created_at = utc_now_iso()
        self.resolved = False
        self.resolved_at = None

    def record_failure(self, error):
        self.attempts += 1
        self.last_error = "{}: {}".format(type(error).__name__, error)

        if getattr(error, "page_number", None) is not None:
            self.page_number = error.page_number
        if getattr(error, "params", None):
            self.params = dict(error.params)
        if getattr(error, "seen_object_keys", None) is not None:
            self.seen_object_keys = list(error.seen_object_keys)
        if getattr(error, "seen_cursors", None) is not None:
            self.seen_cursors = list(error.seen_cursors)

    def mark_backfill_attempt(self):
        self.backfill_attempts += 1

    def resolve(self):
        self.resolved = True
        self.resolved_at = utc_now_iso()

    def checkpoint(self):
        return {
            "params": dict(self.params),
            "page_number": self.page_number,
            "seed_object_keys": tuple(self.seen_object_keys),
            "seed_cursors": tuple(self.seen_cursors),
        }

    def to_dict(self):
        return self.__dict__.copy()


class PageProcessingReport(object):
    def __init__(self, page):
        self.page_number = page.page_number
        self.object_count = len(page.objects)
        self.duplicate_count = sum(1 for obj in page.objects if obj.is_duplicate)
        self.indexed_receipts = 0
        self.new_samples = 0
        self.blocked_index = 0
        self.archived = 0


class CollectionIngestionReport(object):
    def __init__(self, binding):
        self.collection_id = binding.collection_id
        self.collection_title = binding.title
        self.purpose = binding.purpose
        self.status = "complete"
        self.page_reports = []
        self.receipts = []
        self.gap = None
        self.error = None

    @property
    def pages_processed(self):
        return len(self.page_reports)

    @property
    def objects_received(self):
        return len(self.receipts)

    @property
    def duplicate_objects(self):
        return sum(receipt.is_duplicate for receipt in self.receipts)

    @property
    def indexed_receipts(self):
        return sum(page_report.indexed_receipts for page_report in self.page_reports)

    @property
    def new_samples(self):
        return sum(page_report.new_samples for page_report in self.page_reports)

    @property
    def blocked_index(self):
        return sum(page_report.blocked_index for page_report in self.page_reports)

    def to_dict(self):
        return {
            "collection_id": self.collection_id,
            "collection_title": self.collection_title,
            "purpose": self.purpose,
            "status": self.status,
            "pages_processed": self.pages_processed,
            "objects_received": self.objects_received,
            "duplicate_objects": self.duplicate_objects,
            "indexed_receipts": self.indexed_receipts,
            "new_samples": self.new_samples,
            "blocked_index": self.blocked_index,
            "gap": self.gap.to_dict() if self.gap else None,
            "error": self.error,
        }


class IngestionPipeline(object):
    """Coordinate collection, pagination, archive, event, and index handoffs."""

    def __init__(self, event_store=None, archive=None, sample_index=None,
                 registry=None):
        self.event_store = event_store or EventStore()
        self.archive = archive or ArchiveAdapter()
        self.sample_index = sample_index or GeneralSampleIndex()
        self.registry = registry or CollectionRegistry()
        self.gaps = []
        self._fetchers = {}

    def register_collection(self, collection, purpose,
                            allowed_destinations=None, aliases=()):
        return self.registry.register_collection(
            collection,
            purpose,
            allowed_destinations=allowed_destinations,
            aliases=aliases,
        )

    def _default_collection_fetcher(self, collection):
        def page_fetcher(params):
            return collection.get_objects(**params)

        return page_fetcher

    def _process_page(self, page, report, binding):
        self.event_store.append_page(PageReceipt(binding, page))
        page_report = PageProcessingReport(page)

        for obj in page.objects:
            receipt = Receipt(binding, page, obj)
            report.receipts.append(receipt)
            self.event_store.append_receipt(receipt)

            if receipt.allows(DESTINATION_ARCHIVE):
                self.archive.archive(receipt)
                page_report.archived += 1

            if receipt.allows(DESTINATION_GENERAL_SAMPLE_INDEX):
                result = self.sample_index.add(receipt)
                page_report.indexed_receipts += 1
                if result.created:
                    page_report.new_samples += 1
            else:
                page_report.blocked_index += 1

        report.page_reports.append(page_report)
        return page_report

    def ingest_binding(self, binding, page_fetcher=None, collection=None,
                       pagination_mode="cursor", page_size=50,
                       requested_url=None, resume=None, gap=None):
        if page_fetcher is None:
            if collection is None:
                raise InvalidArgumentsError(
                    "A page_fetcher or TAXII Collection is required."
                )
            page_fetcher = self._default_collection_fetcher(collection)

        self.registry.register(binding, replace=True)
        self._fetchers[binding.collection_id] = page_fetcher
        resume = resume or {}
        adapter = PaginationAdapter(
            page_fetcher,
            binding,
            page_size=page_size,
            mode=pagination_mode,
            requested_url=requested_url,
        )
        report = CollectionIngestionReport(binding)

        try:
            for page in adapter.iter_pages(
                initial_params=resume.get("params"),
                start_page=resume.get("page_number", 1),
                seed_object_keys=resume.get("seed_object_keys"),
                seed_cursors=resume.get("seed_cursors"),
            ):
                self._process_page(page, report, binding)
        except PageFetchError as exc:
            report.status = "partial"
            if gap is None:
                gap = PageGap(binding, exc)
                self.gaps.append(gap)
            else:
                gap.record_failure(exc)
            report.gap = gap
        except PaginationError as exc:
            report.status = "pagination_error"
            report.error = "{}: {}".format(type(exc).__name__, exc)

        return report

    def ingest_collection(self, collection, purpose,
                          page_fetcher=None, pagination_mode="cursor",
                          page_size=50, requested_url=None,
                          allowed_destinations=None, aliases=()):
        binding = self.registry.register_collection(
            collection,
            purpose,
            allowed_destinations=allowed_destinations,
            aliases=aliases,
        )
        return self.ingest_binding(
            binding,
            page_fetcher=page_fetcher,
            collection=collection if page_fetcher is None else None,
            pagination_mode=pagination_mode,
            page_size=page_size,
            requested_url=requested_url,
        )

    def backfill_gaps(self):
        reports = []
        for gap in [item for item in self.gaps if not item.resolved]:
            binding = self.registry.get(gap.collection_id)
            page_fetcher = self._fetchers.get(gap.collection_id)
            if page_fetcher is None:
                raise InvalidArgumentsError(
                    "No retained page fetcher for collection {}".format(
                        gap.collection_id
                    )
                )
            gap.mark_backfill_attempt()
            report = self.ingest_binding(
                binding,
                page_fetcher=page_fetcher,
                resume=gap.checkpoint(),
                gap=gap,
            )
            reports.append(report)
            if report.status == "complete":
                gap.resolve()
        return reports

    def replay_event_store(self, collection_id=None, purpose=None):
        return self.event_store.replay(
            collection_id=collection_id, purpose=purpose
        )
