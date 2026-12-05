"""Python TAXII 2.1 Client API"""
from __future__ import unicode_literals

import datetime
import json
import logging
import time

import pytz
import six
from six.moves.urllib import parse as urlparse

from .. import MEDIA_TYPE_TAXII_V21
from ..common import (
    _filter_kwargs_to_query_params, _format_datetime,
    _grab_total_items_from_resource, _parse_stix_timestamp, _TAXIIEndpoint
)
from ..exceptions import (
    AccessError, InvalidArgumentsError, ValidationError
)

# Module-level logger
log = logging.getLogger(__name__)


def as_pages(func, per_request=0, *args, **kwargs):
    """Creates a generator for TAXII 2.1 endpoints that support pagination.

    Args:
        func (callable): A v21 function that supports paged requests.
            Currently Get Objects and Get Manifest.
        per_request (int): How many items per request. Default 0.

    Use args or kwargs to pass filter information or other arguments required to make the call.
    """
    envelope = func(limit=per_request, *args, **kwargs)
    yield envelope

    total_obtained = _grab_total_items_from_resource(envelope)
    if envelope.get("more", False) and total_obtained != per_request:
        log.warning("TAXII Server Response with different amount of objects! Setting limit=%s", total_obtained)
        per_request = total_obtained

    # The while loop will not be executed if the response is received in full.
    while envelope.get("more", False):
        envelope = func(limit=per_request, next=envelope.get("next", ""), *args, **kwargs)
        yield envelope


class TimeWindow(object):
    """An approved historical window for reading a collection.

    Two analysis groups may read the same public collection while each is
    approved for a different slice of its history.  A TimeWindow captures
    one such approved slice: 'start' maps to the server-side 'added_after'
    filter, and 'end' (if any) is enforced client-side against each
    manifest entry's 'date_added'.

    Args:
        start: Window start, as a datetime or STIX timestamp string.
            Objects added at or after this moment are in-window. (optional)
        end: Window end, as a datetime or STIX timestamp string.  Objects
            added after this moment are out of window. (optional)

    """

    def __init__(self, start=None, end=None):
        self._start = _parse_stix_timestamp(start) if start is not None else None
        self._end = _parse_stix_timestamp(end) if end is not None else None
        if start is not None and self._start is None:
            raise InvalidArgumentsError(
                "Unparseable window start: {!r}".format(start))
        if end is not None and self._end is None:
            raise InvalidArgumentsError(
                "Unparseable window end: {!r}".format(end))
        if self._start and self._end and self._start > self._end:
            raise InvalidArgumentsError(
                "Window start '{}' is after window end '{}'".format(
                    self.start, self.end))

    @property
    def start(self):
        """Window start as a STIX timestamp string, or None."""
        return _format_datetime(self._start) if self._start else None

    @property
    def end(self):
        """Window end as a STIX timestamp string, or None."""
        return _format_datetime(self._end) if self._end else None

    @property
    def filter_kwargs(self):
        """Query filters which enforce this window server-side."""
        if self._start:
            return {"added_after": _format_datetime(self._start)}
        return {}

    def contains(self, timestamp):
        """Whether a timestamp (datetime or STIX string) lies in-window."""
        dttm = _parse_stix_timestamp(timestamp)
        if dttm is None:
            return False
        if self._start and dttm < self._start:
            return False
        if self._end and dttm > self._end:
            return False
        return True

    def intersect(self, other):
        """Compute the overlap of this window with another approved window.

        Raises:
            AccessError: If the two windows do not overlap at all.

        """
        if other is None:
            return self
        start = self._start
        if other._start and (start is None or other._start > start):
            start = other._start
        end = self._end
        if other._end and (end is None or other._end < end):
            end = other._end
        if start and end and start > end:
            raise AccessError(
                "Approved window [{} - {}] does not overlap committed "
                "window [{} - {}]".format(
                    other.start, other.end, self.start, self.end))
        return TimeWindow(start=start, end=end)

    def to_dict(self):
        """Serialize this window to a JSON-compatible dict."""
        return {"start": self.start, "end": self.end}

    @classmethod
    def from_dict(cls, d):
        """Deserialize a window produced by :meth:'to_dict'."""
        return cls(start=d.get("start"), end=d.get("end"))

    def __eq__(self, other):
        if not isinstance(other, TimeWindow):
            return NotImplemented
        return self._start == other._start and self._end == other._end

    def __ne__(self, other):
        eq = self.__eq__(other)
        return eq if eq is NotImplemented else not eq

    def __repr__(self):
        return "TimeWindow(start={!r}, end={!r})".format(self.start, self.end)


class ManifestCheckpoint(object):
    """An independent commitment to a pagination position in a collection's
    manifest (the subscription audit list).

    A checkpoint is owned by exactly one subscriber and commits, separately,
    to:

    * the snapshot moment: when the committed position was taken
      ('snapshot_time');
    * the in-window filter: the approved historical window the position was
      taken under ('window');
    * the chaining state for continuous updates: the pagination cursor
      ('next') and whether the snapshot pass completed ('complete').

    Checkpoints are serializable (see 'to_json'/'from_json'), so a reader
    can pause and later resume.  A checkpoint received from someone else
    must be re-authorized (see 'reauthorize') before it can be resumed;
    re-authorization intersects the committed window with the recipient's
    own approved window, so the recipient can never read history outside
    their own window.

    """

    def __init__(self, collection_url, subscriber, window=None, next=None,
                 snapshot_time=None, filters=None, complete=False):
        if not subscriber:
            raise InvalidArgumentsError(
                "A checkpoint must be committed to a subscriber")
        self._collection_url = collection_url
        self._subscriber = subscriber
        self._window = window if window is not None else TimeWindow()
        self._next = next or None
        if snapshot_time is None:
            self._snapshot_time = datetime.datetime.now(pytz.utc)
        else:
            self._snapshot_time = _parse_stix_timestamp(snapshot_time)
            if self._snapshot_time is None:
                raise InvalidArgumentsError(
                    "Unparseable snapshot time: {!r}".format(snapshot_time))
        self._filters = dict(filters) if filters else {}
        self._complete = bool(complete)

    @property
    def collection_url(self):
        """URL of the collection this checkpoint was committed against."""
        return self._collection_url

    @property
    def subscriber(self):
        """The subscriber this checkpoint is committed to."""
        return self._subscriber

    @property
    def window(self):
        """The approved historical window this position was taken under."""
        return self._window

    @property
    def next(self):
        """The committed pagination cursor, or None if at the start."""
        return self._next

    @property
    def snapshot_time(self):
        """The snapshot moment of this commitment, as a STIX timestamp."""
        return _format_datetime(self._snapshot_time)

    @property
    def filters(self):
        """Extra match filters committed alongside the position."""
        return dict(self._filters)

    @property
    def complete(self):
        """Whether the snapshot pass had run to completion."""
        return self._complete

    def reauthorize(self, subscriber, window=None):
        """Re-authorize this committed position for a different subscriber.

        The returned checkpoint is owned by 'subscriber' and its window is
        the intersection of the committed window with the subscriber's own
        approved window, so the recipient cannot read history outside their
        own approved window.

        Args:
            subscriber (str): The subscriber to re-authorize to.
            window (TimeWindow): The subscriber's own approved window.
                (optional)

        Raises:
            AccessError: If the subscriber's approved window does not
                overlap the committed window.

        """
        if not subscriber:
            raise InvalidArgumentsError(
                "Re-authorization requires a subscriber")
        new_window = self._window.intersect(window)
        return ManifestCheckpoint(
            collection_url=self._collection_url,
            subscriber=subscriber,
            window=new_window,
            next=self._next,
            snapshot_time=self._snapshot_time,
            filters=self._filters,
            complete=self._complete,
        )

    def chain(self):
        """Commit to continuous updates, chained off this checkpoint.

        The returned checkpoint starts a fresh position (no pagination
        cursor) whose window begins at this checkpoint's snapshot moment,
        so a follow-on subscription picks up exactly the updates added
        since the snapshot was taken.

        """
        return ManifestCheckpoint(
            collection_url=self._collection_url,
            subscriber=self._subscriber,
            window=TimeWindow(start=self._snapshot_time, end=self._window.end),
            snapshot_time=datetime.datetime.now(pytz.utc),
            filters=self._filters,
        )

    def to_dict(self):
        """Serialize this checkpoint to a JSON-compatible dict."""
        return {
            "collection_url": self._collection_url,
            "subscriber": self._subscriber,
            "window": self._window.to_dict(),
            "next": self._next,
            "snapshot_time": self.snapshot_time,
            "filters": dict(self._filters),
            "complete": self._complete,
        }

    @classmethod
    def from_dict(cls, d):
        """Deserialize a checkpoint produced by 'to_dict'."""
        window = d.get("window")
        return cls(
            collection_url=d.get("collection_url"),
            subscriber=d.get("subscriber"),
            window=TimeWindow.from_dict(window) if window else None,
            next=d.get("next"),
            snapshot_time=d.get("snapshot_time"),
            filters=d.get("filters"),
            complete=d.get("complete", False),
        )

    def to_json(self):
        """Serialize this checkpoint to a JSON string."""
        return json.dumps(self.to_dict())

    @classmethod
    def from_json(cls, text):
        """Deserialize a checkpoint produced by 'to_json'."""
        return cls.from_dict(json.loads(text))

    def __repr__(self):
        return ("ManifestCheckpoint(collection_url={!r}, subscriber={!r}, "
                "next={!r}, complete={!r})").format(
                    self._collection_url, self._subscriber, self._next,
                    self._complete)


class ManifestSubscription(object):
    """A resumable, window-bounded subscription over a collection's manifest.

    Pages are fetched with the approved window applied ('added_after'
    server-side, window end client-side), and every yielded page is a plain
    dict whose entries outside the window end have been removed.  At any
    point, 'checkpoint' commits to the current pagination position so the
    subscription can be paused and later resumed with 'resume'.

    """

    def __init__(self, collection, subscriber, window=None, per_request=0,
                 snapshot_time=None, **filters):
        """Open a subscription.  Usually called via
        Collection.subscribe_manifest.

        Args:
            collection (Collection): The collection to subscribe to.
            subscriber (str): Identity of the subscribing reader.
            window (TimeWindow): The subscriber's approved historical
                window. (optional)
            per_request (int): Page size ('limit') per request.  Default 0
                (server decides). (optional)
            snapshot_time: The snapshot moment to commit to; defaults to
                now. (optional)
            filters: Extra match filters, as for 'get_manifest'.

        """
        if not subscriber:
            raise InvalidArgumentsError(
                "A subscription requires a subscriber")
        self._collection = collection
        self._subscriber = subscriber
        self._window = window if window is not None else TimeWindow()
        self._per_request = per_request
        self._filters = filters
        if snapshot_time is None:
            self._snapshot_time = datetime.datetime.now(pytz.utc)
        else:
            self._snapshot_time = _parse_stix_timestamp(snapshot_time)
            if self._snapshot_time is None:
                raise InvalidArgumentsError(
                    "Unparseable snapshot time: {!r}".format(snapshot_time))
        self._next = None
        self._complete = False

    @property
    def subscriber(self):
        """The subscriber this subscription belongs to."""
        return self._subscriber

    @property
    def window(self):
        """The approved historical window in effect."""
        return self._window

    @property
    def snapshot_time(self):
        """The committed snapshot moment, as a STIX timestamp string."""
        return _format_datetime(self._snapshot_time)

    @property
    def complete(self):
        """Whether the snapshot pass has run to completion."""
        return self._complete

    @classmethod
    def resume(cls, collection, checkpoint, subscriber, per_request=0):
        """Resume a paused subscription from a checkpoint.

        The checkpoint must be committed to 'subscriber'.  A checkpoint
        received from someone else must first be re-authorized via
        ManifestCheckpoint.reauthorize.

        Raises:
            AccessError: If the checkpoint is committed to a different
                subscriber.
            ValidationError: If the checkpoint was committed against a
                different collection.

        """
        if checkpoint.subscriber != subscriber:
            raise AccessError(
                "Checkpoint is committed to subscriber '{}'; subscriber "
                "'{}' must re-authorize it before resuming".format(
                    checkpoint.subscriber, subscriber))
        if checkpoint.collection_url and \
                checkpoint.collection_url != collection.url:
            msg = "Checkpoint was committed against '{}', not '{}'"
            raise ValidationError(
                msg.format(checkpoint.collection_url, collection.url))
        subscription = cls(
            collection,
            subscriber,
            window=checkpoint.window,
            per_request=per_request,
            snapshot_time=checkpoint._snapshot_time,
            **checkpoint.filters
        )
        subscription._next = checkpoint.next
        subscription._complete = checkpoint.complete
        return subscription

    def checkpoint(self):
        """Commit to the current pagination position.

        The returned checkpoint resumes at the page following the most
        recently yielded one, so a reader can pause now and continue later
        without re-reading committed pages.

        """
        return ManifestCheckpoint(
            collection_url=self._collection.url,
            subscriber=self._subscriber,
            window=self._window,
            next=self._next,
            snapshot_time=self._snapshot_time,
            filters=self._filters,
            complete=self._complete,
        )

    def pages(self, accept=MEDIA_TYPE_TAXII_V21):
        """Yield manifest pages within the approved window.

        Each yielded page is a dict like the manifest resource, with
        entries past the window end removed.  Iteration stops when the
        server no longer reports 'more'.

        """
        while True:
            query = dict(self._filters)
            query.update(self._window.filter_kwargs)
            if self._per_request:
                query["limit"] = self._per_request
            if self._next:
                query["next"] = self._next
            page = self._collection.get_manifest(accept=accept, **query)
            self._next = page.get("next") or None
            if not page.get("more", False):
                self._complete = True
            yield self._filter_page(page)
            if self._complete:
                return

    def _filter_page(self, page):
        """Return a plain-dict copy of a manifest page, restricted to the
        approved window."""
        filtered = dict(page)
        entries = filtered.get("objects")
        if entries:
            filtered["objects"] = [
                entry for entry in entries if self._entry_in_window(entry)
            ]
        return filtered

    def _entry_in_window(self, entry):
        date_added = entry.get("date_added")
        if date_added is None:
            return True
        dttm = _parse_stix_timestamp(date_added)
        if dttm is None:
            log.warning("Manifest entry '%s' has unparseable date_added "
                        "%r; cannot check it against the window",
                        entry.get("id"), date_added)
            return True
        return self._window.contains(dttm)


class Status(_TAXIIEndpoint):
    """TAXII Status Resource.

    This class represents the ``Get Status`` endpoint (section 4.3) and also
    contains the information about the Status Resource (section 4.3.1)

    """
    # We don't need to jump through the same lazy-load as with Collection,
    # since it's *far* less likely people will create these manually rather
    # than just getting them returned from Collection.add_objects(), and there
    # aren't other endpoints to call on the Status object.

    def __init__(self, url, conn=None, user=None, password=None, verify=True,
                 proxies=None, status_info=None, auth=None, cert=None):
        """Create an API root resource endpoint.

        Args:
            url (str): URL of a TAXII status resource endpoint
            user (str): username for authentication (optional)
            password (str): password for authentication (optional)
            conn (_HTTPConnection): reuse connection object, as an alternative
                to providing username/password
            status_info (dict): Parsed JSON representing a response from the
                status endpoint, if already known.  If not given, the
                endpoint will be queried. (optional)
            verify (bool): validate the entity credentials. (default: True)
            proxies (dict): key/value pair for http/https proxy settings.
                (optional)
            cert (str or tuple): SSL client certificate default, if String,
                path to ssl client cert file (.pem). If Tuple, (‘cert’, ‘key’)
                pair. (optional)

        """
        super(Status, self).__init__(url, conn, user, password, verify, proxies, "2.1", auth=auth, cert=cert)
        self.__raw = None
        if status_info:
            self._populate_fields(**status_info)
            self.__raw = status_info
        else:
            self.refresh()

    def __nonzero__(self):
        return self.status == "complete"

    __bool__ = __nonzero__

    @property
    def _raw(self):
        """Get the "raw" status response (parsed JSON)."""
        return self.__raw

    @property
    def custom_properties(self):
        return self._custom_properties

    def refresh(self, accept=MEDIA_TYPE_TAXII_V21):
        """Updates Status information"""
        response = self.__raw = self._conn.get(self.url, headers={"Accept": accept})
        self._populate_fields(**response)

    def wait_until_final(self, poll_interval=1, timeout=60):
        """It will poll the URL to grab the latest status resource in a given
        timeout and time interval.

        Args:
            poll_interval (int): how often to poll the status service.
            timeout (int): how long to poll the URL until giving up. Use <= 0
                to wait forever

        """
        start_time = time.time()
        elapsed = 0
        while (self.status != "complete" and
                (timeout <= 0 or elapsed < timeout)):
            time.sleep(poll_interval)
            self.refresh()
            elapsed = time.time() - start_time

    def _populate_fields(self, id=None, status=None, total_count=None,
                         success_count=None, failure_count=None,
                         pending_count=None, request_timestamp=None,
                         successes=None, failures=None, pendings=None,
                         **kwargs):
        self.id = id  # required
        self.status = status  # required
        self.request_timestamp = request_timestamp  # optional
        self.total_count = total_count  # required
        self.success_count = success_count  # required
        self.failure_count = failure_count  # required
        self.pending_count = pending_count  # required
        self.successes = successes or []  # optional
        self.failures = failures or []  # optional
        self.pendings = pendings or []  # optional

        # Anything not captured by the optional arguments is treated as custom
        self._custom_properties = kwargs

        self._validate_status()

    def _validate_status(self):
        """Validates Status information. Raises errors for required
        properties."""
        if not self.id:
            msg = "No 'id' in Status for request '{}'"
            raise ValidationError(msg.format(self.url))

        if not self.status:
            msg = "No 'status' in Status for request '{}'"
            raise ValidationError(msg.format(self.url))

        if self.total_count is None:
            msg = "No 'total_count' in Status for request '{}'"
            raise ValidationError(msg.format(self.url))

        if self.success_count is None:
            msg = "No 'success_count' in Status for request '{}'"
            raise ValidationError(msg.format(self.url))

        if self.failure_count is None:
            msg = "No 'failure_count' in Status for request '{}'"
            raise ValidationError(msg.format(self.url))

        if self.pending_count is None:
            msg = "No 'pending_count' in Status for request '{}'"
            raise ValidationError(msg.format(self.url))

        if self.successes and len(self.successes) != self.success_count:
            msg = "Found successes={}, but success_count={} in status '{}'"
            raise ValidationError(msg.format(self.successes,
                                             self.success_count,
                                             self.id))

        if self.pendings and len(self.pendings) != self.pending_count:
            msg = "Found pendings={}, but pending_count={} in status '{}'"
            raise ValidationError(msg.format(self.pendings,
                                             self.pending_count,
                                             self.id))

        if self.failures and len(self.failures) != self.failure_count:
            msg = "Found failures={}, but failure_count={} in status '{}'"
            raise ValidationError(msg.format(self.failures,
                                             self.failure_count,
                                             self.id))

        if (self.success_count + self.pending_count + self.failure_count !=
                self.total_count):
            msg = ("(success_count={} + pending_count={} + "
                   "failure_count={}) != total_count={} in status '{}'")
            raise ValidationError(msg.format(self.success_count,
                                             self.pending_count,
                                             self.failure_count,
                                             self.total_count,
                                             self.id))


class Collection(_TAXIIEndpoint):
    """Information about a TAXII Collection.

    This class represents the ``Get a Collection`` endpoint (section 5.2), and
    contains the information returned in the ``Collection Resource`` (section
    5.2.1).

    Methods on this class can be used to invoke the following endpoints:
        - ``Get Objects`` (section 5.3)
        - ``Add Objects`` (section 5.4)
        - ``Get an Object`` (section 5.5)
        - ``Get Object Manifests`` (section 5.6)

    As obtained from an ApiRoot, an instance of this class shares connection(s)
    with all other collections obtained from the same ApiRoot, as well as the
    ApiRoot instance itself.  Closing one will close them all.  If this is
    undesirable, you may manually create Collection instances.

    """

    def __init__(self, url, conn=None, user=None, password=None, verify=True,
                 proxies=None, collection_info=None, auth=None, cert=None):
        """
        Initialize a new Collection.  Either user/password or conn may be
        given, but not both.  The latter is intended for internal use, when
        sharing connection pools with an ApiRoot, mocking a connection for
        testing, etc.  Users should use user/password (if required) which will
        create a new connection.

        Args:
            url (str): A TAXII endpoint for a collection
            user (str): User name for authentication (optional)
            password (str): Password for authentication (optional)
            verify (bool): Either a boolean, in which case it controls whether
                we verify the server's TLS certificate, or a string, in which
                case it must be a path to a CA bundle to use. Defaults to
                `True` (optional)
            conn (_HTTPConnection): A connection to reuse (optional)
            collection_info: Collection metadata, if known in advance (optional)
            verify (bool): validate the entity credentials. (default: True)
            proxies (dict): key/value pair for http/https proxy settings.
                (optional)
            cert (str or tuple): SSL client certificate default, if String,
                path to ssl client cert file (.pem). If Tuple, (‘cert’, ‘key’)
                pair. (optional)

        """

        super(Collection, self).__init__(url, conn, user, password, verify, proxies, "2.1", auth=auth, cert=cert)

        self._loaded = False
        self.__raw = None

        # Since the API Root "Get Collections" endpoint returns information on
        # all collections as a list, it's possible that we can create multiple
        # Collection objects from a single HTTPS request, and not need to call
        # `refresh` for each one.
        if collection_info:
            self._populate_fields(**collection_info)
            self.__raw = collection_info
            self._loaded = True

    @property
    def id(self):
        self._ensure_loaded()
        return self._id

    @property
    def title(self):
        self._ensure_loaded()
        return self._title

    @property
    def description(self):
        self._ensure_loaded()
        return self._description

    @property
    def alias(self):
        self._ensure_loaded()
        return self._alias

    @property
    def can_read(self):
        self._ensure_loaded()
        return self._can_read

    @property
    def can_write(self):
        self._ensure_loaded()
        return self._can_write

    @property
    def media_types(self):
        self._ensure_loaded()
        return self._media_types

    @property
    def custom_properties(self):
        self._ensure_loaded()
        return self._custom_properties

    @property
    def objects_url(self):
        return self.url + "objects/"

    @property
    def _raw(self):
        """Get the "raw" collection information response (parsed JSON)."""
        self._ensure_loaded()
        return self.__raw

    def _populate_fields(self, id=None, title=None, description=None, alias=None,
                         can_read=None, can_write=None, media_types=None,
                         **kwargs):
        self._id = id  # required
        self._title = title  # required
        self._description = description  # optional
        self._alias = alias  # optional
        self._can_read = can_read  # required
        self._can_write = can_write  # required
        self._media_types = media_types or []  # optional

        # Anything not captured by the optional arguments is treated as custom
        self._custom_properties = kwargs

        self._validate_collection()

    def _validate_collection(self):
        """Validates Collection information. Raises errors for required
        properties."""
        if not self._id:
            msg = "No 'id' in Collection for request '{}'"
            raise ValidationError(msg.format(self.url))

        if not self._title:
            msg = "No 'title' in Collection for request '{}'"
            raise ValidationError(msg.format(self.url))

        if self._can_read is None:
            msg = "No 'can_read' in Collection for request '{}'"
            raise ValidationError(msg.format(self.url))

        if self._can_write is None:
            msg = "No 'can_write' in Collection for request '{}'"
            raise ValidationError(msg.format(self.url))

        if self._id not in self.url:
            msg = "The collection '{}' does not match the url for queries '{}'"
            raise ValidationError(msg.format(self._id, self.url))

    def _ensure_loaded(self):
        if not self._loaded:
            self.refresh()

    def _verify_can_read(self):
        if not self.can_read:
            msg = "Collection '{}' does not allow reading."
            raise AccessError(msg.format(self.url))

    def _verify_can_write(self):
        if not self.can_write:
            msg = "Collection '{}' does not allow writing."
            raise AccessError(msg.format(self.url))

    def refresh(self, accept=MEDIA_TYPE_TAXII_V21):
        """Update Collection information"""
        response = self.__raw = self._conn.get(self.url, headers={"Accept": accept})
        self._populate_fields(**response)
        self._loaded = True

    def get_objects(self, accept=MEDIA_TYPE_TAXII_V21, **filter_kwargs):
        """Implement the ``Get Objects`` endpoint (section 5.3)"""
        self._verify_can_read()
        query_params = _filter_kwargs_to_query_params(filter_kwargs)
        return self._conn.get(self.objects_url, headers={"Accept": accept}, params=query_params)

    def get_object(self, obj_id, accept=MEDIA_TYPE_TAXII_V21, **filter_kwargs):
        """Implement the ``Get an Object`` endpoint (section 5.5)"""
        self._verify_can_read()
        url = self.objects_url + str(obj_id) + "/"
        query_params = _filter_kwargs_to_query_params(filter_kwargs)
        return self._conn.get(url, headers={"Accept": accept}, params=query_params)

    def delete_object(self, obj_id, accept=MEDIA_TYPE_TAXII_V21, **filter_kwargs):
        """Implement the ``Delete an Object`` endpoint (section 5.7)"""
        self._verify_can_write()
        url = self.objects_url + str(obj_id) + "/"
        query_params = _filter_kwargs_to_query_params(filter_kwargs)
        return self._conn.delete(url, headers={"Accept": accept}, params=query_params)

    def object_versions(self, obj_id, accept=MEDIA_TYPE_TAXII_V21, **filter_kwargs):
        """Implement the ``Get Object Versions`` endpoint (section 5.8)"""
        self._verify_can_read()
        url = self.objects_url + str(obj_id) + "/versions/"
        query_params = _filter_kwargs_to_query_params(filter_kwargs)
        return self._conn.get(url, headers={"Accept": accept}, params=query_params)

    def add_objects(self, envelope, wait_for_completion=True, poll_interval=1,
                    timeout=60, accept=MEDIA_TYPE_TAXII_V21,
                    content_type=MEDIA_TYPE_TAXII_V21):
        """Implement the ``Add Objects`` endpoint (section 5.4)

        Add objects to the collection.  This may be performed either
        synchronously or asynchronously.  To add asynchronously, set
        wait_for_completion to False.  If False, the latter two args are
        unused.  If the caller wishes to monitor the status of the addition,
        it may do so in its own way.  To add synchronously, set
        wait_for_completion to True, and optionally set the poll and timeout
        intervals.  After initiating the addition, the caller will block,
        and the TAXII "status" service will be polled until the timeout
        expires, or the operation completes.

        Args:
            envelope: A TAXII envelope with the objects to add (string, dict,
                binary)
            wait_for_completion (bool): Whether to wait for the add operation
                to complete before returning
            poll_interval (int): If waiting for completion, how often to poll
                the status service (seconds)
            timeout (int): If waiting for completion, how long to poll until
                giving up (seconds).  Use <= 0 to wait forever
            accept (str): media type to include in the ``Accept:`` header.
            content_type (str): media type to include in the ``Content-Type:``
                header.

        Returns:
            If ``wait_for_completion`` is False, a Status object corresponding
            to the initial status data returned from the service, is returned.
            The status may not yet be complete at this point.

            If ``wait_for_completion`` is True, a Status object corresponding
            to the completed operation is returned if it didn't time out;
            otherwise a Status object corresponding to the most recent data
            obtained before the timeout, is returned.

        """
        self._verify_can_write()

        headers = {
            "Accept": accept,
            "Content-Type": content_type,
        }

        if isinstance(envelope, dict):
            json_text = json.dumps(envelope, ensure_ascii=False)
            data = json_text.encode("utf-8")

        elif isinstance(envelope, six.text_type):
            data = envelope.encode("utf-8")

        elif isinstance(envelope, six.binary_type):
            data = envelope

        else:
            raise TypeError("Don't know how to handle type '{}'".format(
                type(envelope).__name__))

        status_json = self._conn.post(self.objects_url, headers=headers, data=data)

        status_url = urlparse.urljoin(
            self.url,
            "../../status/{}".format(status_json["id"])
        )

        status = Status(url=status_url, conn=self._conn, status_info=status_json)

        if not wait_for_completion or status.status == "complete":
            return status

        status.wait_until_final(poll_interval, timeout)

        return status

    def get_manifest(self, accept=MEDIA_TYPE_TAXII_V21, **filter_kwargs):
        """Implement the ``Get Object Manifests`` endpoint (section 5.6)."""
        self._verify_can_read()
        query_params = _filter_kwargs_to_query_params(filter_kwargs)
        return self._conn.get(self.url + "manifest/", headers={"Accept": accept}, params=query_params)

    def subscribe_manifest(self, subscriber, window=None, per_request=0,
                           snapshot_time=None, **filters):
        """Open a resumable, window-bounded subscription over this
        collection's manifest (the subscription audit list).

        The collection itself stays queryable as before; the subscription
        only governs what the subscribing reader pages through.  Read
        permission is verified on each paged request.

        Args:
            subscriber (str): Identity of the subscribing reader.
            window (TimeWindow): The subscriber's approved historical
                window. (optional)
            per_request (int): Page size per request.  Default 0 (server
                decides). (optional)
            snapshot_time: The snapshot moment to commit to; defaults to
                now. (optional)
            filters: Extra match filters, as for ``get_manifest``.

        Returns:
            ManifestSubscription: call its ``pages()`` to iterate and its
            ``checkpoint()`` to commit to a pausable position.

        """
        return ManifestSubscription(
            self, subscriber, window=window, per_request=per_request,
            snapshot_time=snapshot_time, **filters)


class ApiRoot(_TAXIIEndpoint):
    """Information about a TAXII API Root.

    This class corresponds to the ``Get API Root Information`` (section 4.2)
    and ``Get Collections`` (section 5.1) endpoints, and contains the
    information found in the corresponding ``API Root Resource``
    (section 4.2.1) and ``Collections Resource`` (section 5.1.1).

    As obtained from a Server, each ApiRoot instance gets its own connection
    pool(s).  Collections returned by instances of this class share the same
    pools as the instance, so closing one closes all.  Also, the same
    username/password is used to connect to them, as was used for this ApiRoot.
    If either of these is undesirable, Collection instances may be created
    manually.

    """

    def __init__(self, url, conn=None, user=None, password=None, verify=True,
                 proxies=None, auth=None, cert=None):
        """Create an API root resource endpoint.

        Args:
            url (str): URL of a TAXII API root resource endpoint
            user (str): username for authentication (optional)
            password (str): password for authentication (optional)
            conn (_HTTPConnection): reuse connection object, as an alternative
                to providing username/password
            verify (bool): validate the entity credentials. (default: True)
            proxies (dict): key/value pair for http/https proxy settings.
                (optional)
            cert (str or tuple): SSL client certificate default, if String,
                path to ssl client cert file (.pem). If Tuple, (‘cert’, ‘key’)
                pair. (optional)

        """
        super(ApiRoot, self).__init__(url, conn, user, password, verify, proxies, "2.1", auth=auth, cert=cert)

        self._loaded_collections = False
        self._loaded_information = False
        self.__raw = None

    @property
    def collections(self):
        if not self._loaded_collections:
            self.refresh_collections()
        return self._collections

    @property
    def title(self):
        self._ensure_loaded_information()
        return self._title

    @property
    def description(self):
        self._ensure_loaded_information()
        return self._description

    @property
    def versions(self):
        self._ensure_loaded_information()
        return self._versions

    @property
    def max_content_length(self):
        self._ensure_loaded_information()
        return self._max_content_length

    @property
    def custom_properties(self):
        self._ensure_loaded_information()
        return self._custom_properties

    @property
    def _raw(self):
        """Get the "raw" API root information response (parsed JSON)."""
        self._ensure_loaded_information()
        return self.__raw

    def _ensure_loaded_information(self):
        if not self._loaded_information:
            self.refresh_information()

    def _validate_api_root(self):
        """Validates API Root information. Raises errors for required
        properties."""
        if not self._title:
            msg = "No 'title' in API Root for request '{}'"
            raise ValidationError(msg.format(self.url))

        if not self._versions:
            msg = "No 'versions' in API Root for request '{}'"
            raise ValidationError(msg.format(self.url))

        if self._max_content_length is None:
            msg = "No 'max_content_length' in API Root for request '{}'"
            raise ValidationError(msg.format(self.url))

    def _populate_fields(self, title=None, description=None, versions=None,
                         max_content_length=None, **kwargs):
        self._title = title  # required
        self._description = description  # optional
        self._versions = versions or []  # required
        self._max_content_length = max_content_length  # required

        # Anything not captured by the optional arguments is treated as custom
        self._custom_properties = kwargs

        self._validate_api_root()

    def refresh(self, accept=MEDIA_TYPE_TAXII_V21):
        """Update the API Root's information and list of Collections"""
        self.refresh_information(accept)
        self.refresh_collections(accept)

    def refresh_information(self, accept=MEDIA_TYPE_TAXII_V21):
        """Update the properties of this API Root.

        This invokes the ``Get API Root Information`` endpoint.
        """
        response = self.__raw = self._conn.get(self.url,
                                               headers={"Accept": accept})
        self._populate_fields(**response)
        self._loaded_information = True

    def refresh_collections(self, accept=MEDIA_TYPE_TAXII_V21):
        """Update the list of Collections contained by this API Root.

        This invokes the ``Get Collections`` endpoint.
        """
        url = self.url + "collections/"
        response = self._conn.get(url, headers={"Accept": accept})

        self._collections = []
        for item in response.get("collections", []):  # optional
            collection_url = url + item["id"] + "/"
            collection = Collection(collection_url, conn=self._conn,
                                    collection_info=item)
            self._collections.append(collection)

        self._loaded_collections = True

    def get_status(self, status_id, accept=MEDIA_TYPE_TAXII_V21):
        status_url = self.url + "status/" + status_id + "/"
        response = self._conn.get(status_url, headers={"Accept": accept})
        return Status(status_url, conn=self._conn, status_info=response)


class Server(_TAXIIEndpoint):
    """Information about a server hosting a Discovery service.

    This class corresponds to the Server Discovery endpoint (section 4.1) and
    the Discovery Resource returned from that endpoint (section 4.1.1).

    ApiRoot instances obtained from an instance of this class are
    created with the same username/password as was used in this instance.  If
    that's incorrect, an ApiRoot instance may be created directly with the
    desired username and password.  Also, they use separate connection pools
    so that they can be independent: closing one won't close others, and
    closing this server object won't close any of the ApiRoot objects (which
    may refer to different hosts than was used for discovery).

    """

    def __init__(self, url, conn=None, user=None, password=None, verify=True,
                 proxies=None, auth=None, cert=None):
        """Create a server discovery endpoint.

        Args:
            url (str): URL of a TAXII server discovery endpoint
            user (str): username for authentication (optional)
            password (str): password for authentication (optional)
            conn (_HTTPConnection): reuse connection object, as an alternative
                to providing username/password
            verify (bool): validate the entity credentials. (default: True)
            proxies (dict): key/value pair for http/https proxy settings.
                (optional)
            cert (str or tuple): SSL client certificate default, if String,
                path to ssl client cert file (.pem). If Tuple, (‘cert’, ‘key’)
                pair. (optional)

        """
        super(Server, self).__init__(url, conn, user, password, verify, proxies, "2.1", auth=auth, cert=cert)

        self._user = user
        self._password = password
        self._verify = verify
        self._proxies = proxies
        self._loaded = False
        self.__raw = None
        self._auth = auth
        self._cert = cert

    @property
    def title(self):
        self._ensure_loaded()
        return self._title

    @property
    def description(self):
        self._ensure_loaded()
        return self._description

    @property
    def contact(self):
        self._ensure_loaded()
        return self._contact

    @property
    def default(self):
        self._ensure_loaded()
        return self._default

    @property
    def api_roots(self):
        self._ensure_loaded()
        return self._api_roots

    @property
    def custom_properties(self):
        self._ensure_loaded()
        return self._custom_properties

    @property
    def _raw(self):
        """Get the "raw" server discovery response (parsed JSON)."""
        self._ensure_loaded()
        return self.__raw

    def _ensure_loaded(self):
        if not self._loaded:
            self.refresh()

    def _validate_server(self):
        """Validates server information. Raises errors for required properties.
        """
        if not self._title:
            msg = "No 'title' in Server Discovery for request '{}'"
            raise ValidationError(msg.format(self.url))

    def _populate_fields(self, title=None, description=None, contact=None,
                         api_roots=None, default=None, **kwargs):
        self._title = title  # required
        self._description = description  # optional
        self._contact = contact  # optional
        roots = api_roots or []  # optional
        self._api_roots = [
            ApiRoot(urlparse.urljoin(self.url, url),
                    user=self._user,
                    password=self._password,
                    verify=self._verify,
                    proxies=self._proxies,
                    auth=self._auth,
                    cert=self._cert)
            for url in roots
        ]
        # If 'default' is one of the existing API Roots, reuse that object
        # rather than creating a duplicate. The TAXII 2.1 spec says that the
        # `default` API Root MUST be an item in `api_roots`.
        root_dict = dict(zip(roots, self._api_roots))
        self._default = root_dict.get(default)  # optional

        # Anything not captured by the optional arguments is treated as custom
        self._custom_properties = kwargs

        self._validate_server()

    def refresh(self):
        """Update the Server information and list of API Roots"""
        response = self.__raw = self._conn.get(self.url)
        self._populate_fields(**response)
        self._loaded = True
