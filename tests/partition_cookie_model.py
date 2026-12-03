"""Small pure-Python model of a cookie jar with CHIPS-style partitioning.

This module is deliberately dependency-free (the Python standard library
only).  It models the storage semantics that the WebOb Partitioned Cookie
compatibility plan relies on:

- ordinary Set-Cookie headers fill the unpartitioned jar and are visible in
  every top-level site;
- Set-Cookie headers carrying the Partitioned are stored under a partition
  key equal to the top-level site of the embedding page, so entries for
  different top-level sites never share storage;
- deletion headers (Max-Age=0 or an Expires date in the past) remove exactly
  the matching plain or partitioned record.

The model is intentionally tiny and exists for executable verification; it
is not a production cookie engine.
"""

from datetime import datetime, timezone
from email.utils import parsedate_to_datetime


class ModelPartitionContextError(ValueError):
    """Raised when a Partitioned cookie is stored without a top-level site."""

    code = "model_partition_context_missing"


def parse_set_cookie(header):
    """Parse one Set-Cookie value into (name, value, attributes).

    Bare flags such as Secure, HttpOnly and Partitioned are recorded as
    True attribute values.  Attribute names are lower-cased.
    """
    segments = [segment.strip() for segment in header.split(";") if segment.strip()]
    if not segments:
        raise ValueError("empty Set-Cookie header")

    name_value = segments[0]
    if "=" in name_value:
        name, value = name_value.split("=", 1)
    else:
        name, value = name_value, ""

    attributes = {}
    for segment in segments[1:]:
        if "=" in segment:
            attr_name, attr_value = segment.split("=", 1)
            attributes[attr_name.strip().lower()] = attr_value.strip()
        else:
            attributes[segment.strip().lower()] = True

    return name.strip(), value.strip(), attributes


def _expires_is_past(attributes, now=None):
    expires = attributes.get("expires")
    if not isinstance(expires, str):
        return False
    try:
        parsed = parsedate_to_datetime(expires)
    except (TypeError, ValueError):
        return False
    if parsed is None:
        return False
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    if now is None:
        now = datetime.now(timezone.utc)
    return parsed <= now


def header_is_deletion(attributes):
    max_age = attributes.get("max-age")
    if isinstance(max_age, str):
        try:
            if int(max_age) <= 0:
                return True
        except ValueError:
            pass
    return _expires_is_past(attributes)


class CookieRecord:
    def __init__(self, name, value, attributes, partitioned=False, top_level_site=None):
        self.name = name
        self.value = value
        self.attributes = dict(attributes)
        self.partitioned = partitioned
        self.top_level_site = top_level_site

    def __repr__(self):
        kind = "partitioned" if self.partitioned else "plain"
        scope = self.top_level_site or "-"
        return "<CookieRecord {} {}={!r} site={}>".format(
            kind, self.name, self.value, scope
        )


class PartitionedCookieJar:
    """A minimal jar with one plain jar and one jar per top-level site."""

    def __init__(self):
        self.plain = {}
        self.partitioned = {}
        self.events = []
        self.current_top_level_site = None

    def switch_top_level_site(self, top_level_site):
        self.current_top_level_site = top_level_site
        self.events.append(("switch-site", top_level_site))
        return top_level_site

    def store(self, set_cookie_header, top_level_site=None):
        name, value, attributes = parse_set_cookie(set_cookie_header)
        is_partitioned = bool(attributes.get("partitioned"))
        deleting = header_is_deletion(attributes)

        if is_partitioned:
            site = top_level_site
            if site is None:
                site = self.current_top_level_site
            if not site:
                raise ModelPartitionContextError(
                    "a Partitioned cookie requires the top-level site that "
                    "defines its partition (stable code: %s)"
                    % ModelPartitionContextError.code
                )
            key = (site, name)
            if deleting:
                removed = self.partitioned.pop(key, None) is not None
                self.events.append(("delete-partitioned", site, name, removed))
            else:
                record = CookieRecord(name, value, attributes, True, site)
                self.partitioned[key] = record
                self.events.append(("store-partitioned", site, name, value))
            return self.partitioned.get(key)

        if deleting:
            removed = self.plain.pop(name, None) is not None
            self.events.append(("delete-plain", name, removed))
        else:
            record = CookieRecord(name, value, attributes, False, None)
            self.plain[name] = record
            self.events.append(("store-plain", name, value))
        return self.plain.get(name)

    def partition_values(self, top_level_site):
        return {
            name: record.value
            for (site, name), record in self.partitioned.items()
            if site == top_level_site
        }

    def plain_values(self):
        return {name: record.value for name, record in self.plain.items()}

    def visible_pairs(self, top_level_site):
        pairs = [(record.name, record.value) for record in self.plain.values()]
        pairs.extend(
            (record.name, record.value)
            for (site, _name), record in self.partitioned.items()
            if site == top_level_site
        )
        return pairs

    def cookie_header(self, top_level_site):
        return "; ".join(
            "{}={}".format(name, value)
            for name, value in self.visible_pairs(top_level_site)
        )

    def snapshot(self):
        sites = sorted({site for site, _name in self.partitioned})
        return {
            "plain": dict(self.plain_values()),
            "partitioned": {site: self.partition_values(site) for site in sites},
        }
