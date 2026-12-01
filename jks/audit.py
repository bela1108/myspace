# vim: set ai et ts=4 sts=4 sw=4:
"""Read-only certificate auditing for JKS/JCEKS, BKS and UBER keystores.

The normal keystore API intentionally exposes certificate bytes as opaque
``bytes`` values.  Auditing a certificate rollover requires a little more:
the subject, validity interval and public key of every certificate must be
available without modifying the store.

This module builds that read-only view.  It never calls ``encrypt``,
``decrypt``, ``save`` or ``saves`` on a store; callers are expected to have
already loaded (and, where needed, decrypted) their stores.

Two points are important for certificate migrations:

* Certificates are grouped by their DER-encoded X.509
  ``SubjectPublicKeyInfo``, not by subject name.  A subject can legitimately
  have several certificates and even several distinct keys (for example during
  a key-algorithm migration).
* Sharing a public key does not share authorization.  Every registration keeps
  the approval window and retirement state of the store it came from, so an
  approval or retirement on the old side is never inferred from the new side.
"""

from __future__ import print_function

import datetime
import hashlib
import os

from pyasn1.codec.der import decoder, encoder
from pyasn1.error import PyAsn1Error
from pyasn1_modules import rfc2459

from .bks import BksKeyEntry, BksKeyStore, BksSealedKeyEntry, KEY_TYPE_PUBLIC, UberKeyStore
from .jks import KeyStore, PrivateKeyEntry, TrustedCertEntry
from .util import KeystoreException, NotYetDecryptedException, bitstring_to_bytes, py23basestring


__all__ = [
    'BadCertificateException',
    'CertificateInfo',
    'StoreSource',
    'Registration',
    'PublicKeyGroup',
    'AuditFinding',
    'AuditReport',
    'parse_certificate',
    'public_key_identity',
    'normalize_public_key',
    'load_source',
    'audit_keystores',
    'audit_stores',
]


RSA_ENCRYPTION_OID = (1, 2, 840, 113549, 1, 1, 1)
RSASSA_PSS_OID = (1, 2, 840, 113549, 1, 1, 10)
DSA_OID = (1, 2, 840, 10040, 4, 1)
EC_PUBLIC_KEY_OID = (1, 2, 840, 10045, 2, 1)
ED25519_OID = (1, 3, 101, 112)
ED448_OID = (1, 3, 101, 113)

_ALGORITHM_NAMES = {
    RSA_ENCRYPTION_OID: 'RSA',
    RSASSA_PSS_OID: 'RSA-PSS',
    DSA_OID: 'DSA',
    EC_PUBLIC_KEY_OID: 'EC',
    ED25519_OID: 'Ed25519',
    ED448_OID: 'Ed448',
}

_ATTRIBUTE_NAMES = {
    (2, 5, 4, 3): 'CN',
    (2, 5, 4, 4): 'SN',
    (2, 5, 4, 5): 'serialNumber',
    (2, 5, 4, 6): 'C',
    (2, 5, 4, 7): 'L',
    (2, 5, 4, 8): 'ST',
    (2, 5, 4, 9): 'street',
    (2, 5, 4, 10): 'O',
    (2, 5, 4, 11): 'OU',
    (2, 5, 4, 12): 'title',
    (2, 5, 4, 42): 'givenName',
    (2, 5, 4, 43): 'initials',
    (2, 5, 4, 44): 'generationQualifier',
    (2, 5, 4, 46): 'dnQualifier',
    (2, 5, 4, 65): 'pseudonym',
    (0, 9, 2342, 19200300, 100, 1, 1): 'UID',
    (0, 9, 2342, 19200300, 100, 1, 25): 'DC',
    (1, 2, 840, 113549, 1, 9, 1): 'emailAddress',
}


class BadCertificateException(KeystoreException):
    """Signifies that a value in a keystore could not be decoded as an X.509 certificate."""
    pass


def _oid_as_string(oid):
    return '.'.join(str(part) for part in oid)


def _as_utc_datetime(value, name='datetime'):
    """Normalize a date/time value to a naive UTC ``datetime``.

    Accepts ``datetime``, ``date``, POSIX timestamps and ISO-8601-like
    strings.  Naive datetimes are interpreted as UTC so comparisons are always
    well-defined regardless of the caller's timezone.
    """
    if value is None:
        return None
    if isinstance(value, datetime.datetime):
        if value.tzinfo is not None:
            value = value.replace(tzinfo=None) - value.utcoffset()
        return value
    if isinstance(value, datetime.date):
        return datetime.datetime(value.year, value.month, value.day)
    if isinstance(value, (int, float)):
        return datetime.datetime.utcfromtimestamp(value)
    if isinstance(value, bytes):
        value = value.decode('ascii')
    if isinstance(value, py23basestring):
        text = value.strip()
        if text.endswith('Z'):
            text = text[:-1] + '+00:00'
        try:
            parsed = datetime.datetime.fromisoformat(text)
        except (AttributeError, ValueError):
            parsed = None
        if parsed is None:
            for fmt in ('%Y%m%d%H%M%SZ', '%Y%m%d%H%M%S', '%Y-%m-%d', '%Y%m%d',
                        '%Y-%m-%dT%H:%M:%S', '%Y-%m-%d %H:%M:%S'):
                try:
                    parsed = datetime.datetime.strptime(value, fmt)
                    break
                except ValueError:
                    continue
        if parsed is None:
            raise ValueError('Unable to parse %s value: %r' % (name, value))
        if parsed.tzinfo is not None:
            parsed = parsed.replace(tzinfo=None) - parsed.utcoffset()
        return parsed
    raise TypeError('Unsupported %s type: %s' % (name, type(value).__name__))


def _format_datetime(value):
    if value is None:
        return None
    return value.strftime('%Y-%m-%dT%H:%M:%SZ')


def _parse_asn1_time(value):
    """Parse an ``rfc2459.Time`` CHOICE into a naive UTC datetime."""
    kind = value.getName()
    text = str(value.getComponent())
    if kind == 'utcTime':
        main, _, rest = text.partition('Z')
        if not rest:
            # Tolerate the offset form permitted by X.509 for UTCTime.
            if len(text) > 11 and text[-5] in '+-':
                main, offset = text[:-5], text[-5:]
                parsed = datetime.datetime.strptime(main, '%y%m%d%H%M%S')
                delta = datetime.timedelta(hours=int(offset[1:3]),
                                           minutes=int(offset[3:5]))
                if offset[0] == '-':
                    delta = -delta
                return parsed - delta
        parsed = datetime.datetime.strptime(main[:12], '%y%m%d%H%M%S')
        # RFC 5280: UTCTime years 00..49 are 2000..2049, 50..99 are 1950..1999.
        if parsed.year >= 2050:
            parsed = parsed.replace(year=parsed.year - 100)
        return parsed
    main = text[:-1] if text.endswith('Z') else text
    if '.' in main:
        main = main.split('.', 1)[0]
    return datetime.datetime.strptime(main, '%Y%m%d%H%M%S')


def _decode_directory_string(attribute_value):
    encoded = attribute_value.asOctets()
    try:
        directory_string, _ = decoder.decode(encoded, asn1Spec=rfc2459.DirectoryString())
        component = directory_string.getComponent()
        if component is not None:
            return str(component)
    except PyAsn1Error:
        pass
    # AttributeValue is an ANY.  For unusual syntaxes, fall back to UTF-8 text
    # when possible rather than making the whole audit fail.
    try:
        return encoded.decode('utf-8')
    except UnicodeDecodeError:
        return encoded.decode('latin-1')


def _escape_dn_value(value):
    result = []
    for index, char in enumerate(value):
        if char in ',+"\\<>;=':
            result.append('\\' + char)
        elif char == '#' and index == 0:
            result.append('\\#')
        elif char == ' ' and (index == 0 or index == len(value) - 1):
            result.append('\\ ')
        else:
            result.append(char)
    return ''.join(result)


def _name_to_string(name):
    """Render an X.500 Name in RFC 4514 order (most specific RDN first)."""
    sequence = name[0]  # Name is a CHOICE; rfc2459 currently defines RDNSequence.
    rdns = []
    for rdn in sequence:
        parts = []
        for attribute in rdn:
            oid = attribute['type'].asTuple()
            label = _ATTRIBUTE_NAMES.get(oid, _oid_as_string(oid))
            parts.append('%s=%s' % (label, _escape_dn_value(_decode_directory_string(attribute['value']))))
        rdns.append('+'.join(parts))
    rdns.reverse()
    return ','.join(rdns)


class CertificateInfo(object):
    """A normalized, read-only view of an X.509 certificate.

    The original DER bytes are retained as :attr:`der`; all other fields are
    derived from that value.  Public-key identity is the SHA-256 digest of the
    canonical DER ``SubjectPublicKeyInfo`` (see :attr:`key_id`).
    """

    def __init__(self, der, serial_number, subject, subject_der, issuer,
                 issuer_der, not_before, not_after, subject_public_key_info,
                 public_key, algorithm_oid):
        self.der = der
        self.serial_number = serial_number
        self.subject = subject
        self.subject_der = subject_der
        self.issuer = issuer
        self.issuer_der = issuer_der
        self.not_before = not_before
        self.not_after = not_after
        self.subject_public_key_info = subject_public_key_info
        self.public_key = public_key
        self.algorithm_oid = algorithm_oid
        self.sha256_fingerprint = hashlib.sha256(der).hexdigest()
        self.key_id = hashlib.sha256(subject_public_key_info).hexdigest()

    @classmethod
    def from_der(cls, der):
        der = bytes(der)
        try:
            certificate, trailing = decoder.decode(der, asn1Spec=rfc2459.Certificate())
        except (PyAsn1Error, TypeError, ValueError) as error:
            raise BadCertificateException('Unable to decode X.509 certificate: %s' % error)
        if trailing:
            raise BadCertificateException('X.509 certificate contains trailing data')

        tbs = certificate['tbsCertificate']
        validity = tbs['validity']
        spki = tbs['subjectPublicKeyInfo']
        spki_der = encoder.encode(spki)
        algorithm_oid = spki['algorithm']['algorithm'].asTuple()

        return cls(
            der=der,
            serial_number=int(tbs['serialNumber']),
            subject=_name_to_string(tbs['subject']),
            subject_der=encoder.encode(tbs['subject']),
            issuer=_name_to_string(tbs['issuer']),
            issuer_der=encoder.encode(tbs['issuer']),
            not_before=_parse_asn1_time(validity['notBefore']),
            not_after=_parse_asn1_time(validity['notAfter']),
            subject_public_key_info=spki_der,
            public_key=bitstring_to_bytes(spki['subjectPublicKey']),
            algorithm_oid=algorithm_oid,
        )

    @property
    def algorithm(self):
        """Human-readable public-key algorithm name, when it is known."""
        return _ALGORITHM_NAMES.get(self.algorithm_oid, _oid_as_string(self.algorithm_oid))

    @property
    def public_key_info(self):
        """Alias for :attr:`subject_public_key_info`."""
        return self.subject_public_key_info

    @property
    def validity(self):
        """The ``(not_before, not_after)`` pair."""
        return self.not_before, self.not_after

    @property
    def fingerprint(self):
        """Alias for the SHA-256 certificate fingerprint."""
        return self.sha256_fingerprint

    @property
    def serial(self):
        """Alias for :attr:`serial_number`."""
        return self.serial_number

    def is_valid_at(self, when):
        """Return whether the certificate validity interval contains ``when`` (inclusive)."""
        when = _as_utc_datetime(when)
        return self.not_before <= when <= self.not_after

    def covers(self, start, end):
        """Return whether this certificate is valid for the entire given interval."""
        start = _as_utc_datetime(start)
        end = _as_utc_datetime(end)
        return self.not_before <= start and self.not_after >= end

    def as_dict(self):
        return {
            'serial_number': self.serial_number,
            'subject': self.subject,
            'issuer': self.issuer,
            'not_before': _format_datetime(self.not_before),
            'not_after': _format_datetime(self.not_after),
            'sha256_fingerprint': self.sha256_fingerprint,
            'key_id': self.key_id,
            'algorithm': self.algorithm,
            'algorithm_oid': list(self.algorithm_oid),
            'public_key_sha256': hashlib.sha256(self.public_key).hexdigest(),
        }

    def __eq__(self, other):
        return isinstance(other, CertificateInfo) and self.der == other.der

    def __ne__(self, other):
        return not self == other

    def __hash__(self):
        return hash(self.der)

    def __repr__(self):
        return '<CertificateInfo subject=%r serial=%d key_id=%s>' % (
            self.subject, self.serial_number, self.key_id[:16])


def parse_certificate(der):
    """Parse DER-encoded X.509 certificate bytes into a :class:`CertificateInfo`."""
    return CertificateInfo.from_der(der)


def public_key_identity(certificate):
    """Return the canonical public-key identity for a certificate.

    ``certificate`` may be DER bytes or an existing :class:`CertificateInfo`.
    """
    if not isinstance(certificate, CertificateInfo):
        certificate = parse_certificate(certificate)
    return certificate.key_id


def normalize_public_key(certificate):
    """Return the DER-encoded ``SubjectPublicKeyInfo`` for a certificate.

    This is the canonical form used to decide whether two certificates contain
    the same public key, independent of subject name, serial number or validity.
    """
    if not isinstance(certificate, CertificateInfo):
        certificate = parse_certificate(certificate)
    return certificate.subject_public_key_info


class StoreSource(object):
    """A named keystore plus the approval/retirement context of its archive.

    ``approval_start`` and ``approval_end`` describe the replacement window
    covered by the approval document for this particular store.  ``retired``
    or ``retired_at`` records the final retirement of this side; neither is
    ever inherited from another source, even when both sources contain the
    same public key.
    """

    def __init__(self, name, store, store_type=None, approval_start=None,
                 approval_end=None, retired=False, retired_at=None, path=None):
        if not name:
            raise ValueError('A store source needs a non-empty name')
        self.name = name
        self.store = store
        self.store_type = (store_type or getattr(store, 'store_type', None) or '').lower()
        self.approval_start = _as_utc_datetime(approval_start, 'approval_start')
        self.approval_end = _as_utc_datetime(approval_end, 'approval_end')
        self.retired = bool(retired)
        self.retired_at = _as_utc_datetime(retired_at, 'retired_at')
        self.path = path
        if (self.approval_start is not None and self.approval_end is not None and
                self.approval_start > self.approval_end):
            raise ValueError('approval_start must not be later than approval_end')

    @classmethod
    def from_store(cls, name, store, **kwargs):
        """Wrap an already loaded keystore object."""
        return cls(name, store, **kwargs)

    @classmethod
    def from_file(cls, name, filename, store_password, store_type=None,
                  try_decrypt_keys=False, **kwargs):
        """Load a JKS, JCEKS, BKS or UBER file and wrap it as a source.

        Certificate material is stored in the clear, so auditing does not
        require keys to be decrypted.  ``try_decrypt_keys`` therefore defaults
        to ``False``; set it explicitly if sealed public-key-only entries also
        need to participate in public-key grouping.
        """
        with open(filename, 'rb') as file:
            data = file.read()
        store_type = _infer_store_type(filename, data, store_type)
        if store_type in ('jks', 'jceks'):
            store = KeyStore.loads(data, store_password, try_decrypt_keys=try_decrypt_keys)
        elif store_type == 'bks':
            store = BksKeyStore.loads(data, store_password, try_decrypt_keys=try_decrypt_keys)
        elif store_type == 'uber':
            store = UberKeyStore.loads(data, store_password, try_decrypt_keys=try_decrypt_keys)
        else:
            raise ValueError('Unsupported keystore type: %r' % store_type)
        return cls(name, store, store_type=store_type, path=filename, **kwargs)

    def is_retired_at(self, when):
        when = _as_utc_datetime(when)
        if self.retired:
            return True
        return self.retired_at is not None and when >= self.retired_at

    def in_approval_at(self, when):
        when = _as_utc_datetime(when)
        if self.approval_start is not None and when < self.approval_start:
            return False
        if self.approval_end is not None and when > self.approval_end:
            return False
        return True

    def __repr__(self):
        return '<StoreSource %r type=%s>' % (self.name, self.store_type)


def _infer_store_type(filename, data, store_type):
    if store_type:
        store_type = store_type.lower()
        if store_type not in ('jks', 'jceks', 'bks', 'uber'):
            raise ValueError('Unsupported keystore type: %r' % store_type)
        return store_type
    if data[:4] == b'\xfe\xed\xfe\xed':
        return 'jks'
    if data[:4] == b'\xce\xce\xce\xce':
        return 'jceks'
    extension = os.path.splitext(filename)[1].lower()
    if extension in ('.bks', '.bksv1', '.bksv2'):
        return 'bks'
    if extension == '.uber':
        return 'uber'
    raise ValueError('Unable to infer keystore type for %r; pass store_type explicitly' % filename)


class Registration(object):
    """One certificate occurrence in one source store.

    A registration deliberately retains its own source, alias, approval window
    and retirement state.  Two registrations that share a public key are still
    two independent registrations.
    """

    def __init__(self, source, alias, entry_type, position, certificate=None,
                 entry_timestamp=None, error=None, at=None,
                 public_key_info=None, algorithm_oid=None,
                 approval_start=None, approval_end=None):
        self.source = source
        self.source_name = source.name
        self.store_type = source.store_type
        self.alias = alias
        self.entry_type = entry_type
        self.position = position
        self.certificate = certificate
        self._public_key_info = (public_key_info if public_key_info is not None else
                                 (certificate.subject_public_key_info
                                  if certificate is not None else None))
        self.algorithm_oid = (algorithm_oid if algorithm_oid is not None else
                              (certificate.algorithm_oid if certificate is not None else None))
        self.entry_timestamp = entry_timestamp
        self.error = error
        self.approval_start = (_as_utc_datetime(approval_start, 'approval_start')
                               if approval_start is not None else source.approval_start)
        self.approval_end = (_as_utc_datetime(approval_end, 'approval_end')
                             if approval_end is not None else source.approval_end)
        self.at = _as_utc_datetime(at)

        self.retired = source.is_retired_at(self.at)
        self.in_approval = self._in_approval_at(self.at)
        self.authorized = (not self.retired) and self.in_approval
        self.valid = (certificate.is_valid_at(self.at)
                      if certificate is not None else None)
        self.status = self._status_at(self.at)

    def _in_approval_at(self, when):
        if self.approval_start is not None and when < self.approval_start:
            return False
        if self.approval_end is not None and when > self.approval_end:
            return False
        return True

    def _status_at(self, when):
        if self.retired:
            return 'retired'
        if self._public_key_info is None:
            return 'invalid'
        if self.certificate is None:
            return 'unapproved' if not self.in_approval else 'active'
        if when < self.certificate.not_before:
            return 'not_yet_valid'
        if when > self.certificate.not_after:
            return 'expired'
        if not self.in_approval:
            return 'unapproved'
        return 'active'

    @property
    def key_id(self):
        if self._public_key_info is None:
            return None
        return hashlib.sha256(self._public_key_info).hexdigest()

    @property
    def subject(self):
        return self.certificate.subject if self.certificate is not None else None

    @property
    def public_key_info(self):
        return self._public_key_info

    @property
    def cert(self):
        return self.certificate.der if self.certificate is not None else None

    @property
    def is_valid(self):
        return self.valid

    @property
    def is_authorized(self):
        return self.authorized

    @property
    def is_retired(self):
        return self.status == 'retired'

    @property
    def authorization_status(self):
        if self.retired:
            return 'retired'
        if not self.in_approval:
            return 'outside_approval'
        return 'authorized'

    @property
    def provenance(self):
        """Where this registration came from in the archived stores."""
        return {
            'source': self.source_name,
            'store_type': self.store_type,
            'path': getattr(self.source, 'path', None),
            'alias': self.alias,
            'entry_type': self.entry_type,
            'position': self.position,
            'entry_timestamp': self.entry_timestamp,
        }

    def as_dict(self):
        return {
            'source': self.source_name,
            'store_type': self.store_type,
            'path': getattr(self.source, 'path', None),
            'alias': self.alias,
            'entry_type': self.entry_type,
            'position': self.position,
            'status': self.status,
            'authorized': self.authorized,
            'valid': self.valid,
            'retired': self.retired,
            'in_approval': self.in_approval,
            'approval_start': _format_datetime(self.approval_start),
            'approval_end': _format_datetime(self.approval_end),
            'entry_timestamp': self.entry_timestamp,
            'error': self.error,
            'key_id': self.key_id,
            'algorithm_oid': list(self.algorithm_oid) if self.algorithm_oid is not None else None,
            'certificate': self.certificate.as_dict() if self.certificate is not None else None,
        }

    def __repr__(self):
        return '<Registration source=%r alias=%r status=%s>' % (
            self.source_name, self.alias, self.status)


class PublicKeyGroup(object):
    """All registrations that share one canonical X.509 public key."""

    def __init__(self, key_id, subject_public_key_info, algorithm_oid, registrations, at):
        self.key_id = key_id
        self.subject_public_key_info = subject_public_key_info
        self.algorithm_oid = algorithm_oid
        self.registrations = sorted(registrations, key=lambda r: (r.source_name, r.alias, r.position))
        self.at = _as_utc_datetime(at)

    @property
    def certificates(self):
        """Distinct certificates carrying this public key, ordered by validity start."""
        unique = []
        seen = set()
        for registration in self.registrations:
            certificate = registration.certificate
            if certificate is not None and certificate.der not in seen:
                seen.add(certificate.der)
                unique.append(certificate)
        unique.sort(key=lambda c: (c.not_before, c.not_after, c.serial_number))
        return unique

    @property
    def subjects(self):
        return sorted(set(registration.subject for registration in self.registrations
                          if registration.subject is not None))

    @property
    def sources(self):
        return sorted(set(registration.source_name for registration in self.registrations))

    @property
    def registrations_by_source(self):
        result = {}
        for registration in self.registrations:
            result.setdefault(registration.source_name, []).append(registration)
        return result

    @property
    def by_source(self):
        """Alias for :attr:`registrations_by_source`."""
        return self.registrations_by_source

    @property
    def is_shared(self):
        """True when this public key occurs in more than one source store."""
        return len(self.sources) > 1

    @property
    def coverage(self):
        """Merged validity intervals of the distinct certificates in this group."""
        intervals = sorted(set((c.not_before, c.not_after) for c in self.certificates))
        merged = []
        for start, end in intervals:
            if merged and start <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(merged[-1][1], end))
            else:
                merged.append((start, end))
        return merged

    @property
    def gaps(self):
        """Intervals during which no certificate in this group is valid."""
        coverage = self.coverage
        return [(coverage[i][1], coverage[i + 1][0]) for i in range(len(coverage) - 1)
                if coverage[i + 1][0] > coverage[i][1]]

    @property
    def is_contiguous(self):
        return not self.gaps

    @property
    def authorized_registrations(self):
        return [registration for registration in self.registrations if registration.authorized]

    @property
    def authorized_sources(self):
        return sorted(set(registration.source_name
                          for registration in self.registrations if registration.authorized))

    @property
    def authorization_by_source(self):
        """Per-source authorization flags; a shared key never merges these."""
        result = {}
        for registration in self.registrations:
            result.setdefault(registration.source_name, []).append(registration.authorized)
        return result

    @property
    def authorized_by_source(self):
        """Per-source summary of :attr:`authorization_by_source`."""
        return dict((name, any(flags)) for name, flags in self.authorization_by_source.items())

    @property
    def retired_sources(self):
        return sorted(set(registration.source_name for registration in self.registrations
                          if registration.status == 'retired'))

    @property
    def status_by_source(self):
        """Per-source lifecycle statuses; a shared key never merges these."""
        result = {}
        for registration in self.registrations:
            result.setdefault(registration.source_name, []).append(registration.status)
        return result

    @property
    def is_retired(self):
        """True when every registration is retired or expired at the audit time."""
        return bool(self.registrations) and all(
            registration.status in ('retired', 'expired') for registration in self.registrations)

    @property
    def retired(self):
        """Alias for :attr:`is_retired`."""
        return self.is_retired

    def as_dict(self):
        return {
            'key_id': self.key_id,
            'algorithm': _ALGORITHM_NAMES.get(self.algorithm_oid, _oid_as_string(self.algorithm_oid)),
            'algorithm_oid': list(self.algorithm_oid),
            'subjects': self.subjects,
            'sources': self.sources,
            'is_shared': self.is_shared,
            'is_contiguous': self.is_contiguous,
            'is_retired': self.is_retired,
            'authorized_sources': self.authorized_sources,
            'authorized_by_source': self.authorized_by_source,
            'retired_sources': self.retired_sources,
            'authorization_by_source': self.authorization_by_source,
            'status_by_source': self.status_by_source,
            'coverage': [[_format_datetime(start), _format_datetime(end)] for start, end in self.coverage],
            'gaps': [[_format_datetime(start), _format_datetime(end)] for start, end in self.gaps],
            'certificates': [certificate.as_dict() for certificate in self.certificates],
            'registrations': [registration.as_dict() for registration in self.registrations],
        }

    def __repr__(self):
        return '<PublicKeyGroup key_id=%s sources=%r certificates=%d>' % (
            self.key_id[:16], self.sources, len(self.certificates))


class AuditFinding(object):
    """A structural problem found while auditing the supplied stores."""

    def __init__(self, code, message, severity='warning', source=None, alias=None, key_id=None):
        self.code = code
        self.message = message
        self.severity = severity
        self.source = source
        self.alias = alias
        self.key_id = key_id

    def as_dict(self):
        return {
            'code': self.code,
            'severity': self.severity,
            'message': self.message,
            'source': self.source,
            'alias': self.alias,
            'key_id': self.key_id,
        }

    def __repr__(self):
        return '<AuditFinding %s %s>' % (self.severity, self.code)


class AuditReport(object):
    """Read-only result of :func:`audit_keystores`."""

    def __init__(self, sources, at, registrations, groups, findings):
        self.sources = list(sources)
        self.at = _as_utc_datetime(at)
        self.registrations = list(registrations)
        self.groups = list(groups)
        self.findings = list(findings)

    @property
    def registrations_by_source(self):
        result = {}
        for registration in self.registrations:
            result.setdefault(registration.source_name, []).append(registration)
        return result

    @property
    def active_registrations(self):
        return [registration for registration in self.registrations if registration.status == 'active']

    @property
    def invalid_registrations(self):
        return [registration for registration in self.registrations if registration.status == 'invalid']

    @property
    def has_errors(self):
        return any(finding.severity == 'error' for finding in self.findings)

    @property
    def is_valid(self):
        """True when the audit found no unreadable certificates or error findings."""
        return not self.invalid_registrations and not self.has_errors

    @property
    def retired_groups(self):
        return [group for group in self.groups if group.is_retired]

    @property
    def shared_groups(self):
        return [group for group in self.groups if group.is_shared]

    def group_for_key(self, key_id):
        for group in self.groups:
            if group.key_id == key_id:
                return group
        return None

    def groups_for_subject(self, subject):
        """Return every group having a registration with the given subject string.

        Since grouping is by public key, one subject may map to multiple groups;
        that is exactly the same-subject/different-certificate case.
        """
        return [group for group in self.groups if subject in group.subjects]

    def as_dict(self):
        return {
            'audited_at': _format_datetime(self.at),
            'sources': [{
                'name': source.name,
                'store_type': source.store_type,
                'path': source.path,
                'approval_start': _format_datetime(source.approval_start),
                'approval_end': _format_datetime(source.approval_end),
                'retired': source.retired,
                'retired_at': _format_datetime(source.retired_at),
            } for source in self.sources],
            'groups': [group.as_dict() for group in self.groups],
            'findings': [finding.as_dict() for finding in self.findings],
        }

    def to_dict(self):
        """Alias for :meth:`as_dict`."""
        return self.as_dict()

    def __repr__(self):
        return '<AuditReport sources=%d registrations=%d groups=%d findings=%d>' % (
            len(self.sources), len(self.registrations), len(self.groups), len(self.findings))


def _certificate_chain(entry):
    chain = getattr(entry, 'cert_chain', None)
    if not chain:
        return []
    result = []
    for position, certificate in enumerate(chain):
        if isinstance(certificate, tuple):
            result.append((certificate[1], position))
        elif isinstance(certificate, TrustedCertEntry):
            result.append((certificate.cert, position))
        elif hasattr(certificate, 'cert'):
            result.append((certificate.cert, position))
        else:
            raise BadCertificateException('Unsupported certificate chain entry: %r' % (certificate,))
    return result


def _key_only_public_key(entry):
    """Return ``(spki, algorithm_oid)`` for a non-certificate public-key entry."""
    if isinstance(entry, BksKeyEntry):
        if entry.type == KEY_TYPE_PUBLIC:
            return entry.public_key_info, entry.algorithm_oid
        return None
    if isinstance(entry, BksSealedKeyEntry):
        if not entry.is_decrypted():
            return None
        try:
            if entry.type == KEY_TYPE_PUBLIC:
                return entry.public_key_info, entry.algorithm_oid
        except NotYetDecryptedException:
            return None
    return None


def _iter_registration_records(store):
    for alias, entry in sorted(store.entries.items()):
        if isinstance(entry, TrustedCertEntry):
            yield alias, 'trusted_certificate', 0, entry.cert, getattr(entry, 'timestamp', None), None, None
        elif isinstance(entry, PrivateKeyEntry):
            for der, position in _certificate_chain(entry):
                kind = 'private_key_certificate' if position == 0 else 'private_key_chain'
                yield alias, kind, position, der, getattr(entry, 'timestamp', None), None, None
        else:
            for der, position in _certificate_chain(entry):
                kind = 'key_certificate' if position == 0 else 'key_chain'
                yield alias, kind, position, der, getattr(entry, 'timestamp', None), None, None
            if not getattr(entry, 'cert_chain', None):
                key_info = _key_only_public_key(entry)
                if key_info is not None:
                    yield (alias, 'public_key', 0, None, getattr(entry, 'timestamp', None),
                           key_info[0], key_info[1])


def _coerce_sources(sources):
    if isinstance(sources, StoreSource):
        return [sources]
    result = []
    for source in sources:
        if isinstance(source, StoreSource):
            result.append(source)
        else:
            raise TypeError('Expected StoreSource instances, got %r' % (source,))
    return result


def _merge_group_findings(group, findings):
    for start, end in group.gaps:
        findings.append(AuditFinding(
            code='coverage_gap',
            message='No certificate for this public key is valid between %s and %s' % (
                _format_datetime(start), _format_datetime(end)),
            severity='warning',
            key_id=group.key_id,
        ))


def audit_keystores(sources, at=None, approval_start=None, approval_end=None,
                    require_continuous=True):
    """Build a read-only certificate audit report for one or more stores.

    :param sources: A :class:`StoreSource` or iterable of them.  Each source has
        its own store, approval window and retirement state.
    :param at: Audit instant (datetime/date/ISO string/POSIX timestamp).
        Defaults to the current UTC time.
    :param approval_start: Fallback approval start for sources that do not
        define one themselves.
    :param approval_end: Fallback approval end for sources that do not define
        one themselves.
    :param require_continuous: When true, report gaps in the validity coverage
        of a public key's certificate sequence.

    :returns: An :class:`AuditReport`.  The input stores are not modified.
    """
    sources = _coerce_sources(sources)
    at = _as_utc_datetime(at) if at is not None else datetime.datetime.utcnow()
    fallback_start = _as_utc_datetime(approval_start, 'approval_start')
    fallback_end = _as_utc_datetime(approval_end, 'approval_end')
    if fallback_start is not None and fallback_end is not None and fallback_start > fallback_end:
        raise ValueError('approval_start must not be later than approval_end')

    registrations = []
    findings = []

    for source in sources:
        for alias, entry_type, position, der, timestamp, spki, algorithm_oid in _iter_registration_records(source.store):
            certificate = None
            error = None
            if der is not None:
                try:
                    certificate = parse_certificate(der)
                except BadCertificateException as exception:
                    error = str(exception)
                    findings.append(AuditFinding(
                        code='invalid_certificate',
                        message=error,
                        severity='error',
                        source=source.name,
                        alias=alias,
                    ))

            registrations.append(Registration(
                source=source,
                alias=alias,
                entry_type=entry_type,
                position=position,
                certificate=certificate,
                entry_timestamp=timestamp,
                error=error,
                at=at,
                public_key_info=spki,
                algorithm_oid=algorithm_oid,
                approval_start=(source.approval_start if source.approval_start is not None else fallback_start),
                approval_end=(source.approval_end if source.approval_end is not None else fallback_end),
            ))

    groups_by_key = {}
    for registration in registrations:
        if registration.key_id is None:
            continue
        group = groups_by_key.get(registration.key_id)
        if group is None:
            group = PublicKeyGroup(registration.key_id,
                                   registration.public_key_info,
                                   registration.algorithm_oid,
                                   [], at)
            groups_by_key[registration.key_id] = group
        group.registrations.append(registration)

    groups = [groups_by_key[key_id] for key_id in sorted(groups_by_key)]
    for group in groups:
        group.registrations.sort(key=lambda r: (r.source_name, r.alias, r.position))
        if require_continuous:
            _merge_group_findings(group, findings)

    registrations.sort(key=lambda r: (r.source_name, r.alias, r.position))
    return AuditReport(sources, at, registrations, groups, findings)


def audit_stores(sources, at=None, approval_start=None, approval_end=None,
                 require_continuous=True):
    """Alias for :func:`audit_keystores`."""
    return audit_keystores(sources, at=at, approval_start=approval_start,
                           approval_end=approval_end,
                           require_continuous=require_continuous)


def load_source(name, filename, store_password, store_type=None, **kwargs):
    """Convenience wrapper around :meth:`StoreSource.from_file`."""
    return StoreSource.from_file(name, filename, store_password,
                                 store_type=store_type, **kwargs)
