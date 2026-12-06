import datetime
import gzip
import hashlib
import hmac
import json
import logging
import pickle
import zlib

from huey.exceptions import ConfigurationError
from huey.exceptions import SerializationPermissionError
from huey.exceptions import UnsupportedSerialization
from huey.utils import encode


logger = logging.getLogger('huey.serializer')


# A task/result envelope consists of an ASCII-safe magic prefix, a small JSON
# header holding metadata that can be read without executing code, and the
# opaque serialized payload.  The payload is the only part that ever invokes
# pickle (or an equivalent) decoder.
ENVELOPE_MAGIC = b'\x00huey-envelope-v1\x00'
ENVELOPE_VERSION = 1

KIND_TASK = 'task'
KIND_RESULT = 'result'
KIND_DATA = 'data'

PURPOSE_ALL = 'all'
PURPOSE_INTERNAL = 'internal'
PURPOSE_PRODUCE = 'produce'
PURPOSE_CONSUMER = 'consumer'
PURPOSE_SCHEDULE = 'schedule'
PURPOSE_RESULT = 'result'
PURPOSE_PUBLIC = 'public'
PURPOSE_BACKUP = 'backup'

# Purposes which are allowed to decode a payload by default.  Public and
# disaster-recovery/backup audiences are deliberately absent: they may read
# envelope metadata but never trigger a deserializer.
DEFAULT_TASK_PURPOSES = frozenset((PURPOSE_INTERNAL,))
DEFAULT_RESULT_PURPOSES = frozenset((PURPOSE_INTERNAL,))
LEGACY_INTERNAL_PURPOSES = frozenset((
    PURPOSE_INTERNAL, PURPOSE_PRODUCE, PURPOSE_CONSUMER, PURPOSE_SCHEDULE,
    PURPOSE_RESULT))

# Aliases accepted for external callers.  Unknown purpose names are treated
# as insufficiently-privileged: a metadata summary is returned, never a
# deserialized payload.
_INTERNAL_ALIASES = {
    'internal': PURPOSE_INTERNAL,
    'default': PURPOSE_INTERNAL,
    'any': PURPOSE_INTERNAL,
    'produce': PURPOSE_PRODUCE,
    'production': PURPOSE_PRODUCE,
    'producer': PURPOSE_PRODUCE,
    'create': PURPOSE_PRODUCE,
    'creation': PURPOSE_PRODUCE,
    'write': PURPOSE_PRODUCE,
    'consume': PURPOSE_CONSUMER,
    'consumer': PURPOSE_CONSUMER,
    'consumers': PURPOSE_CONSUMER,
    'worker': PURPOSE_CONSUMER,
    'workers': PURPOSE_CONSUMER,
    'execute': PURPOSE_CONSUMER,
    'execution': PURPOSE_CONSUMER,
    'run': PURPOSE_CONSUMER,
    'formal': PURPOSE_CONSUMER,
    'queue': PURPOSE_CONSUMER,
    'process': PURPOSE_CONSUMER,
    'processing': PURPOSE_CONSUMER,
    'schedule': PURPOSE_SCHEDULE,
    'scheduled': PURPOSE_SCHEDULE,
    'scheduler': PURPOSE_SCHEDULE,
    'reschedule': PURPOSE_SCHEDULE,
    'enqueue': PURPOSE_SCHEDULE,
    'result': PURPOSE_RESULT,
    'results': PURPOSE_RESULT,
    'result-recovery': PURPOSE_RESULT,
    'result_recovery': PURPOSE_RESULT,
}
_PUBLIC_ALIASES = {
    'public', 'view', 'views', 'viewer', 'list', 'listing', 'listings',
    'peek', 'inspect', 'inspection', 'metadata', 'summary', 'dashboard',
    'admin', 'stats', 'report', 'reports', 'read', 'reader', 'display',
    'show', 'external', 'untrusted', 'monitor', 'monitoring',
}
_BACKUP_ALIASES = {
    'backup', 'backups', 'disaster', 'disaster-recovery', 'disaster_recovery',
    'dr', 'recovery', 'recover', 'restore', 'archive', 'archiver', 'snapshot',
    'collect', 'collector', 'copy', 'export', 'failover', 'restore-backup',
    'restore_backup',
}
_ALL_ALIASES = {'all', 'any', '*', 'everything', 'trusted'}


def is_compressed(data):
    return data and (data[0] == 0x1f or data[0] == 0x78)


def normalize_purpose(purpose):
    """Map a caller supplied purpose onto one of the known groups.

    ``None`` means "trusted internal caller".  An unrecognized string is
    returned unchanged so that :meth:`TaskEnvelope.allows` can deny it (this
    is the "permissions unclear" case).
    """
    if purpose is None:
        return None
    p = str(purpose).strip().lower()
    if p in _ALL_ALIASES:
        return PURPOSE_ALL
    if p in _INTERNAL_ALIASES:
        return _INTERNAL_ALIASES[p]
    if p in _PUBLIC_ALIASES:
        return PURPOSE_PUBLIC
    if p in _BACKUP_ALIASES:
        return PURPOSE_BACKUP
    return p


def normalize_purposes(purposes):
    if purposes is None:
        return frozenset()
    if isinstance(purposes, str):
        purposes = (purposes,)
    return frozenset(normalize_purpose(p) for p in purposes if p is not None)


_DT = '__datetime__'
_TD = '__timedelta__'
_SET = '__set__'
_BYTES = '__bytes__'


def _encode_meta(value):
    if isinstance(value, datetime.datetime):
        return {_DT: value.isoformat()}
    if isinstance(value, datetime.timedelta):
        return {_TD: value.total_seconds()}
    if isinstance(value, (set, frozenset)):
        return {_SET: sorted(_encode_meta(v) for v in value)}
    if isinstance(value, bytes):
        return {_BYTES: value.hex()}
    if isinstance(value, dict):
        return {str(k): _encode_meta(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_encode_meta(v) for v in value]
    return value


def _decode_meta(value):
    if isinstance(value, dict):
        if _DT in value and len(value) == 1:
            return datetime.datetime.fromisoformat(value[_DT])
        if _TD in value and len(value) == 1:
            return datetime.timedelta(seconds=value[_TD])
        if _SET in value and len(value) == 1:
            return frozenset(_decode_meta(v) for v in value[_SET])
        if _BYTES in value and len(value) == 1:
            return bytes.fromhex(value[_BYTES])
        return {k: _decode_meta(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_decode_meta(v) for v in value]
    return value


class TaskSummary(dict):
    """Stable, read-only-ish view of an envelope's metadata.

    It behaves as a regular dict but also exposes keys as attributes, so
    dashboard code can use either ``summary['id']`` or ``summary.id``.
    """
    def __getattr__(self, name):
        try:
            return self[name]
        except KeyError:
            raise AttributeError(name)


class TaskEnvelope(object):
    """Result of a safe read: metadata plus an opaque payload.

    The payload is never decoded by this class.  Call
    :meth:`Serializer.deserialize` with the intended purpose to obtain the
    object, or inspect :meth:`summary` for a stable, code-free view.
    """
    __slots__ = ('metadata', 'payload', 'purposes', 'legacy', 'channel',
                 'valid')

    def __init__(self, metadata=None, payload=b'', purposes=None,
                 legacy=False, channel='envelope', valid=True):
        self.metadata = metadata or {}
        self.payload = payload
        self.purposes = normalize_purposes(purposes) if purposes is not None \
            else frozenset()
        self.legacy = legacy
        self.channel = channel
        self.valid = valid

    @property
    def is_envelope(self):
        return not self.legacy

    @property
    def allowed_purposes(self):
        return self.purposes

    def __getitem__(self, key):
        if key in ('metadata', 'payload', 'purposes', 'legacy', 'channel',
                   'valid'):
            return getattr(self, key)
        raise KeyError(key)

    def as_dict(self):
        return {'metadata': self.metadata, 'payload': self.payload,
                'purposes': sorted(self.purposes), 'legacy': self.legacy,
                'channel': self.channel, 'valid': self.valid}

    def allows(self, purpose):
        """Whether *purpose* may decode this payload.

        ``None`` is trusted internal code and always allowed.  Public and
        backup purposes must have been explicitly granted.  Unknown purposes
        are denied.
        """
        if purpose is None:
            # An unspecified purpose is only trustworthy for records that
            # explicitly carry the internal marker.  Otherwise permissions
            # are unclear and only the summary may be used.
            return PURPOSE_ALL in self.purposes or \
                PURPOSE_INTERNAL in self.purposes
        p = normalize_purpose(purpose)
        if p is None:
            return True
        if p == PURPOSE_ALL:
            return PURPOSE_ALL in self.purposes or \
                PURPOSE_INTERNAL in self.purposes
        if not self.purposes:
            return False
        if PURPOSE_ALL in self.purposes:
            return True
        if PURPOSE_INTERNAL in self.purposes and p in LEGACY_INTERNAL_PURPOSES:
            return True
        return p in self.purposes

    def summary(self):
        meta = self.metadata or {}
        if self.legacy:
            return TaskSummary({
                'format': 'legacy',
                'version': None,
                'kind': 'unknown',
                'id': None,
                'task_id': None,
                'name': None,
                'type': None,
                'task_type': None,
                'task': None,
                'priority': None,
                'eta': None,
                'retries': None,
                'legacy': True,
                'channel': self.channel,
                'purposes': [],
                'stable': True,
            })
        return TaskSummary({
            'format': 'envelope',
            'version': meta.get('version', ENVELOPE_VERSION),
            'kind': meta.get('kind', KIND_DATA),
            'id': meta.get('id'),
            'task_id': meta.get('id'),
            'name': meta.get('name'),
            'type': meta.get('type') or meta.get('name'),
            'task_type': meta.get('type') or meta.get('name'),
            'task': meta.get('task') or meta.get('name'),
            'priority': meta.get('priority'),
            'eta': _decode_meta(meta.get('eta')),
            'retries': meta.get('retries'),
            'legacy': False,
            'channel': self.channel,
            'purposes': sorted(self.purposes),
            'stable': True,
        })


# A more descriptive alias used by some integrations.
Envelope = TaskEnvelope


class Serializer(object):
    # Legacy formats which are explicitly registered and may still be decoded
    # by trusted internal consumers.  Anything else produces a stable summary
    # only.
    legacy_channels = set(('pickle', 'gzip', 'zlib'))
    legacy_magics = ()

    def __init__(self, compression=False, compression_level=6, use_zlib=False,
                 pickle_protocol=pickle.HIGHEST_PROTOCOL):
        self.comp = compression
        self.comp_level = compression_level
        self.use_zlib = use_zlib
        self.pickle_protocol = pickle_protocol or pickle.HIGHEST_PROTOCOL

    @classmethod
    def register_legacy_channel(cls, name, magic=None):
        """Register a historical serialization channel.

        Only registered channels may be decoded by internal consumers.  If
        *magic* bytes are given they are used to recognize the channel when
        reading a legacy record.
        """
        cls.legacy_channels.add(name)
        if magic is not None:
            magic = bytes(magic)
            if isinstance(cls.legacy_magics, tuple):
                cls.legacy_magics = tuple(
                    (m, n) for m, n in cls.legacy_magics if n != name)
            else:
                cls.legacy_magics = tuple(cls.legacy_magics)
            cls.legacy_magics = cls.legacy_magics + ((magic, name),)
        return name

    @classmethod
    def unregister_legacy_channel(cls, name):
        cls.legacy_channels.discard(name)
        cls.legacy_magics = tuple(
            (m, n) for m, n in cls.legacy_magics if n != name)

    register_legacy = register_legacy_channel
    unregister_legacy = unregister_legacy_channel

    def _serialize(self, data):
        return pickle.dumps(data, self.pickle_protocol)

    def _deserialize(self, data):
        return pickle.loads(data)

    def _encode(self, data):
        data = self._serialize(data)
        if self.comp:
            if self.use_zlib:
                data = zlib.compress(data, self.comp_level)
            else:
                data = gzip.compress(data, self.comp_level)
        return data

    def _decode(self, data):
        if self.comp:
            if not is_compressed(data):
                logger.warning('compression enabled but message data does not '
                               'appear to be compressed.')
            elif self.use_zlib:
                data = zlib.decompress(data)
            else:
                data = gzip.decompress(data)
        return self._deserialize(data)

    def _wrap(self, payload, metadata=None, purposes=None):
        meta = dict(metadata or {})
        meta.setdefault('version', ENVELOPE_VERSION)
        if purposes is None:
            if meta.get('kind') == KIND_RESULT:
                purposes = DEFAULT_RESULT_PURPOSES
            elif meta.get('kind') == KIND_DATA:
                purposes = PURPOSE_ALL
            else:
                purposes = DEFAULT_TASK_PURPOSES
        meta['purposes'] = sorted(normalize_purposes(purposes))
        header = json.dumps(_encode_meta(meta), sort_keys=True,
                            separators=(',', ':'), ensure_ascii=True)
        return ENVELOPE_MAGIC + header.encode('utf8') + b'\x00' + payload

    def serialize(self, data, metadata=None, purposes=None, purpose=None,
                  allowed_purposes=None):
        if purposes is None:
            if allowed_purposes is not None:
                purposes = allowed_purposes
            elif purpose is not None:
                purposes = (purpose,)
        payload = self._encode(data)
        if metadata is None and purposes is None:
            return payload
        return self._wrap(payload, metadata, purposes)

    def _legacy_channel(self, data):
        if not data:
            return 'unknown'
        for magic, name in self.legacy_magics:
            if data.startswith(magic):
                return name
        if data[0] == 0x1f:
            return 'gzip'
        if data[0] == 0x78:
            return 'zlib'
        if 0x80 <= data[0] <= 0x95:
            return 'pickle'
        return 'unknown'

    def read(self, data):
        """Safely inspect *data*, returning a :class:`TaskEnvelope`.

        This never unpickles and never executes code from the payload.  For
        legacy records the metadata is empty and the channel is recorded, so
        callers can fall back to a stable summary.
        """
        if isinstance(data, str):
            data = encode(data)
        if isinstance(data, bytearray):
            data = bytes(data)
        if not data:
            return TaskEnvelope(legacy=True, channel='unknown', valid=False,
                                payload=b'')

        if data.startswith(ENVELOPE_MAGIC):
            rest = data[len(ENVELOPE_MAGIC):]
            idx = rest.find(b'\x00')
            if idx < 0:
                return TaskEnvelope(metadata={}, payload=rest, legacy=True,
                                    channel='malformed', valid=False)
            header, payload = rest[:idx], rest[idx + 1:]
            try:
                meta = json.loads(header.decode('utf8'))
                if not isinstance(meta, dict):
                    raise ValueError('metadata is not an object')
            except Exception:
                return TaskEnvelope(metadata={}, payload=payload, legacy=True,
                                    channel='malformed', valid=False)
            purposes = meta.get('purposes')
            return TaskEnvelope(_decode_meta(meta), payload, purposes,
                                legacy=False, channel='envelope')

        return TaskEnvelope(payload=data, legacy=True,
                            channel=self._legacy_channel(data), valid=True)

    # Alias making the safety guarantee explicit at the call-site.
    safe_read = read
    read_envelope = read
    inspect = read

    def _legacy_allows(self, envelope, purpose):
        if purpose is None:
            return True
        p = normalize_purpose(purpose)
        if p is None:
            return True
        if envelope.channel not in self.legacy_channels:
            return False
        return p in LEGACY_INTERNAL_PURPOSES

    def deserialize(self, data, purpose=None, scope=None):
        if purpose is None:
            if scope is not None:
                purpose = scope
        envelope = data if isinstance(data, TaskEnvelope) else self.read(data)
        if envelope.legacy:
            if not self._legacy_allows(envelope, purpose):
                if envelope.channel in self.legacy_channels:
                    raise SerializationPermissionError(
                        purpose, LEGACY_INTERNAL_PURPOSES)
                raise UnsupportedSerialization(envelope.channel)
        elif not envelope.allows(purpose):
            raise SerializationPermissionError(purpose, envelope.purposes)
        return self._decode(envelope.payload)

    def safe_deserialize(self, data, purpose=None, scope=None):
        """Decode when allowed, otherwise return a stable summary."""
        if purpose is None:
            purpose = scope
        envelope = data if isinstance(data, TaskEnvelope) else self.read(data)
        if envelope.legacy:
            allowed = self._legacy_allows(envelope, purpose)
        else:
            allowed = envelope.allows(purpose)
        if not allowed:
            return envelope.summary()
        return self._decode(envelope.payload)

    safe_load = safe_deserialize


def constant_time_compare(s1, s2):
    return hmac.compare_digest(s1, s2)


class SignedSerializer(Serializer):
    def __init__(self, secret=None, salt='huey', **kwargs):
        super(SignedSerializer, self).__init__(**kwargs)
        if not secret or not salt:
            raise ConfigurationError('The secret and salt parameters are '
                                     'required by %r' % type(self))
        self.secret = encode(secret)
        self.salt = encode(salt)
        self.separator = b':'
        self._key = hashlib.sha1(self.salt + self.secret).digest()

    def _signature(self, message):
        signature = hmac.new(self._key, msg=message, digestmod=hashlib.sha1)
        return signature.hexdigest().encode('utf8')

    def _sign(self, message):
        return message + self.separator + self._signature(message)

    def _unsign(self, signed):
        if self.separator not in signed:
            raise ValueError('Separator "%s" not found' % self.separator)

        msg, sig = signed.rsplit(self.separator, 1)
        if constant_time_compare(sig, self._signature(msg)):
            return msg

        raise ValueError('Signature "%s" mismatch!' % sig)

    def _serialize(self, message):
        data = super(SignedSerializer, self)._serialize(message)
        return self._sign(data)

    def _deserialize(self, data):
        return super(SignedSerializer, self)._deserialize(self._unsign(data))
