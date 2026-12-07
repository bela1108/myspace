"""Optional key and tag blinding with generation rotation.

The helpers in this module keep tenant identifiers out of SQLite key and tag
columns and out of filesystem paths. The persistent representation is a
keyed, versioned token. Old generations remain available through an explicit
compatibility window so records written before a material rotation can still
be resolved by their original logical identifier.

Blinding secrets are process configuration and are never written to the cache
directory. On a shared-disk restart, reconstruct the codec with the current
material and any legacy materials allowed by the compatibility window.
"""

import hashlib
import hmac
import json
import re
import zlib
from collections import namedtuple


BLINDING_FORMAT = 'dcblind'
KEY_DOMAIN = 'key'
TAG_DOMAIN = 'tag'

_TOKEN_PATTERN = re.compile(
    r'^dcblind1-g(?P<generation>[0-9]+)-(?P<domain>[kt])'
    r'-(?P<digest>[0-9a-f]{64})-(?P<checksum>[0-9a-f]{8})$'
)

EncodedIdentifier = namedtuple(
    'EncodedIdentifier',
    ('token', 'generation', 'domain', 'digest', 'checksum'),
)


class BlindingError(Exception):
    """Base class for key blinding configuration and validation errors."""


class UnknownGenerationError(BlindingError):
    """Raised when a generation has no configured blinding material."""


class KeyChecksumError(BlindingError):
    """Raised when a blinded identifier fails its conflict checksum."""


class KeyCollisionError(BlindingError):
    """Raised when two logical identifiers produce one index digest."""


def normalize_secret(secret):
    """Return blinding material as bytes."""
    if isinstance(secret, str):
        return secret.encode('utf-8')
    if isinstance(secret, (bytes, bytearray)):
        return bytes(secret)
    raise TypeError('blinding secret must be str, bytes, or bytearray')


def canonicalize(value):
    """Return a stable byte representation for a logical cache identifier."""
    if value is None:
        return b'none'
    if isinstance(value, bool):
        return b'bool\x00' + (b'1' if value else b'0')
    if isinstance(value, str):
        return b'str\x00' + value.encode('utf-8')
    if isinstance(value, bytes):
        return b'bytes\x00' + value
    if isinstance(value, int):
        return b'int\x00' + str(value).encode('ascii')
    if isinstance(value, float):
        return b'float\x00' + repr(value).encode('ascii')
    try:
        encoded = json.dumps(
            value, sort_keys=True, separators=(',', ':'), default=str
        ).encode('utf-8')
        return b'json\x00' + encoded
    except (TypeError, ValueError):
        return b'repr\x00' + repr(value).encode('utf-8', 'replace')


def conflict_checksum(generation, domain_code, digest_hex):
    """Return an eight-character integrity checksum for an index digest."""
    data = '%d-%s-%s' % (generation, domain_code, digest_hex)
    return '%08x' % (zlib.crc32(data.encode('ascii')) & 0xFFFFFFFF)


def parse_identifier(token):
    """Parse and verify a token produced by BlindKeyCodec."""
    match = _TOKEN_PATTERN.match(token) if isinstance(token, str) else None
    if match is None:
        raise KeyChecksumError('invalid blinded identifier format')

    generation = int(match.group('generation'))
    domain_code = match.group('domain')
    domain = KEY_DOMAIN if domain_code == 'k' else TAG_DOMAIN
    digest = match.group('digest')
    checksum = match.group('checksum')
    expected = conflict_checksum(generation, domain_code, digest)

    if not hmac.compare_digest(checksum, expected):
        raise KeyChecksumError('blinded identifier checksum mismatch')

    return EncodedIdentifier(
        token=token,
        generation=generation,
        domain=domain,
        digest=digest,
        checksum=checksum,
    )


class KeyTransform:
    """Optional transformation protocol used by diskcache.Cache."""

    def encode(self, key, generation=None, domain=KEY_DOMAIN):
        """Return the persistent representation of key."""
        raise NotImplementedError

    def candidates(self, key, domain=KEY_DOMAIN):
        """Yield persistent representations to try for a logical key."""
        yield self.encode(key, domain=domain)

    def encode_tag(self, tag, generation=None):
        """Return the persistent representation of a tag."""
        return self.encode(tag, generation, TAG_DOMAIN)

    def tag_candidates(self, tag):
        """Yield tag representations to try during tag eviction."""
        yield from self.candidates(tag, TAG_DOMAIN)

    def redact(self, key):
        """Return a diagnostic-safe label that never contains key."""
        return '<redacted-key>'


class CallableKeyTransform(KeyTransform):
    """Adapt a simple key-to-persistent-key callable."""

    def __init__(self, transform, tag_transform=None):
        self._transform = transform
        self._tag_transform = tag_transform or transform

    def encode(self, key, generation=None, domain=KEY_DOMAIN):
        transform = (
            self._tag_transform if domain == TAG_DOMAIN else self._transform
        )
        return transform(key)

    def redact(self, key):
        return '<transformed-key>'


class BlindKeyCodec(KeyTransform):
    """Keyed HMAC token codec with rotating generations and a window.

    :param materials: mapping of generation number to blinding secret, or a
        single secret used with current_generation/generation.
    :param int current_generation: generation used for new writes.
    :param int legacy_window: number of immediately preceding generations
        accepted for reads and tag eviction. None accepts every configured
        legacy generation; 0 disables legacy resolution.
    :param allowed_legacy_generations: optional explicit allow-list intersected
        with the generations selected by legacy_window.
    :param str domain: default domain used when encoding keys.
    :param secret: convenience secret when materials is omitted.
    :param int generation: convenience generation for secret.
    """

    def __init__(
        self,
        materials=None,
        current_generation=None,
        legacy_window=1,
        allowed_legacy_generations=None,
        domain=KEY_DOMAIN,
        secret=None,
        generation=1,
    ):
        if materials is None:
            if secret is None:
                raise TypeError('materials or secret is required')
            materials = {generation: secret}

        if isinstance(materials, (str, bytes, bytearray)):
            materials = {current_generation or generation: materials}

        normalized = {
            int(generation_number): normalize_secret(material)
            for generation_number, material in materials.items()
        }
        if not normalized:
            raise ValueError('at least one blinding material is required')

        if current_generation is None:
            current_generation = max(normalized)
        current_generation = int(current_generation)
        if current_generation not in normalized:
            raise UnknownGenerationError(
                'missing material for current generation %d'
                % current_generation
            )

        if legacy_window is not None:
            legacy_window = max(0, int(legacy_window))

        if allowed_legacy_generations is not None:
            allowed_legacy_generations = {
                int(value) for value in allowed_legacy_generations
            }

        self._materials = normalized
        self.current_generation = current_generation
        self.legacy_window = legacy_window
        self.allowed_legacy_generations = allowed_legacy_generations
        self.default_domain = domain

    @property
    def generations(self):
        """Configured generation numbers."""
        return tuple(sorted(self._materials))

    @property
    def legacy_generations(self):
        """Allowed old generations, newest first."""
        current = self.current_generation
        if self.legacy_window is None:
            selected = [
                generation
                for generation in self._materials
                if generation != current
            ]
        else:
            lower_bound = current - self.legacy_window
            selected = [
                generation
                for generation in self._materials
                if lower_bound <= generation < current
            ]

        if self.allowed_legacy_generations is not None:
            selected = [
                generation
                for generation in selected
                if generation in self.allowed_legacy_generations
            ]

        return tuple(sorted(selected, reverse=True))

    def material(self, generation):
        """Return the secret for generation."""
        try:
            return self._materials[int(generation)]
        except KeyError:
            raise UnknownGenerationError(
                'unknown blinding generation %r' % (generation,)
            ) from None

    def identifier(self, key, generation=None, domain=None):
        """Build and verify the opaque identifier for key."""
        generation = (
            self.current_generation if generation is None else int(generation)
        )
        domain = domain or self.default_domain
        if domain == KEY_DOMAIN:
            domain_code = 'k'
        elif domain == TAG_DOMAIN:
            domain_code = 't'
        else:
            domain_code = 'k'
            domain = KEY_DOMAIN

        material = self.material(generation)
        authenticated = domain.encode('utf-8') + b'\x00' + canonicalize(key)
        digest = hmac.new(material, authenticated, hashlib.sha256).digest()
        digest_hex = digest.hex()
        checksum = conflict_checksum(generation, domain_code, digest_hex)
        token = '%s1-g%d-%s-%s-%s' % (
            BLINDING_FORMAT,
            generation,
            domain_code,
            digest_hex,
            checksum,
        )
        return EncodedIdentifier(
            token=token,
            generation=generation,
            domain=domain,
            digest=digest_hex,
            checksum=checksum,
        )

    def encode(self, key, generation=None, domain=KEY_DOMAIN):
        """Encode key using the current or specified generation."""
        return self.identifier(key, generation, domain).token

    def candidates(self, key, domain=KEY_DOMAIN):
        """Yield current then allowed legacy identifiers."""
        yield self.identifier(key, self.current_generation, domain)
        for generation in self.legacy_generations:
            yield self.identifier(key, generation, domain)

    def encode_tag(self, tag, generation=None):
        """Encode a tag with the dedicated tag domain."""
        return self.encode(tag, generation, TAG_DOMAIN)

    def tag_candidates(self, tag):
        """Yield current then allowed legacy tag identifiers."""
        yield from self.candidates(tag, TAG_DOMAIN)

    def checksum(self, key, generation=None, domain=KEY_DOMAIN):
        """Return the conflict checksum for an encoded identifier."""
        return self.identifier(key, generation, domain).checksum

    def verify_token(self, token, key=None):
        """Parse token and optionally verify it against logical key."""
        identifier = parse_identifier(token)
        if key is not None:
            expected = self.identifier(
                key, identifier.generation, identifier.domain
            ).token
            if not hmac.compare_digest(expected, token):
                raise KeyChecksumError('blinded identifier does not match key')
        return identifier

    def verify_batch(self, keys, domain=KEY_DOMAIN):
        """Verify checksums and reject duplicate index digests."""
        records = [self.identifier(key, domain=domain) for key in keys]
        seen = set()
        for record in records:
            if record.digest in seen:
                raise KeyCollisionError('duplicate blinded index digest')
            seen.add(record.digest)
        return records

    def redact(self, key):
        """Return a stable diagnostic label without exposing key."""
        try:
            identifier = self.identifier(key)
        except BlindingError:
            return '<blinded-key>'
        return '<blinded:%s:g%d:%s>' % (
            identifier.domain,
            identifier.generation,
            identifier.checksum,
        )

    def rotate(
        self,
        secret,
        generation=None,
        legacy_window=None,
        allowed_legacy_generations=None,
    ):
        """Return a new codec with secret added as the current generation."""
        materials = dict(self._materials)
        new_generation = (
            self.current_generation + 1
            if generation is None
            else int(generation)
        )
        if new_generation in materials:
            raise ValueError(
                'generation %d already has blinding material' % new_generation
            )
        materials[new_generation] = normalize_secret(secret)
        return type(self)(
            materials=materials,
            current_generation=new_generation,
            legacy_window=self.legacy_window
            if legacy_window is None
            else legacy_window,
            allowed_legacy_generations=self.allowed_legacy_generations
            if allowed_legacy_generations is None
            else allowed_legacy_generations,
            domain=self.default_domain,
        )
