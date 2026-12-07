"""Acceptance and regression tests for blinded case-number caching."""

import pathlib
import sqlite3
from unittest import mock

import pytest

import diskcache as dc
from diskcache import BlindKeyCodec, KeyChecksumError
from diskcache.blinding import parse_identifier


CASE_A = 'CASE-2026-000127'
CASE_B = 'CASE-2026-000128'
MISSING_CASE = 'CASE-2026-000999'
SECRET_ONE = b'case-blind-material-generation-1'
SECRET_TWO = b'case-blind-material-generation-2'


def codec_v1():
    return BlindKeyCodec(secret=SECRET_ONE, generation=1)


def codec_v2():
    return codec_v1().rotate(SECRET_TWO)


def assert_directory_has_no_identifiers(directory, identifiers):
    directory = pathlib.Path(directory)
    needles = [identifier.encode('utf-8') for identifier in identifiers]

    for path in directory.rglob('*'):
        relative_path = str(path.relative_to(directory))
        for identifier in identifiers:
            assert identifier not in relative_path

        if path.is_file():
            data = path.read_bytes()
            for needle in needles:
                assert needle not in data, path


def assert_sqlite_has_no_identifiers(directory, identifiers):
    database_path = pathlib.Path(directory) / 'cache.db'
    connection = sqlite3.connect(
        'file:%s?mode=ro' % database_path, uri=True
    )
    try:
        cache_rows = connection.execute(
            'SELECT key, raw, tag, filename, value FROM Cache'
        ).fetchall()
        settings_rows = connection.execute(
            'SELECT key, value FROM Settings'
        ).fetchall()
    finally:
        connection.close()

    def reject_identifier(value):
        if value is None:
            return
        if isinstance(value, (bytes, bytearray, sqlite3.Binary)):
            data = bytes(value)
        else:
            data = str(value).encode('utf-8', 'replace')
        for identifier in identifiers:
            assert identifier.encode('utf-8') not in data

    for row in cache_rows + settings_rows:
        for value in row:
            reject_identifier(value)


def test_codec_generation_window_and_conflict_checksum():
    first = codec_v1()
    identifier_a = first.identifier(CASE_A)
    identifier_b = first.identifier(CASE_B)

    assert identifier_a.token != identifier_b.token
    assert identifier_a.checksum != identifier_b.checksum
    records = first.verify_batch([CASE_A, CASE_B])
    assert len({record.digest for record in records}) == 2
    assert first.verify_token(identifier_a.token, CASE_A) == identifier_a

    tampered = identifier_a.token[:-1] + (
        '0' if identifier_a.token[-1] != '0' else '1'
    )
    with pytest.raises(KeyChecksumError):
        first.verify_token(tampered)

    second = first.rotate(SECRET_TWO)
    assert second.current_generation == 2
    assert second.legacy_generations == (1,)
    assert [
        identifier.generation for identifier in second.candidates(CASE_A)
    ] == [2, 1]

    closed_window = BlindKeyCodec(
        materials={1: SECRET_ONE, 2: SECRET_TWO},
        current_generation=2,
        legacy_window=0,
    )
    assert [
        identifier.generation
        for identifier in closed_window.candidates(CASE_A)
    ] == [2]

    explicit_allow_list = BlindKeyCodec(
        materials={1: SECRET_ONE, 2: SECRET_TWO},
        current_generation=2,
        legacy_window=None,
        allowed_legacy_generations=(1,),
    )
    assert explicit_allow_list.legacy_generations == (1,)


def test_case_numbers_survive_rotation_restart_eviction_and_scan(tmp_path):
    directory = tmp_path / 'shared-work-disk'
    first_codec = codec_v1()

    with dc.Cache(directory, key_transform=first_codec, tag_index=True) as cache:
        assert cache.set(
            CASE_A, {'case_status': 'open', 'stage': 'evidence'}, tag=CASE_A
        )
        assert cache.set(
            CASE_B, {'case_status': 'review', 'stage': 'judgment'}, tag=CASE_B
        )

        assert cache.get(CASE_A) == {
            'case_status': 'open',
            'stage': 'evidence',
        }
        assert cache.get(CASE_B) == {
            'case_status': 'review',
            'stage': 'judgment',
        }
        tagged_value, stored_tag = cache.get(CASE_A, tag=True)
        assert tagged_value['case_status'] == 'open'
        assert stored_tag.startswith('dcblind1-g1-t-')
        assert cache.check() == []

        diagnostics = cache.diagnose_key(CASE_A)
        assert CASE_A not in repr(diagnostics)
        assert CASE_A not in str(diagnostics)

        with pytest.raises(KeyError) as exc_info:
            cache[MISSING_CASE]
        assert MISSING_CASE not in str(exc_info.value)

    second_codec = first_codec.rotate(SECRET_TWO)

    with dc.Cache(directory, key_transform=second_codec, tag_index=True) as cache:
        assert cache.get(CASE_A) == {
            'case_status': 'open',
            'stage': 'evidence',
        }
        assert cache.get(CASE_B) == {
            'case_status': 'review',
            'stage': 'judgment',
        }
        assert CASE_A in cache
        assert CASE_B in cache

        diagnostics = cache.diagnose_key(CASE_A)
        assert diagnostics['redacted'].startswith('<blinded:key:g2:')
        assert [
            (candidate['generation'], candidate['found'])
            for candidate in diagnostics['candidates']
        ] == [(2, False), (1, True)]
        assert CASE_A not in repr(diagnostics)

        database_path = directory / 'cache.db'
        with sqlite3.connect(database_path) as connection:
            key_rows = connection.execute('SELECT key, tag FROM Cache').fetchall()

        stored_keys = [row[0] for row in key_rows]
        stored_tags = [str(row[1]) for row in key_rows]
        assert any(key.startswith('dcblind1-g1-k-') for key in stored_keys)
        assert any(tag.startswith('dcblind1-g1-t-') for tag in stored_tags)

        assert_sqlite_has_no_identifiers(
            directory, [CASE_A, CASE_B, MISSING_CASE]
        )
        assert_directory_has_no_identifiers(
            directory, [CASE_A, CASE_B, MISSING_CASE]
        )

        assert cache.evict(CASE_A) == 1
        assert cache.get(CASE_A, default='invalidated') == 'invalidated'
        assert cache.get(CASE_B) == {
            'case_status': 'review',
            'stage': 'judgment',
        }
        assert cache.check() == []

    with dc.Cache(directory, key_transform=second_codec, tag_index=True) as reopened:
        assert reopened.get(CASE_A) is None
        assert reopened.get(CASE_B) == {
            'case_status': 'review',
            'stage': 'judgment',
        }
        assert reopened.evict(CASE_B) == 1

    assert_sqlite_has_no_identifiers(directory, [CASE_A, CASE_B])
    assert_directory_has_no_identifiers(directory, [CASE_A, CASE_B])


def test_legacy_window_controls_restart_lookup(tmp_path):
    directory = tmp_path / 'window-cache'
    with dc.Cache(directory, key_transform=codec_v1()) as cache:
        cache.set(CASE_A, 'legacy-record')

    disabled = BlindKeyCodec(
        materials={1: SECRET_ONE, 2: SECRET_TWO},
        current_generation=2,
        legacy_window=0,
    )
    with dc.Cache(directory, key_transform=disabled) as cache:
        assert cache.get(CASE_A) is None
        diagnostics = cache.diagnose_key(CASE_A)
        assert [item['found'] for item in diagnostics['candidates']] == [False]

    allowed = codec_v2()
    with dc.Cache(directory, key_transform=allowed) as cache:
        assert cache.get(CASE_A) == 'legacy-record'


def test_batch_invalidation_covers_current_and_legacy_rows(tmp_path):
    directory = tmp_path / 'batch-cache'
    with dc.Cache(directory, key_transform=codec_v1()) as cache:
        cache.set(CASE_A, 'old-a', tag='batch-tag-a')
        cache.set(CASE_B, 'old-b', tag='batch-tag-b')

    with dc.Cache(directory, key_transform=codec_v2()) as cache:
        cache.set(CASE_A, 'new-a')
        cache.set(CASE_B, 'new-b')
        assert cache.get(CASE_A) == 'new-a'
        assert cache.get(CASE_B) == 'new-b'

        tag_result = cache.invalidate(
            tags=['batch-tag-a', 'batch-tag-b'],
        )
        assert tag_result == {'keys': 0, 'tags': 2}
        assert cache.invalidate_keys([CASE_A, CASE_B]) == 2
        assert cache.get(CASE_A) is None
        assert cache.get(CASE_B) is None
        assert cache.evict('batch-tag-a') == 0
        assert cache.evict('batch-tag-b') == 0


def test_callable_transform_and_index_integration(tmp_path):
    def transform(key):
        return 'safe-index-' + str(abs(hash(str(key))))

    with dc.Cache(
        tmp_path / 'callable-cache',
        key_transform=dc.CallableKeyTransform(transform),
    ) as cache:
        cache[CASE_A] = 'record'
        assert cache[CASE_A] == 'record'
        cache.set('callable-tag-key', 'tagged', tag='sensitive-tag')
        assert cache.get('callable-tag-key') == 'tagged'
        assert cache.get('callable-tag-key', tag=True)[1] == transform(
            'sensitive-tag'
        )
        with pytest.raises(KeyError) as exc_info:
            cache[MISSING_CASE]
        assert MISSING_CASE not in str(exc_info.value)

    index = dc.Index(
        str(tmp_path / 'blinded-index'), key_transform=codec_v1()
    )
    try:
        index[CASE_A] = 'index-record'
        assert index[CASE_A] == 'index-record'
        assert list(index) == [codec_v1().encode(CASE_A)]
        assert index.pop(CASE_A) == 'index-record'
    finally:
        index.cache.close()


def test_fanout_cache_forwards_key_transform(tmp_path):
    with dc.FanoutCache(
        tmp_path / 'fanout-cache', shards=2, key_transform=codec_v2()
    ) as cache:
        cache.set(CASE_A, 'fanout-a', tag=CASE_A)
        cache.set(CASE_B, 'fanout-b', tag=CASE_B)
        assert cache.get(CASE_A) == 'fanout-a'
        assert cache.get(CASE_B) == 'fanout-b'
        assert cache.evict(CASE_A) == 1
        assert cache.get(CASE_A) is None
        assert cache.get(CASE_B) == 'fanout-b'
        redacted = cache.redact_key(CASE_A)
        assert CASE_A not in redacted
        with pytest.raises(KeyError) as exc_info:
            cache[MISSING_CASE]
        assert MISSING_CASE not in str(exc_info.value)

    assert_directory_has_no_identifiers(
        tmp_path / 'fanout-cache', [CASE_A, CASE_B]
    )


def test_codec_value_types_validation_and_collision_check():
    codec = codec_v1()

    for value in (None, True, 123, 1.25, b'binary-id', {'tenant': 7}):
        token = codec.encode(value)
        assert codec.verify_token(token, value).token == token

    with pytest.raises(TypeError):
        BlindKeyCodec(secret=123)
    with pytest.raises(ValueError):
        BlindKeyCodec(materials={})
    with pytest.raises(dc.UnknownGenerationError):
        BlindKeyCodec(materials={1: SECRET_ONE}, current_generation=2)
    with pytest.raises(KeyChecksumError):
        parse_identifier('not-a-blinded-token')
    with pytest.raises(KeyChecksumError):
        codec.verify_token(codec.encode(CASE_A), key=CASE_B)
    with pytest.raises(ValueError):
        codec.rotate(SECRET_TWO, generation=1)

    record = codec.identifier(CASE_A)
    with mock.patch.object(
        BlindKeyCodec, 'identifier', return_value=record
    ):
        with pytest.raises(dc.KeyCollisionError):
            codec.verify_batch([CASE_A, CASE_B])


def test_invalidate_accepts_single_identifier_strings(tmp_path):
    directory = tmp_path / 'single-invalidate'
    with dc.Cache(directory, key_transform=codec_v1()) as cache:
        cache.set(CASE_A, 'record', tag=CASE_A)
        diagnostics = cache.diagnose_key(CASE_A, tag=True)
        assert diagnostics['candidates'][0]['found'] is True
        result = cache.invalidate(keys=CASE_A, tags=CASE_A)
        assert result == {'keys': 1, 'tags': 0}
        assert cache.get(CASE_A) is None
