import codecs

import pytest

import ruyaml as yaml
from ruyaml.parser import ParserError
from ruyaml.reader import ReaderError


FEED_MODES = ('byte', 'mixed', 'chunk4k', 'whole', 'bytes')
ENCODINGS = ('utf-8', 'utf-16-le', 'utf-16-be')


def model_name(index):
    return f'中英文模型 {index:04d} / bilingual-model-{index:04d}'


def manifest_text(index):
    return f'name: {model_name(index)}\n...\n'


class FragmentSource:
    def __init__(self, data, mode):
        self.data = data
        self.position = 0
        self.mode = mode
        self.read_count = 0
        self.mixed_lengths = (
            1,
            2,
            3,
            7,
            13,
            64,
            127,
            256,
            1000,
            4096,
        )

    def read(self, size=-1):
        self.read_count += 1
        if self.position >= len(self.data):
            return b''

        if self.mode == 'byte':
            end = self.position + 1
        elif self.mode == 'whole':
            end = len(self.data)
        elif self.mode == 'chunk4k':
            requested = 4096 if size is None or size < 0 else size
            end = min(len(self.data), self.position + min(4096, requested))
        else:
            length = self.mixed_lengths[
                min(self.read_count - 1, len(self.mixed_lengths) - 1)
            ]
            end = min(len(self.data), self.position + length)

        chunk = self.data[self.position:end]
        self.position = end
        return chunk


def make_stream(data, mode):
    if mode == 'bytes':
        return data
    return FragmentSource(data, mode)


def consume(stream, roundtrip=False):
    yaml_instance = yaml.YAML() if roundtrip else yaml.YAML(typ='safe', pure=True)
    documents = []
    error = None
    try:
        for document in yaml_instance.load_all(stream):
            documents.append(document)
    except Exception as exc:
        error = exc
    return documents, error


def document_names(documents):
    return [document['name'] for document in documents]


def encode_texts(texts, encoding):
    text = ''.join(texts)
    if encoding == 'utf-8':
        return text.encode('utf-8'), 0
    if encoding == 'utf-16-le':
        return codecs.BOM_UTF16_LE + text.encode('utf-16-le'), len(
            codecs.BOM_UTF16_LE
        )
    return codecs.BOM_UTF16_BE + text.encode('utf-16-be'), len(
        codecs.BOM_UTF16_BE
    )


@pytest.mark.parametrize('roundtrip', [False, True])
@pytest.mark.parametrize('mode', FEED_MODES)
@pytest.mark.parametrize('encoding', ENCODINGS)
def test_chunk_splits_return_same_valid_prefix(encoding, mode, roundtrip):
    texts = [manifest_text(index) for index in range(8)]
    data, _ = encode_texts(texts, encoding)
    expected = [model_name(index) for index in range(8)]

    documents, error = consume(make_stream(data, mode), roundtrip)

    assert error is None
    assert document_names(documents) == expected


@pytest.mark.parametrize('roundtrip', [False, True])
@pytest.mark.parametrize('mode', FEED_MODES)
@pytest.mark.parametrize('encoding', ENCODINGS)
def test_trailing_encoding_error_keeps_completed_manifests(
    encoding, mode, roundtrip
):
    texts = [manifest_text(index) for index in range(8)]
    valid_data, _ = encode_texts(texts, encoding)
    corrupted = valid_data + b'\xff'
    expected = [model_name(index) for index in range(8)]

    documents, error = consume(make_stream(corrupted, mode), roundtrip)

    assert document_names(documents) == expected
    assert isinstance(error, ReaderError)
    assert error.position == len(valid_data)


@pytest.mark.parametrize('mode', FEED_MODES)
@pytest.mark.parametrize('encoding', ENCODINGS)
def test_first_encoding_error_reports_absolute_offset(encoding, mode):
    texts = [manifest_text(index) for index in range(3)]
    valid_data, _ = encode_texts(texts, encoding)
    corrupted = valid_data + b'\xff'

    documents, error = consume(make_stream(corrupted, mode))

    assert document_names(documents) == [model_name(0), model_name(1), model_name(2)]
    assert isinstance(error, ReaderError)
    assert error.position == len(valid_data)


@pytest.mark.parametrize('mode', FEED_MODES)
def test_yaml_syntax_error_before_later_encoding_error(mode):
    parts = [manifest_text(index).encode('utf-8') for index in range(6)]
    parts[2] = b'name: [broken flow sequence\n...\n'
    data = b''.join(parts) + b'\xff'

    documents, error = consume(make_stream(data, mode))

    assert document_names(documents) == [model_name(0), model_name(1)]
    assert isinstance(error, ParserError)
    assert not isinstance(error, ReaderError)


@pytest.mark.parametrize('mode', FEED_MODES)
@pytest.mark.parametrize('encoding', ENCODINGS)
def test_incomplete_manifest_before_encoding_error_is_not_returned(
    encoding, mode
):
    complete = manifest_text(0)
    incomplete = f'name: {model_name(1)} / incomplete\n'
    valid_data, _ = encode_texts([complete, incomplete], encoding)
    corrupted = valid_data + b'\xff'

    documents, error = consume(make_stream(corrupted, mode))

    assert document_names(documents) == [model_name(0)]
    assert isinstance(error, ReaderError)


def test_thousand_manifest_four_kib_replay():
    count = 1000
    data = b''.join(
        manifest_text(index).encode('utf-8') for index in range(count)
    )
    expected = [model_name(index) for index in range(count)]

    documents, error = consume(FragmentSource(data, 'chunk4k'))
    assert error is None
    assert document_names(documents) == expected

    corrupted = data + b'\xff'
    documents, error = consume(FragmentSource(corrupted, 'chunk4k'))
    assert document_names(documents) == expected
    assert isinstance(error, ReaderError)
    assert error.position == len(data)
