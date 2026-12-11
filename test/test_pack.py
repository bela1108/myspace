#!/usr/bin/env python

import struct
import sys
from collections import OrderedDict
from io import BytesIO

import pytest

from msgpack import Packer, Unpacker, packb, unpackb


def check(data, use_list=False):
    re = unpackb(packb(data), use_list=use_list, strict_map_key=False)
    assert re == data


def testPack():
    test_data = [
        0,
        1,
        127,
        128,
        255,
        256,
        65535,
        65536,
        4294967295,
        4294967296,
        -1,
        -32,
        -33,
        -128,
        -129,
        -32768,
        -32769,
        -4294967296,
        -4294967297,
        1.0,
        b"",
        b"a",
        b"a" * 31,
        b"a" * 32,
        None,
        True,
        False,
        (),
        ((),),
        ((), None),
        {None: 0},
        (1 << 23),
    ]
    for td in test_data:
        check(td)


def testPackUnicode():
    test_data = ["", "abcd", ["defgh"], "Русский текст"]
    for td in test_data:
        re = unpackb(packb(td), use_list=1, raw=False)
        assert re == td
        packer = Packer()
        data = packer.pack(td)
        re = Unpacker(BytesIO(data), raw=False, use_list=1).unpack()
        assert re == td


def testPackBytes():
    test_data = [b"", b"abcd", (b"defgh",)]
    for td in test_data:
        check(td)


def testPackByteArrays():
    test_data = [bytearray(b""), bytearray(b"abcd"), (bytearray(b"defgh"),)]
    for td in test_data:
        check(td)


def testIgnoreUnicodeErrors():
    re = unpackb(packb(b"abc\xeddef", use_bin_type=False), raw=False, unicode_errors="ignore")
    assert re == "abcdef"


def testStrictUnicodeUnpack():
    packed = packb(b"abc\xeddef", use_bin_type=False)
    with pytest.raises(UnicodeDecodeError):
        unpackb(packed, raw=False, use_list=1)


def testIgnoreErrorsPack():
    re = unpackb(
        packb("abc\udc80\udcffdef", use_bin_type=True, unicode_errors="ignore"),
        raw=False,
        use_list=1,
    )
    assert re == "abcdef"


def testDecodeBinary():
    re = unpackb(packb(b"abc"), use_list=1)
    assert re == b"abc"


def testPackFloat():
    assert packb(1.0, use_single_float=True) == b"\xca" + struct.pack(">f", 1.0)
    assert packb(1.0, use_single_float=False) == b"\xcb" + struct.pack(">d", 1.0)


def testArraySize(sizes=[0, 5, 50, 1000]):
    bio = BytesIO()
    packer = Packer()
    for size in sizes:
        bio.write(packer.pack_array_header(size))
        for i in range(size):
            bio.write(packer.pack(i))

    bio.seek(0)
    unpacker = Unpacker(bio, use_list=1)
    for size in sizes:
        assert unpacker.unpack() == list(range(size))


def test_manualreset(sizes=[0, 5, 50, 1000]):
    packer = Packer(autoreset=False)
    for size in sizes:
        packer.pack_array_header(size)
        for i in range(size):
            packer.pack(i)

    bio = BytesIO(packer.bytes())
    unpacker = Unpacker(bio, use_list=1)
    for size in sizes:
        assert unpacker.unpack() == list(range(size))

    packer.reset()
    assert packer.bytes() == b""


def testMapSize(sizes=[0, 5, 50, 1000]):
    bio = BytesIO()
    packer = Packer()
    for size in sizes:
        bio.write(packer.pack_map_header(size))
        for i in range(size):
            bio.write(packer.pack(i))  # key
            bio.write(packer.pack(i * 2))  # value

    bio.seek(0)
    unpacker = Unpacker(bio, strict_map_key=False)
    for size in sizes:
        assert unpacker.unpack() == {i: i * 2 for i in range(size)}


def test_odict():
    seq = [(b"one", 1), (b"two", 2), (b"three", 3), (b"four", 4)]
    od = OrderedDict(seq)
    assert unpackb(packb(od), use_list=1) == dict(seq)

    def pair_hook(seq):
        return list(seq)

    assert unpackb(packb(od), object_pairs_hook=pair_hook, use_list=1) == seq


@pytest.mark.skipif(sys.version_info < (3, 15), reason="frozendict requires Python 3.15+")
def test_frozendict():
    import builtins

    fd = builtins.frozendict(a=1, b=[1, 2, 3])
    unpacked = unpackb(packb(fd), use_list=1)
    assert isinstance(unpacked, dict)
    assert unpacked == fd

    unpacked = unpackb(packb(fd), use_list=1, object_pairs_hook=builtins.frozendict)
    assert isinstance(unpacked, builtins.frozendict)
    assert unpacked == fd

    packer = Packer(strict_types=True)
    unpacked = unpackb(packer.pack(fd), use_list=1)
    assert isinstance(unpacked, dict)
    assert unpacked == fd


def test_pairlist():
    pairlist = [(b"a", 1), (2, b"b"), (b"foo", b"bar")]
    packer = Packer()
    packed = packer.pack_map_pairs(pairlist)
    unpacked = unpackb(packed, object_pairs_hook=list, strict_map_key=False)
    assert pairlist == unpacked


def test_streaming_pairlist():
    pairlist = [(b"a", 1), (2, b"b"), (b"foo", b"bar")]
    expected = Packer().pack_map_pairs(pairlist)

    packed = Packer().pack_map_pairs_stream(len(pairlist), iter(pairlist))
    assert packed == expected
    assert unpackb(packed, object_pairs_hook=list, strict_map_key=False) == pairlist

    packed = Packer().pack_map_pairs(iter(pairlist), size=len(pairlist))
    assert packed == expected


def test_streaming_pairs_do_not_need_length():
    pairlist = [(str(i), i) for i in range(5)]

    def pairs():
        for pair in pairlist:
            yield pair

    packed = Packer().pack_map_pairs_stream(len(pairlist), pairs())
    assert unpackb(packed, object_pairs_hook=list) == pairlist


def test_streaming_pairs_preserve_order_with_duplicate_keys():
    pairlist = [("a", 1), ("a", 2), (None, 3)]
    packed = Packer().pack_map_pairs_stream(len(pairlist), iter(pairlist))
    assert packed == Packer().pack_map_pairs(pairlist)

    unpacker = Unpacker(object_pairs_hook=list, strict_map_key=False)
    unpacker.feed(packed)
    assert unpacker.unpack() == pairlist


@pytest.mark.parametrize("size", [0, 15, 16, 0xFFFF, 0x10000])
def test_streaming_map_headers_match_legacy(size):
    pairlist = [(index, index + 1) for index in range(size)]
    streamed = Packer().pack_map_pairs_stream(size, iter(pairlist))
    assert streamed == Packer().pack_map_pairs(pairlist)


@pytest.mark.parametrize("declared_size", [0, 2, 4])
def test_streaming_pairs_size_mismatch(declared_size):
    pairlist = [(str(i), i) for i in range(3)]
    packer = Packer()

    with pytest.raises(ValueError, match="fewer|more"):
        packer.pack_map_pairs_stream(declared_size, iter(pairlist))

    packed = packer.pack("next record")
    assert unpackb(packed, raw=False) == "next record"


@pytest.mark.parametrize("invalid_size", [None, 1.0, "1", object()])
def test_streaming_pairs_size_must_be_integer(invalid_size):
    with pytest.raises(TypeError, match="integer"):
        Packer().pack_map_pairs_stream(invalid_size, iter(()))


def test_streaming_pairs_failure_resets_record():
    packer = Packer()

    with pytest.raises(TypeError):
        packer.pack_map_pairs_stream(2, iter([("ok", 1), (object(), 2)]))

    packed = packer.pack("next record")
    assert unpackb(packed, raw=False) == "next record"


def test_streaming_pairs_can_be_read_in_arbitrary_chunks():
    pairlist = [(str(i), i) for i in range(20)]
    packed = Packer().pack_map_pairs_stream(len(pairlist), iter(pairlist))

    for chunk_size in range(1, len(packed) + 1):
        unpacker = Unpacker(object_pairs_hook=list)
        for offset in range(0, len(packed), chunk_size):
            unpacker.feed(packed[offset : offset + chunk_size])
        assert unpacker.unpack() == pairlist


def test_streaming_60000_pairs_match_legacy_and_read_back():
    size = 60_000
    pairlist = [(f"key-{index}", index) for index in range(size)]
    legacy_packed = Packer().pack_map_pairs(pairlist)

    class OneShotPairs:
        def __init__(self):
            self._index = 0

        def __iter__(self):
            return self

        def __next__(self):
            if self._index >= size:
                raise StopIteration
            index = self._index
            self._index += 1
            return pairlist[index]

    streaming_packed = Packer().pack_map_pairs_stream(size, OneShotPairs())
    assert streaming_packed == legacy_packed

    unpacker = Unpacker(BytesIO(streaming_packed), object_pairs_hook=list)
    assert unpacker.unpack() == pairlist


def test_get_buffer():
    packer = Packer(autoreset=0, use_bin_type=True)
    packer.pack([1, 2])
    strm = BytesIO()
    strm.write(packer.getbuffer())
    written = strm.getvalue()

    expected = packb([1, 2], use_bin_type=True)
    assert written == expected


@pytest.mark.skipif(
    Packer.__module__ == "msgpack.fallback",
    reason="buf_size only allocates in the C extension",
)
def test_buf_size_is_converted_once():
    # Asking twice let the allocation and the recorded capacity disagree,
    # so the packer overflowed a buffer smaller than the size it recorded.
    class Counting:
        count = 0

        def __int__(self):
            self.count += 1
            return 600

        __index__ = __int__

    buf_size = Counting()
    Packer(buf_size=buf_size)
    assert buf_size.count == 1
