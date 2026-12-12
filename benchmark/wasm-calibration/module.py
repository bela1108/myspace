from random import Random
from struct import pack


def unsigned(value):
    data=bytearray()
    while value>127:
        data.append(value & 127 | 128)
        value >>= 7
    data.append(value)
    return bytes(data)


def section(number, payload):
    return bytes([number])+unsigned(len(payload))+payload


def generate():
    random=Random(318)
    calibration=[random.randrange(40,180) for _ in range(32768)]
    table=pack("<32768I",*calibration)
    body=bytes.fromhex("00 23 00 20 00 41 02 74 28 02 00 6a 24 00 23 00 0b")
    module=(
        bytes.fromhex("00 61 73 6d 01 00 00 00")
        +section(1,bytes.fromhex("01 60 01 7f 01 7f"))
        +section(3,bytes.fromhex("01 00"))
        +section(5,bytes.fromhex("01 00 02"))
        +section(6,bytes.fromhex("01 7f 01 41 00 0b"))
        +section(7,bytes.fromhex("01 03 61 64 64 00 00"))
        +section(10,b"\x01"+unsigned(len(body))+body)
        +section(11,bytes.fromhex("01 00 41 00 0b")+unsigned(len(table))+table)
    )
    return module,calibration
