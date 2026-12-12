from pathlib import Path
from random import Random
from struct import pack
import zlib

base = Path(__file__).resolve().parent / "art"
base.mkdir(exist_ok=True)

def chunk(name, content):
    return pack(">I", len(content)) + name + content + pack(">I", zlib.crc32(name + content))

for group, widths in [("compact", (320, 640)), ("full", (800, 1600))]:
    for width in widths:
        height = width * 3 // 4 if group == "compact" else width // 2
        rng = Random(width)
        data = bytearray()
        for y in range(height):
            data.append(0)
            for x in range(width):
                noise = rng.randrange(4) * 18
                texture = (x // 23 + y // 31) % 4 * 13
                foreground = 198 + texture
                green = 48 + noise
                if group == "compact":
                    data.extend((foreground, green, green))
                else:
                    data.extend((green, foreground, green))
        png = (
            b"\x89PNG\r\n\x1a\n"
            + chunk(b"IHDR", pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(data, 6))
            + chunk(b"IEND", b"")
        )
        (base / f"{group}-{width}.png").write_bytes(png)
