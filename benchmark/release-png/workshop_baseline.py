"""Report edition PNGs in a normal Webassets CSS datauri bundle."""
import argparse
from base64 import b64decode
import json
from pathlib import Path
import random
import re
import struct
import zlib

from webassets import Bundle, Environment


MAGIC = b"\x89PNG\r\n\x1a\n"
SLATE = (38, 76, 109)
STANDARD = (238, 162, 45)
NAMES = ("stamp", "diagram", "texture")
WRAPPERS = {b"tEXt", b"iTXt", b"zTXt"}


def encoded_chunk(kind, value):
    return struct.pack(">I", len(value)) + kind + value + struct.pack(">I", zlib.crc32(kind + value))


def make_image(name, size, fill, detail_size):
    rng = random.Random(587)
    rows = []
    for _ in range(size):
        rows.append(bytes([0]) + (
            rng.randbytes(size * 3) if fill is None else bytes(fill) * size
        ))
    ihdr = struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0)
    private_text = b"SYNTHETIC_REVIEW_NOTE_" + name.encode() + b"_" * detail_size
    key = b"WorkshopNote\x00"
    if name == "diagram":
        private = encoded_chunk(b"iTXt", key + b"\x00\x00en\x00Review note\x00" + private_text)
    elif name == "texture":
        private = encoded_chunk(b"zTXt", key + b"\x00" + zlib.compress(private_text))
    else:
        private = encoded_chunk(b"tEXt", key + private_text)
    return MAGIC + b"".join([
        encoded_chunk(b"IHDR", ihdr),
        encoded_chunk(b"pHYs", struct.pack(">IIB", 3000, 3000, 1)),
        encoded_chunk(b"tEXt", b"Title\x00Public sample " + name.encode()),
        private,
        encoded_chunk(b"IDAT", zlib.compress(b"".join(rows))),
        encoded_chunk(b"IEND", b""),
    ])


def chunks(png):
    cursor = len(MAGIC)
    while cursor < len(png):
        length = struct.unpack_from(">I", png, cursor)[0]
        end = cursor + length + 12
        yield png[cursor + 4:cursor + 8], png[cursor + 8:end - 4], png[cursor:end]
        cursor = end


def summary(css, published):
    urls = re.findall(r"background-image: url\(([^)]+)\)", css)
    reports = {}
    for name, url in zip(NAMES, urls, strict=True):
        url = url.strip('"\'')
        inline = url.startswith("data:")
        data = b64decode(url.partition(",")[2]) if inline else (published / url).read_bytes()
        text = {
            body.partition(b"\x00")[0].decode(): kind.decode()
            for kind, body, raw in chunks(data) if kind in WRAPPERS
        }
        titles = [
            body.partition(b"\x00")[2].decode()
            for kind, body, raw in chunks(data)
            if kind == b"tEXt" and body.partition(b"\x00")[0] == b"Title"
        ]
        reports[name] = {
            "png_bytes": len(data),
            "inline": inline,
            "private_chunk": "WorkshopNote" in text,
            "private_wrapper": text.get("WorkshopNote"),
            "title": titles[0] if titles else None,
        }
    return reports


def publish(working):
    sources = working / "masters"
    published = working / "release"
    sources.mkdir(parents=True, exist_ok=True)
    published.mkdir(parents=True, exist_ok=True)
    entries = {
        "stamp": make_image("stamp", 16, SLATE, 35),
        "diagram": make_image("diagram", 16, STANDARD, 2600),
        "texture": make_image("texture", 40, None, 38),
    }
    for name, data in entries.items():
        (sources / (name + ".png")).write_bytes(data)
        (published / (name + ".png")).write_bytes(data)

    input_css = "\n".join(
        f'.{name} {{ width: 72px; height: 56px; background-image: url("{name}.png"); }}'
        for name in NAMES
    )
    (published / "workshop.css").write_text(input_css, encoding="utf-8")

    # Base fixture represents a publish filesystem, not template-time embeds.
    env = Environment(str(published), "/")
    env.cache = False
    env.manifest = False
    env.config["DATAURI_MAX_SIZE"] = 2048
    env.register("workshop", Bundle("workshop.css", filters="datauri", output="public.css"))
    env["workshop"].build(force=True)
    css = (published / "public.css").read_text(encoding="utf-8")

    # The HTML and bundle are the released artifacts. Authoring CSS is separate.
    (published / "workshop.css").unlink()
    elements = "".join(f'<div class="{name}">{name.title()}</div>' for name in NAMES)
    (published / "index.html").write_text(
        '<!doctype html><title>Workshop sheets</title><link rel="stylesheet" href="public.css">' + elements,
        encoding="utf-8",
    )
    return {
        "release": str(published),
        "source_sizes": {name: len(data) for name, data in entries.items()},
        "css_bytes": len(css.encode()),
        "assets": summary(css, published),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(publish(args.output.resolve()), indent=2))
