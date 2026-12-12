"""Ordinary image-set branches from two CSS directories merged by Webassets."""
import argparse
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import struct
import zlib

from webassets import Bundle, Environment


CARDS = {"north": (47, 114, 170), "south": (29, 139, 80)}


def make_png(size, color):
    def chunk(kind, payload):
        return (struct.pack(">I", len(payload)) + kind + payload
                + struct.pack(">I", zlib.crc32(kind + payload)))
    colors = bytes(color) * size
    row = bytes([0]) + colors
    header = struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", zlib.compress(row * size)) + chunk(b"IEND", b"")


def publish(folder):
    folder.mkdir(parents=True, exist_ok=True)
    stylesheets = []
    for role, color in CARDS.items():
        subdir = folder / role
        subdir.mkdir(exist_ok=True)
        for name, scale in [("badge.png", 1), ("badge-hd.png", 2)]:
            (subdir / name).write_bytes(make_png(24 * scale, color))
        low = '"badge.png"'
        type_hint = ' type("image/png")' if role == "south" else ""
        backgrounds = f'image-set({low}{type_hint} 1x, url("badge-hd.png") 2x)'
        if role == "north":
            declaration = f"background-image:{backgrounds};"
        else:
            declaration = f"--card-image:{backgrounds};background-image:var(--card-image);"
        rule = (
            f".{role} {{ display:inline-block;width:96px;height:60px;\n"
            f"{declaration}\n"
            "background-repeat:no-repeat; background-position:top left; }\n"
            f'.{role}::after {{ content:"badge.png"; position:relative; top:30px; }}\n'
        )
        (subdir / "card.css").write_text(rule, encoding="utf-8")
        stylesheets.append(f"{role}/card.css")

    env = Environment(str(folder), "/")
    env.cache = False
    env.manifest = False
    env.register("cards", Bundle(*stylesheets, filters="cssrewrite", output="dist/cards.css"))
    env["cards"].build(force=True)
    final = folder / "dist" / "cards.css"
    tags = '<link rel="stylesheet" href="/dist/cards.css">'
    (folder / "index.html").write_text(
        '<!doctype html><meta charset=utf-8><title>Camera route cards</title>' + tags
        + '<div class="north">North</div><div class="south">South</div>',
        encoding="utf-8",
    )
    return {"site": str(folder), "stylesheet": final.read_text(encoding="utf-8")}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--serve", action="store_true")
    result = parser.parse_args()
    state = publish(result.output.resolve())
    if result.serve:
        with ThreadingHTTPServer(("127.0.0.1", 0), partial(SimpleHTTPRequestHandler, directory=state["site"])) as server:
            print(json.dumps({"origin": f"http://127.0.0.1:{server.server_port}"}), flush=True)
            server.serve_forever()
    else:
        print(json.dumps(state, indent=2))


if __name__ == "__main__":
    main()
