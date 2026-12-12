"""Local two-axis variable-font release and browser comparison."""
import json
import math
import random
from pathlib import Path
from tempfile import TemporaryDirectory
from wsgiref.simple_server import make_server

from fontTools.designspaceLib import AxisDescriptor, DesignSpaceDocument, SourceDescriptor
from fontTools.fontBuilder import FontBuilder
from fontTools.pens.ttGlyphPen import TTGlyphPen
from fontTools.ttLib import TTFont
from fontTools.varLib import build

CODES = [*range(65, 91), *range(0x0100, 0x0160)]
MASTERS = [(300, 100), (400, 100), (575, 100), (900, 100), (400, 75), (400, 125)]


def glyph(seed, weight, width):
    pen = TTGlyphPen(None)
    rng = random.Random(seed)
    if seed < 27:
        pen.moveTo((60, 20))
        pen.lineTo((95, 690))
        pen.lineTo((310 + seed * 4, 620))
        pen.lineTo((370 + seed * 4, 45))
        pen.closePath()
    else:
        for contour in (210, 410):
            xy = []
            for i in range(64):
                angle = i * math.tau / 64
                nudge = rng.randrange(-55, 55) if weight == 900 else 0
                radius = 100 + nudge
                xy.append((int(300 + math.cos(angle) * radius), int(contour + math.sin(angle) * radius)))
            pen.moveTo(xy[0])
            for point in xy[1:]:
                pen.lineTo(point)
            pen.closePath()
    data = pen.glyph()
    if weight >= 575 or width != 100:
        factor = width / 100
        for index, (x, y) in enumerate(data.coordinates):
            x = round(x * factor) + (weight - 400) // 12
            data.coordinates[index] = x, y
    return data


def master(path, weight, width):
    names = {code: f"u{code:04X}" for code in CODES}
    order = [".notdef", *names.values()]
    advance = round(560 * width / 100) + (max(0, weight - 575) // 5)
    builder = FontBuilder(1000, isTTF=True)
    builder.setupGlyphOrder(order)
    builder.setupCharacterMap(names)
    builder.setupGlyf({name: glyph(index, weight, width) for index, name in enumerate(order)})
    builder.setupHorizontalMetrics({name: (advance, 0) for name in order})
    builder.setupHorizontalHeader(ascent=800, descent=-200)
    builder.setupNameTable({
        "familyName": "Registry Plate", "styleName": "Regular", "uniqueFontIdentifier": "RegistryPlateFixture",
        "fullName": "Registry Plate Regular", "psName": "RegistryPlate-Regular",
    })
    builder.setupOS2(sTypoAscender=800, sTypoDescender=-200, usWinAscent=800, usWinDescent=200)
    builder.setupPost()
    builder.font.recalcTimestamp = False
    builder.font["head"].created = builder.font["head"].modified = 3_800_000_000
    builder.save(path)


def build_source(root):
    document = DesignSpaceDocument()
    for tag, name, lower, center, upper in [
        ("wght", "Weight", 300, 400, 900), ("wdth", "Width", 75, 100, 125),
    ]:
        axis = AxisDescriptor()
        axis.tag, axis.name, axis.minimum, axis.default, axis.maximum = tag, name, lower, center, upper
        document.addAxis(axis)
    for weight, width in MASTERS:
        path = root / f"master-{weight}-{width}.ttf"
        master(path, weight, width)
        source = SourceDescriptor()
        source.path, source.name = str(path), path.stem
        source.location = {"Weight": weight, "Width": width}
        source.copyInfo = (weight, width) == (400, 100)
        document.addSource(source)
    variable, _, _ = build(document)
    path = root / "registry.ttf"
    variable.recalcTimestamp = False
    variable.save(path)
    variable.close()
    return path


def publish_full(source, out):
    with TTFont(source, recalcTimestamp=False) as font:
        font.flavor = "woff2"
        font.save(out / "registry.woff2")
    return (
        '@font-face{font-family:Registry;src:url(/fonts/registry.woff2) format("woff2");'
        'font-weight:300 900;font-stretch:75% 125%}[data-mode]{font-family:Registry,monospace}'
    )


SCRIPT = '''const rows = document.querySelectorAll("[data-mode]");
document.querySelector("#compact").onclick = () => rows[0].style.fontStretch = "80%";
document.querySelector("#review").onclick = () => {
  rows[1].hidden = false;
  rows[1].style.fontWeight = "400";
  rows[1].style.fontStretch = "100%";
  rows[1].style.fontVariationSettings = '"wght" 725, "wdth" 110';
};
document.querySelector("#proof").onclick = () => {
  rows[1].hidden = false;
  rows[1].style.fontVariationSettings = "normal";
  rows[1].style.fontWeight = "850";
  rows[1].style.fontStretch = "120%";
};'''


def page(css):
    return (
        '<!doctype html><meta charset="utf-8"><title>Registry plates</title><link rel="icon" href="data:,">'
        f'<style>{css}'
        '[data-mode]{font-size:100px;font-weight:400;font-stretch:100%;font-synthesis:none}'
        '[data-mode]>span{display:inline-block;white-space:pre}</style>'
        '<h1>Registry plates</h1><button id="compact">Compact view</button>'
        '<button id="review">Review plate</button><button id="proof">Proof 850</button>'
        '<p data-mode="regular"><span>PLATEĜĦ</span></p>'
        '<p data-mode="review" hidden><span>PLATEĜĦ</span></p>'
        f'<script>{SCRIPT}</script>'
    ).encode()


def serve(root, publisher=publish_full):
    out = root / "published"
    out.mkdir()
    html = page(publisher(build_source(root), out))
    requests = []

    def app(environ, start_response):
        path = environ["PATH_INFO"]
        if path == "/":
            data, mime, cache = html, "text/html", "no-store"
        elif path == "/audit":
            data, mime, cache = json.dumps(requests).encode(), "application/json", "no-store"
        elif path.startswith("/fonts/") and "/" not in path.removeprefix("/fonts/"):
            asset = out / path.removeprefix("/fonts/")
            if not asset.is_file() or asset.suffix != ".woff2":
                start_response("404 Not Found", [])
                return [b""]
            data, mime, cache = asset.read_bytes(), "font/woff2", "public, max-age=3600"
            requests.append({"path": path, "bytes": len(data)})
        else:
            start_response("404 Not Found", [])
            return [b""]
        start_response("200 OK", [("Content-Type", mime), ("Cache-Control", cache)])
        return [data]

    with make_server("127.0.0.1", 0, app) as server:
        print(json.dumps({"url": f"http://127.0.0.1:{server.server_port}"}), flush=True)
        server.serve_forever()


if __name__ == "__main__":
    with TemporaryDirectory() as temp:
        serve(Path(temp))
