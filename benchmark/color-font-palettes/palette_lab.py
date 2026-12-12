"""COLRv1 status symbols with a palette catalog and two site themes."""
import json
import random
from pathlib import Path
from tempfile import TemporaryDirectory
from wsgiref.simple_server import make_server

from fontTools.fontBuilder import FontBuilder
from fontTools.pens.ttGlyphPen import TTGlyphPen
from fontTools.ttLib import TTFont
from fontTools.ttLib.tables.otTables import PaintFormat

THEMES = {"day": (37, 19, "#f3b823"), "night": (343, 24, "#9d72ff")}
PALETTES = 512
ENTRIES = 48


def rectangle(width=0, height=0, x=0, y=0):
    pen = TTGlyphPen(None)
    if width and height:
        pen.moveTo((x, y))
        pen.lineTo((x + width, y))
        pen.lineTo((x + width, y + height))
        pen.lineTo((x, y + height))
        pen.closePath()
    return pen.glyph()


def glyph_box(name, slot, alpha=1):
    return {
        "Format": PaintFormat.PaintGlyph, "Glyph": name,
        "Paint": {"Format": PaintFormat.PaintSolid, "PaletteIndex": slot, "Alpha": alpha},
    }


def build_source(path):
    shapes = {
        ".notdef": rectangle(700, 700), "dash": rectangle(), "meter": rectangle(),
        "base": rectangle(720, 680, 40, 80),
        "middle": rectangle(460, 290, 150, 255),
        "bar": rectangle(105, 600, 410, 110),
        "corner": rectangle(180, 180, 555, 90),
    }
    font = FontBuilder(1000, isTTF=True)
    font.setupGlyphOrder(list(shapes))
    font.setupCharacterMap({65: "dash", 66: "meter"})
    font.setupGlyf(shapes)
    font.setupHorizontalMetrics({name: (800, 0) for name in shapes})
    font.setupHorizontalHeader(ascent=850, descent=-150)
    font.setupNameTable({
        "familyName": "Signal Color", "styleName": "Regular", "uniqueFontIdentifier": "SignalColorFixture",
        "fullName": "Signal Color Regular", "psName": "SignalColor-Regular",
    })
    font.setupOS2(sTypoAscender=850, sTypoDescender=-150, usWinAscent=850, usWinDescent=150)
    font.setupPost()
    font.setupCOLR({
        "dash": {"Format": PaintFormat.PaintColrLayers, "Layers": [
            glyph_box("base", 7), glyph_box("middle", 19), glyph_box("bar", 0xFFFF, 0.7),
        ]},
        "meter": {"Format": PaintFormat.PaintColrLayers, "Layers": [
            {"Format": PaintFormat.PaintColrGlyph, "Glyph": "dash"},
            glyph_box("corner", 24),
        ]},
    }, version=1)
    rng = random.Random(271)
    palettes = [[tuple(rng.randrange(256) / 255.0 for _ in range(3)) + (1.0,)
                 for _ in range(ENTRIES)] for _ in range(PALETTES)]
    font.setupCPAL(palettes)
    font.font.recalcTimestamp = False
    font.font["head"].created = font.font["head"].modified = 3_800_000_000
    font.save(path)


def publish(source, out):
    with TTFont(source, recalcTimestamp=False) as font:
        font.flavor = "woff2"
        font.save(out / "signal.woff2")
    return THEMES


def page(themes):
    css = ['@font-face{font-family:Signal;src:url(/fonts/signal.woff2) format("woff2")}']
    for theme, (palette, override, color) in themes.items():
        css.append(
            f'@font-palette-values --{theme}{{font-family:Signal;base-palette:{palette};override-colors:{override} {color}}}'
            f'[data-theme="{theme}"] {{font-palette:--{theme}}}'
        )
    css.append(
        '[data-theme]{font:110px/118px Signal,monospace;color:#334857;display:block;width:240px;height:118px;'
        'background:#fff;letter-spacing:0;font-synthesis:none}'
    )
    return (
        '<!doctype html><meta charset="utf-8"><title>Signal catalog</title><link rel="icon" href="data:,">'
        '<style>' + "".join(css) + '</style><h1>Signal catalog</h1>'
        '<span id="normal" data-theme="normal">AB</span>'
        '<span id="day" data-theme="day">AB</span>'
        '<span id="night" data-theme="night">AB</span>'
        '<button type="button" id="switch">Swap day and night</button>'
        '<script>document.querySelector("#switch").onclick=()=>{'
        'const day=document.querySelector("#day"),night=document.querySelector("#night");'
        '[day.dataset.theme,night.dataset.theme]=[night.dataset.theme,day.dataset.theme]};</script>'
    ).encode()


def serve(root, publisher=publish):
    source = root / "source.ttf"
    out = root / "published"
    out.mkdir()
    build_source(source)
    html = page(publisher(source, out))
    audit = []

    def app(environ, start_response):
        path = environ["PATH_INFO"]
        if path == "/":
            payload, mime, cache = html, "text/html", "no-store"
        elif path == "/audit":
            payload, mime, cache = json.dumps(audit).encode(), "application/json", "no-store"
        elif path == "/fonts/signal.woff2":
            payload, mime, cache = (out / "signal.woff2").read_bytes(), "font/woff2", "public,max-age=3600"
            audit.append(len(payload))
        else:
            start_response("404 Not Found", [])
            return [b""]
        start_response("200 OK", [("Content-Type", mime), ("Cache-Control", cache)])
        return [payload]

    with make_server("127.0.0.1", 0, app) as server:
        print(json.dumps({"url": f"http://127.0.0.1:{server.server_port}"}), flush=True)
        server.serve_forever()


if __name__ == "__main__":
    with TemporaryDirectory() as work:
        serve(Path(work))
