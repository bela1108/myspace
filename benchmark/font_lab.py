"""Synthetic equipment label font and a local published browser preview."""
import json
import math
import random
from pathlib import Path
from tempfile import TemporaryDirectory
from wsgiref.simple_server import make_server

from fontTools import subset
from fontTools.fontBuilder import FontBuilder
from fontTools.pens.ttGlyphPen import TTGlyphPen
from fontTools.ttLib import TTFont

COMMON = {0x52: "gR", 0x58: "gX"}
GROUPS = {
    "axis": range(0x0100, 0x0100 + 96),
    "lumen": range(0x0180, 0x0180 + 96),
}
PAGE_SIGNS = {name: [group[0], group[9], group[-1]] for name, group in GROUPS.items()}
UPM = 1000


def outline(seed, complex_outline):
    pen = TTGlyphPen(None)
    rng = random.Random(seed)
    if complex_outline:
        for center_y in (225, 385, 545):
            points = []
            for i in range(70):
                theta = i * math.tau / 70
                radius = rng.randrange(35, 79)
                points.append((int(300 + math.cos(theta) * radius), int(center_y + math.sin(theta) * radius)))
            pen.moveTo(points[0])
            for point in points[1:]:
                pen.lineTo(point)
            pen.closePath()
    else:
        inset = 35 + seed % 100
        pen.moveTo((inset, 20))
        pen.lineTo((530 - inset, 60))
        pen.lineTo((525, 680))
        pen.lineTo((inset, 640))
        pen.closePath()
    return pen.glyph()


def build_source(path):
    cmap = dict(COMMON)
    for group in GROUPS.values():
        for code in group:
            cmap[code] = f"mark{code:X}"
    ligatures = {"pairRX": 1030}
    rules = ["sub gR gX by pairRX;"]
    for name, widths in {"axis": (790, 830, 875), "lumen": (960, 985, 1090)}.items():
        for index, (code, width) in enumerate(zip(PAGE_SIGNS[name], widths, strict=True)):
            glyph = f"pair_{name}_{index}"
            ligatures[glyph] = width
            rules.append(f"sub gR {cmap[code]} by {glyph};")

    glyphs = [".notdef", *cmap.values(), *ligatures]
    font = FontBuilder(UPM, isTTF=True)
    font.setupGlyphOrder(glyphs)
    font.setupCharacterMap(cmap)
    font.setupGlyf({name: outline(index, name.startswith("mark")) for index, name in enumerate(glyphs)})
    metrics = {name: (900, 0) for name in glyphs}
    metrics.update({name: (width, 0) for name, width in {"gR": 550, "gX": 650, **ligatures}.items()})
    font.setupHorizontalMetrics(metrics)
    font.setupHorizontalHeader(ascent=800, descent=-200)
    font.setupNameTable({
        "familyName": "Survey Labels", "styleName": "Regular", "uniqueFontIdentifier": "SurveyLabelsFixture",
        "fullName": "Survey Labels Regular", "psName": "SurveyLabels-Regular",
    })
    font.setupOS2(sTypoAscender=800, sTypoDescender=-200, usWinAscent=800, usWinDescent=200)
    font.setupPost()
    font.addOpenTypeFeatures("languagesystem DFLT dflt; languagesystem latn dflt; feature liga { " + " ".join(rules) + " } liga;")
    font.font.recalcTimestamp = False
    font.font["head"].created = font.font["head"].modified = 3_800_000_000
    font.save(path)


def pack(source, output, unicodes=None, keep_layout=True):
    font = TTFont(source, recalcTimestamp=False)
    if unicodes is not None:
        options = subset.Options()
        if not keep_layout:
            options.layout_features = []
        selection = subset.Subsetter(options)
        selection.populate(unicodes=unicodes)
        selection.subset(font)
    font.flavor = "woff2"
    font.save(output)
    font.close()


def publish_full(source, out):
    pack(source, out / "survey.woff2")
    return [
        '@font-face{font-family:Survey;src:url(/fonts/survey.woff2) format("woff2")}',
        '[data-preview]{font-family:Survey,monospace}',
    ]


SCRIPT = '''const glyphs = JSON.parse(document.querySelector("#glyphs").textContent);
document.querySelectorAll("button[data-panel]").forEach(button => {
  button.addEventListener("click", () => {
    const panel = document.getElementById(button.dataset.panel);
    const label = panel.querySelector("[data-preview]");
    const device = button.dataset.device;
    label.dataset.preview = device;
    const samples = device === "base" ? ["RX"] : glyphs[device].map(glyph => "R" + glyph);
    label.replaceChildren(...samples.map(value => {
      const span = document.createElement("span");
      span.textContent = value;
      return span;
    }));
  });
});'''


def page(styles):
    panels = []
    for panel in ("left", "right"):
        buttons = "".join(
            f'<button data-panel="{panel}" data-device="{kind}">{kind.title()}</button>'
            for kind in ("base", *GROUPS)
        )
        panels.append(
            f'<section id="{panel}">{buttons}<div data-preview="base"><span>RX</span></div></section>'
        )
    signs = {name: [chr(code) for code in values] for name, values in PAGE_SIGNS.items()}
    return (
        '<!doctype html><meta charset="utf-8"><title>Survey labels</title><link rel="icon" href="data:,">'
        '<style>' + "".join(styles) +
        '[data-preview]{font-size:100px;font-kerning:none;font-feature-settings:"liga" 1;}'
        '[data-preview]>span{display:inline-block;white-space:pre;margin-right:1rem}'
        '</style><h1>Survey labels</h1>' + "".join(panels) +
        f'<script type="application/json" id="glyphs">{json.dumps(signs)}</script><script>{SCRIPT}</script>'
    ).encode()


def serve(root, publisher=publish_full):
    source = root / "source.ttf"
    out = root / "published"
    out.mkdir()
    build_source(source)
    body = page(publisher(source, out))
    requests = []

    def app(environ, start_response):
        url = environ["PATH_INFO"]
        if url == "/":
            content, mime, cache = body, "text/html", "no-store"
        elif url == "/audit":
            content, mime, cache = json.dumps(requests).encode(), "application/json", "no-store"
        elif url.startswith("/fonts/") and "/" not in url.removeprefix("/fonts/"):
            path = out / url.removeprefix("/fonts/")
            if not path.is_file() or path.suffix != ".woff2":
                start_response("404 Not Found", [])
                return [b""]
            content, mime, cache = path.read_bytes(), "font/woff2", "public, max-age=3600"
            requests.append({"url": url, "bytes": len(content)})
        else:
            start_response("404 Not Found", [])
            return [b""]
        start_response("200 OK", [("Content-Type", mime), ("Cache-Control", cache)])
        return [content]

    with make_server("127.0.0.1", 0, app) as server:
        print(json.dumps({"url": f"http://127.0.0.1:{server.server_port}"}), flush=True)
        server.serve_forever()


if __name__ == "__main__":
    with TemporaryDirectory() as workspace:
        serve(Path(workspace))
