"""Build a synthetic OpenType catalogue with format 14 variation pairs."""
import argparse
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path

from fontTools.fontBuilder import FontBuilder
from fontTools.pens.ttGlyphPen import TTGlyphPen
from fontTools.subset import Options, Subsetter
from fontTools.ttLib import TTFont
from fontTools.ttLib.tables._c_m_a_p import CmapSubtable

BASES = range(0x4E00, 0x4E10)
SELECTORS = range(0xE0100, 0xE0110)


def rectangle(width, height):
    pen = TTGlyphPen(None)
    pen.moveTo((0, 0))
    pen.lineTo((width, 0))
    pen.lineTo((width, height))
    pen.lineTo((0, height))
    pen.closePath()
    return pen.glyph()


def create_source(file):
    metrics = {".notdef": (500, 0)}
    glyphs = {".notdef": rectangle(340, 530)}
    ordinary = {}
    variants = {selector: [] for selector in SELECTORS}
    for i, base in enumerate(BASES):
        base_name = f"base{i}"
        ordinary[base] = base_name
        metrics[base_name] = (500, 0)
        glyphs[base_name] = rectangle(340, 530)
        for j, selector in enumerate(SELECTORS):
            if i == j == 0:
                variants[selector].append((base, None))
                continue
            name = f"var{i}_{j}"
            variants[selector].append((base, name))
            metrics[name] = (640 + 5 * j + 10 * i, 0)
            glyphs[name] = rectangle(410 + 3 * j, 530 + 2 * i)
    builder = FontBuilder(1000, isTTF=True)
    builder.setupGlyphOrder(list(glyphs))
    builder.setupCharacterMap(ordinary)
    builder.setupGlyf(glyphs)
    builder.setupHorizontalMetrics(metrics)
    builder.setupHorizontalHeader(ascent=800, descent=-200)
    builder.setupNameTable({"familyName": "Catalogue Variants", "styleName": "Regular",
                            "uniqueFontIdentifier": "Catalogue Variants 1", "fullName": "Catalogue Variants",
                            "psName": "CatalogueVariants"})
    builder.setupOS2(sTypoAscender=800, sTypoDescender=-200, usWinAscent=800, usWinDescent=200)
    builder.setupPost()
    table = CmapSubtable.newSubtable(14)
    table.platformID, table.platEncID, table.language = 0, 5, 0
    table.cmap, table.uvsDict = {}, variants
    builder.font["cmap"].tables.append(table)
    builder.save(file)


def requested_pairs(edition):
    return [(base, SELECTORS[(i + edition) % len(SELECTORS)]) for i, base in enumerate(BASES)]


def release(root, edition):
    root.mkdir(parents=True, exist_ok=True)
    source = root / "authored.ttf"
    output = root / "catalogue.ttf"
    create_source(source)
    keep = requested_pairs(edition)
    requested = "".join(chr(base) + chr(selector) for base, selector in keep)
    with TTFont(source) as font:
        options = Options()
        subsetter = Subsetter(options=options)
        subsetter.populate(text=requested)
        subsetter.subset(font)
        font.save(output)
    with TTFont(output) as font:
        records = sum(len(entries) for variant_map in font["cmap"].tables if variant_map.format == 14
                      for entries in variant_map.uvsDict.values())
        glyphs = len(font.getGlyphOrder())
    source.unlink()
    pairs = json.dumps({
        "plain": [chr(base) for base in list(BASES)[:3]],
        "requested": [chr(base) + chr(selector) for base, selector in keep[:3]],
        "unrequested": [chr(base) + chr(SELECTORS[(i + edition + 1) % 16]) for i, base in enumerate(list(BASES)[:3])],
    })
    page = ('<!doctype html><meta charset=utf-8><title>Catalogue variants</title>'
            '<style>@font-face { font-family:Catalogue;src:url(/catalogue.ttf); } '
            'p {font:100px Catalogue}</style><p>' + requested + '</p>'
            '<script type="application/json" id="samples">' + pairs + '</script>')
    (root / "index.html").write_text(page, encoding="utf-8")
    return {"font_bytes": output.stat().st_size, "glyphs": glyphs, "records": records}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--edition", type=int, choices=[0, 1], default=0)
    args = parser.parse_args()
    sizes = release(args.output, args.edition)
    handler = partial(SimpleHTTPRequestHandler, directory=args.output)
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        sizes["origin"] = f"http://127.0.0.1:{server.server_port}"
        print(json.dumps(sizes), flush=True)
        server.serve_forever()


if __name__ == "__main__":
    main()
