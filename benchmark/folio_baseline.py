"""Variable-font edition fixtures built from entirely synthetic outlines."""
import argparse
from hashlib import sha256
from pathlib import Path
import json

from fontTools import subset
from fontTools.fontBuilder import FontBuilder
from fontTools.pens.ttGlyphPen import TTGlyphPen
from fontTools.ttLib import TTFont
from fontTools.ttLib.tables.TupleVariation import TupleVariation


ENGLISH = 0x0409
FRENCH = 0x040C
FIXED_TIME = 3660768000


def glyph(width):
    pen = TTGlyphPen(None)
    pen.moveTo((0, 0))
    pen.lineTo((width, 0))
    pen.lineTo((width, 660))
    pen.lineTo((0, 660))
    pen.closePath()
    return pen.glyph()


def name_source(build, private):
    family = "Catalog Folio"
    base_style = "Proof_" + private
    build.setupNameTable(
        {
            "familyName": {"en": family, "fr": "Folio Catalogue"},
            "styleName": {"en": base_style, "fr": base_style},
            "fullName": family + " " + base_style,
            "psName": "CatalogFolio-" + base_style,
            "version": "Version 1.00",
            "uniqueFontIdentifier": "CatalogFolio-" + base_style,
            "licenseDescription": {"en": "Approved public title sample", "fr": "Échantillon public approuvé"},
        },
        windows=True, mac=True,
    )
    build.setupFvar(
        [("wght", 400, 400, 700, {"en": "Weight", "fr": "Graisse"})],
        [
            {"location": {"wght": 400}, "stylename": {"en": "Regular", "fr": "Normal"},
             "postscriptfontname": "CatalogFolio-Regular"},
            {"location": {"wght": 700}, "stylename": {"en": "Bold", "fr": "Gras"},
             "postscriptfontname": "CatalogFolio-Bold"},
        ],
    )
    build.setupStat(
        [{"tag": "wght", "name": {"en": "Weight", "fr": "Graisse"}, "ordering": 0,
          "values": [
              {"value": 400, "name": {"en": "Book", "fr": "Livre"}},
              {"value": 700, "name": {"en": "Bold", "fr": "Gras"}},
          ]}],
    )
    ttf = build.font
    ttf["fvar"].instances[0].subfamilyNameID = 2
    ttf["fvar"].instances[0].postscriptNameID = 6
    ttf["STAT"].table.AxisValueArray.AxisValue[0].ValueNameID = 2


def make_master(path, edition, revised=False):
    builder = FontBuilder(1000, isTTF=True)
    widths = {".notdef": 500, "A": 280, "B": 430 if revised else 390, "Z": 556}
    builder.setupGlyphOrder(list(widths))
    builder.setupCharacterMap({ord(item): item for item in "ABZ"})
    builder.setupGlyf({name: glyph(width - 15) for name, width in widths.items()})
    builder.setupHorizontalMetrics({name: (width, 0) for name, width in widths.items()})
    builder.setupHorizontalHeader(ascent=800, descent=-200)
    builder.setupOS2(sTypoAscender=800, sTypoDescender=-200, usWinAscent=800, usWinDescent=200)
    builder.setupPost()
    builder.setupHead(created=FIXED_TIME, modified=FIXED_TIME)
    name_source(builder, edition)
    varied = [(0, 0), (125, 0), (125, 0), (0, 0), (0, 0), (125, 0), (0, 0), (0, 0)]
    builder.setupGvar({"A": [TupleVariation({"wght": (0.0, 1.0, 1.0)}, varied)],
                       "B": [TupleVariation({"wght": (0.0, 1.0, 1.0)}, varied)]})
    builder.font.recalcTimestamp = False
    builder.save(path)


def subset_font(path, target):
    font = TTFont(path, recalcTimestamp=False)
    options = subset.Options()
    options.name_languages = [ENGLISH, FRENCH]
    options.name_legacy = True
    options.flavor = "woff2"
    options.obfuscate_names = True
    worker = subset.Subsetter(options=options)
    worker.populate(text="AB")
    worker.subset(font)
    font.flavor = "woff2"
    font.save(target)


def status(path):
    font = TTFont(path)
    names = font["name"]
    record = lambda name_id, lang: names.getDebugName(name_id) if lang is None else (
        rr.toUnicode() if (rr := names.getName(name_id, 3, 1, lang)) else None
    )
    keys = {
        "instance_style": font["fvar"].instances[0].subfamilyNameID,
        "instance_ps": font["fvar"].instances[0].postscriptNameID,
        "stat_value": font["STAT"].table.AxisValueArray.AxisValue[0].ValueNameID,
        "license": 13,
    }
    return {
        "bytes": path.stat().st_size,
        "sha256": sha256(path.read_bytes()).hexdigest(),
        "private_records": sorted({n.toUnicode() for n in names.names if "Proof_" in n.toUnicode()}),
        "localized": {
            label: {str(lang or "any"): record(key, lang) for lang in (ENGLISH, FRENCH, None)}
            for label, key in keys.items()
        },
    }


def publish(output):
    work = output.resolve()
    masters = work / "masters"
    public = work / "site"
    images = public / "fonts"
    for path in (masters, images):
        path.mkdir(parents=True, exist_ok=True)
    report = {}
    for page, private in (("first", "North707"), ("second", "South922"), ("third", "South922")):
        src = masters / f"{page}.ttf"
        make_master(src, private, revised=page == "third")
        target = work / f"{page}.woff2"
        subset_font(src, target)
        report[page] = status(target)
        name = report[page]["sha256"][:16] + ".woff2"
        (images / name).write_bytes(target.read_bytes())
        (public / (page + ".html")).write_text(
            "<!doctype html><meta charset=utf-8><title>Catalogue font sample</title>"
            "<style>@font-face{font-family:Folio;src:url(fonts/" + name + ") format('woff2');font-weight:400 700}"
            ".sample{font:400 20px Folio,monospace;display:inline-block}"
            ".bold{font-weight:700}</style>"
            '<span class="sample">AB</span><span class="sample bold">AB</span>',
            encoding="utf-8",
        )
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    options = parser.parse_args()
    publish(options.output)
