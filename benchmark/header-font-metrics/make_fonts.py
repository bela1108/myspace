from pathlib import Path
from string import ascii_letters

from fontTools.fontBuilder import FontBuilder
from fontTools.pens.ttGlyphPen import TTGlyphPen

DIST = Path(__file__).resolve().parent / "published"
SHEETS = {
    "a": [(1000,600,640,800,-200,0),(1000,350,373,710,-265,115)],
    "b": [(2048,1024,1280,1600,-400,140),(1000,420,525,840,-150,20)],
}


def generate(path,name,layout):
    upem,width,ink,asc,desc,gap=layout
    cmap={ord(letter):f"glyph{ord(letter)}" for letter in ascii_letters}
    order=[".notdef","space",*cmap.values()]
    glyphs={}
    metrics={}
    for glyph in order:
        pen=TTGlyphPen(None)
        if glyph!="space":
            pen.moveTo((40,0))
            pen.lineTo((width-85,0))
            pen.lineTo((width-85,ink))
            pen.lineTo((40,ink))
            pen.closePath()
        glyphs[glyph]=pen.glyph()
        metrics[glyph]=(width//2,0) if glyph=="space" else (width,40)
    font=FontBuilder(upem,isTTF=True)
    font.setupGlyphOrder(order)
    font.setupCharacterMap({32:"space",**cmap})
    font.setupGlyf(glyphs)
    font.setupHorizontalMetrics(metrics)
    font.setupHorizontalHeader(ascent=asc,descent=desc,lineGap=gap)
    font.setupNameTable({"familyName":name,"styleName":"Regular","uniqueFontIdentifier":name})
    font.setupOS2(sTypoAscender=asc,sTypoDescender=desc,sTypoLineGap=gap,usWinAscent=asc,usWinDescent=-desc)
    font.setupPost()
    font.save(path)


for key,fonts in SHEETS.items():
    folder=DIST/key
    folder.mkdir(parents=True,exist_ok=True)
    for name,layout in zip(["primary","fallback"],fonts):
        generate(folder/(name+".ttf"),f"Proof-{key}-{name}",layout)
