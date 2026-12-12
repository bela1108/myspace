from __future__ import annotations

import json
from pathlib import Path



DIST=Path(__file__).resolve().parent/"published"
TITLES={
    "a":"Print proof sheet press guide calibration completed today",
    "b":"Transfer inspection guide proof ready for station review",
}


style=[]
for key in TITLES:
    style += [
        f"@font-face {{font-family:Primary{key}; src:url('{key}/primary.ttf'); font-display:swap;}}",
        f"@font-face {{font-family:Fallback{key}; src:url('{key}/fallback.ttf'); font-display:swap;}}",
        f".paper-{key} h1 {{font-family:Primary{key},Fallback{key},sans-serif;}}",
    ]
(DIST/"metrics.css").write_text("\n".join(style)+"\n")
(DIST/"titles.json").write_text(json.dumps(TITLES))
