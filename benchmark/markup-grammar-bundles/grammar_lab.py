"""Build a real Highlight.js reader for native Mistune fenced code."""
import json
import os
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from wsgiref.simple_server import make_server

import mistune

LANGUAGES = ("xml", "javascript", "css", "bash", "python", "json", "rust", "yaml")
PLAIN = """# Status book

Calibration is scheduled for Thursday. The literal tokens `<script>` and `CSS` are names in this guide.

```
The terminal prompt is not a language example.
```
"""
MARKUP = """# Cabinet markup

```html pane=source
<section class="card">
  <!-- <script>examples in a comment are just text</script> -->
  <scripture>reference book</scripture>
  <p>&lt;style&gt;</p>
</section>
```
"""
EMBED = """# Readout source

```html title=layout
<section class="card">
  <script>const level = 7;</script>
  <style>.card { color: purple; }</style>
</section>
```
"""
MIXED = EMBED + """

```js title=marker
const level = 4;
```

```sh title=check
echo station
```

```trace
record finished
```
"""
DOCUMENTS = {"plain": PLAIN, "markup": MARKUP, "embedded": EMBED, "mixed": MIXED}


def baseline():
    statement = ['import hljs from "highlight.js/lib/core";']
    for lang in LANGUAGES:
        statement.append(f'import {lang} from "highlight.js/lib/languages/{lang}";')
        statement.append(f'hljs.registerLanguage("{lang}",{lang});')
    statement.append('document.querySelectorAll("pre code[class]").forEach(node => hljs.highlightElement(node));')
    statement.append("window.ready = true;")
    return "\n".join(statement)


def build(root, client):
    libs = root / "node_modules"
    libs.mkdir()
    (libs / "highlight.js").symlink_to(Path(os.environ["DS_HIGHLIGHT"]).resolve(), target_is_directory=True)
    (root / "page.js").write_text(client)
    config = {"build": {"manifest": "manifest.json", "outDir": "published",
                        "rollupOptions": {"input": "page.js"}}}
    (root / "vite.config.mjs").write_text("export default " + json.dumps(config))
    subprocess.run(["node", os.environ["DS_VITE_BIN"], "build", "--logLevel", "error"],
                   cwd=root, check=True, stdout=subprocess.DEVNULL)
    published = root / "published"
    release = json.loads((published / "manifest.json").read_text())
    return published, release["page.js"]["file"], release


def serve(root, client=None, planner=None):
    output, entry, manifest = build(root, client or baseline())
    md = mistune.create_markdown()
    audit = []

    def app(environ, start_response):
        path = environ["PATH_INFO"]
        slug = path.strip("/") or "plain"
        if path.startswith("/published/assets/"):
            file = output / "assets" / Path(path).name
            if not file.is_file():
                start_response("404 Not Found", [])
                return [b""]
            payload = file.read_bytes()
            audit.append([file.name, len(payload)])
            media = "text/javascript"
        elif path == "/audit":
            payload = json.dumps({"assets": audit, "manifest": manifest}).encode()
            media = "application/json"
        elif slug in DOCUMENTS:
            source = DOCUMENTS[slug]
            metadata = json.dumps(planner(source) if planner else None)
            payload = (
                '<!doctype html><meta charset="utf-8"><title>Calibration notes</title><link rel="icon" href="data:,">'
                '<style>.hljs-keyword{color:#803f9c}.hljs-selector-class{color:#be2d41}.hljs-tag{color:#286e61}</style>'
                f'<script type="application/json" id="grammar-plan">{metadata}</script>'
                + md(source)
                + f'<script type="module" src="/published/{entry}"></script>'
            ).encode()
            media = "text/html; charset=utf-8"
        else:
            start_response("404 Not Found", [])
            return [b""]
        start_response("200 OK", [("Content-Type", media), ("Content-Length", str(len(payload)))])
        return [payload]

    with make_server("127.0.0.1", 0, app) as server:
        print(json.dumps({"url": f"http://127.0.0.1:{server.server_port}"}), flush=True)
        server.serve_forever()


if __name__ == "__main__":
    with TemporaryDirectory() as work:
        serve(Path(work))
