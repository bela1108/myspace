"""Declarative shadow template fixtures made only of ordinary component markup."""
import argparse
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path

import bleach


AUTHORED = """\
<article id="component">
  <template shadowrootmode="open" shadowrootdelegatesfocus="">
    <p>Route panel ready</p>
    <button id="primary">Choose route</button>
    <div id="inner">
      <template shadowrootmode="open"><span>Markup demonstration only</span></template>
      <p>Nested example fallback</p>
    </div>
  </template>
  <p>Route panel fallback</p>
</article>
"""
EDITORIAL = """\
<article id="editorial">
  <template shadowrootmode="open"><span>Editorial example text</span></template>
  <p>Editorial fallback</p>
</article>
"""
def cleaned(text):
    sanitizer = bleach.Cleaner(
        tags={"article", "template", "p", "button", "div", "span"},
        attributes={"*": ["id"]},
        strip=True,
    )
    return sanitizer.clean(text)


def render(root):
    root.mkdir(parents=True, exist_ok=True)
    sections = cleaned(AUTHORED) + cleaned(EDITORIAL)
    page = '<!doctype html><meta charset=utf-8><title>Example release</title>' + sections
    (root / "index.html").write_text(page, encoding="utf-8")
    return {"site": str(root), "bytes": len(page.encode("utf-8"))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--serve", action="store_true")
    args = parser.parse_args()
    result = render(args.output.resolve())
    if args.serve:
        with ThreadingHTTPServer(("127.0.0.1", 0), partial(SimpleHTTPRequestHandler, directory=result["site"])) as server:
            result["origin"] = f"http://127.0.0.1:{server.server_port}"
            print(json.dumps(result), flush=True)
            server.serve_forever()
    else:
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
