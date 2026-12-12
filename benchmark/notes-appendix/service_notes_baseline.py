"""Publish the Markdown overview and a table that the reader can expand."""
import argparse
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path

import mistune


HEAD = """\
# Service notes

[Operating guide][guide] gives the quick setup.

[overview]: #overview

```text
## Supplement
Literal example: [guide]
```
"""

DETAIL = """\
## Supplement

[Return to overview][overview]

| Run | Result |
| --- | --- |
"""
TAIL = """

### Legend

Values are illustrative.

[guide]: /guide.html
[office]: /guide.html#contact

## Contact

Use the [coordination page][office].
"""

INLINE_CLIENT = """\
const overview = document.querySelector("#overview");
const heading = [...overview.children].find(node => node.tagName === "H2" && node.textContent === "Supplement");
const contactHeading = [...overview.children].find(node => node.tagName === "H2" && node.textContent === "Contact");
const feature = document.createElement("section");
feature.id = "manual-supplement";
const button = document.createElement("button");
button.id = "expand";
button.textContent = "Supplement";
heading.before(button, feature);
for (let node = heading; node && node !== contactHeading;) {
  const next = node.nextElementSibling;
  feature.append(node);
  node = next;
}
const contact = document.createElement("section");
contact.id = "contact";
contactHeading.before(contact);
for (let node = contactHeading; node;) {
  const next = node.nextElementSibling;
  contact.append(node);
  node = next;
}
function select(open) {
  feature.hidden = !open;
  button.setAttribute("aria-expanded", String(open));
}
button.addEventListener("click", () => select(feature.hidden));
const targeted = location.hash === "#manual-supplement";
select(targeted);
if (targeted) feature.scrollIntoView();
"""


def document(rows):
    body = "".join(
        f"| Observation {index:03} | Sample value {index * 7:+05d} remains within the expected range. |\n"
        for index in range(rows)
    )
    return HEAD + "\n" + DETAIL + body + TAIL


def render(public, options):
    public.mkdir(parents=True, exist_ok=True)
    md = mistune.create_markdown(plugins=["table"])
    source = document(options.rows)
    page = (
        '<!doctype html><meta charset=utf-8><title>Service notes</title>'
        '<main id="overview">' + md(source) + '</main><script src="panel.js"></script>'
    )
    (public / "panel.js").write_text(INLINE_CLIENT, encoding="utf-8")
    (public / "guide.html").write_text("<!doctype html><title>Guide</title><h1>Operating guide</h1>", encoding="utf-8")
    (public / "index.html").write_text(page, encoding="utf-8")
    return {"root": str(public), "html_bytes": len(page.encode("utf-8")), "rows": options.rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--rows", type=int, default=384)
    parser.add_argument("--serve", action="store_true")
    options = parser.parse_args()
    report = render(options.output.resolve(), options)
    if options.serve:
        with ThreadingHTTPServer(("127.0.0.1", 0), partial(SimpleHTTPRequestHandler, directory=report["root"])) as server:
            report["origin"] = f"http://127.0.0.1:{server.server_port}"
            print(json.dumps(report), flush=True)
            server.serve_forever()
    else:
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
