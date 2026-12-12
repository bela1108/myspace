"""Publish two native selectors from ordinary catalogue fragments."""
import argparse
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path

import bleach

CHOICES = {
    "garden": (("fern", "Fern", "F"), ("birch", "Birch", "B")),
    "harbour": (("slip", "Slip", "S"), ("dock", "Dock", "D")),
}
PAGE = """<!doctype html><meta charset=utf-8><title>Catalogue choice</title>
<style>
select.rich, select.rich::picker(select) { appearance:base-select }
.badge { border:1px solid; padding:.15em .35em; margin-right:.4em }
</style>
"""
def enhanced(role, note):
    options = []
    for key, label, badge in CHOICES[role]:
        options.append(
            f'<option value="{key}"><span class="badge" aria-hidden="true">{badge}</span>{label}</option>'
        )
    note_html = '<aside>Editorial note awaiting review</aside>' if note else ""
    template = '<button><selectedcontent></selectedcontent></button>'
    return f'<select class="rich" name="item" required>{template}{"".join(options)}</select>{note_html}'


def plain():
    return '<select name="pickup" required><option value="desk">Desk pickup</option><option value="door">Door pickup</option></select>'


def cleaner():
    return bleach.Cleaner(
        tags={"select", "button", "selectedcontent", "option", "span"},
        attributes={"select": ["name", "class", "required"],
                    "option": ["value"], "span": ["class", "aria-hidden"]},
        strip=True,
    )


def prepare(site):
    site.mkdir(parents=True, exist_ok=True)
    for role in CHOICES:
        published = cleaner().clean(enhanced(role, note=True))
        (site / (role + ".html")).write_text(
            PAGE + f'<body data-role="{role}"><form>{published}{plain()}</form>', encoding="utf-8"
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    prepare(args.output)
    handler = partial(SimpleHTTPRequestHandler, directory=args.output)
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        print(json.dumps({"origin": f"http://127.0.0.1:{server.server_port}"}), flush=True)
        server.serve_forever()


if __name__ == "__main__":
    main()
