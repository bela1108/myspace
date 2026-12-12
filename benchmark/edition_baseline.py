"""Build the current public preview from harmless synthetic release cards."""
import argparse
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path

import bleach
from bleach.css_sanitizer import CSSSanitizer
import tinycss2


def source_cards(count):
    cards = []
    for index in range(count):
        accent = f"rgb({17 + index}, 89, 96)"
        ink = f"rgb(35, {46 + index}, 73)"
        style = (
            f"color: {ink}; --approved-accent: {accent}; "
            "--APPROVED-accent: rgb(165, 68, 16); --review-tint: rgb(217, 14, 175);"
        )
        active = "color: var(--approved-accent, rgb(90, 115, 85));"
        update = "color: rgb(231, 120, 17); color: var(--review-tint);"
        alternate = "background-color: var(--review-tint, var(--approved-accent, rgb(90, 115, 85)));"
        independent = "color: var(--APPROVED-accent);"
        cards.append(
            f'<article class="edition-card" style="{style}">'
            f'<b class="active" style="{active}">Edition {index + 1}</b>'
            f'<i class="update" style="{update}">Neutral note</i>'
            f'<span class="alternate" style="{alternate}">Release color</span>'
            f'<em class="independent" style="{independent}">Examples</em></article>'
        )
    return "\n".join(cards)


def build(count):
    parser = tinycss2.parse_declaration_list
    parsed = 0

    def counted(*args, **kwargs):
        nonlocal parsed
        parsed += 1
        return parser(*args, **kwargs)

    cleaner = bleach.Cleaner(
        tags={"article", "b", "i", "span", "em"},
        attributes={"*": ["style", "class"]},
        css_sanitizer=CSSSanitizer(),
    )
    tinycss2.parse_declaration_list = counted
    try:
        fragment = cleaner.clean(source_cards(count))
    finally:
        tinycss2.parse_declaration_list = parser

    page = (
        '<!doctype html><meta charset="utf-8"><title>Edition preview</title>'
        f'<meta name="edition-measured" content="{parsed}">{fragment}'
    )
    return page, parsed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cards", type=int, default=64)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--serve", action="store_true")
    options = parser.parse_args()

    markup, parsed = build(options.cards)
    options.output.write_text(markup, encoding="utf-8")
    report = {"cards": options.cards, "declaration_lists": parsed, "file": str(options.output)}

    if options.serve:
        class Preview(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path != "/":
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.end_headers()
                self.wfile.write(markup.encode("utf-8"))

        with HTTPServer(("127.0.0.1", 0), Preview) as server:
            report["origin"] = f"http://127.0.0.1:{server.server_port}/"
            print(json.dumps(report), flush=True)
            server.serve_forever()
    else:
        print(json.dumps(report))


if __name__ == "__main__":
    main()
