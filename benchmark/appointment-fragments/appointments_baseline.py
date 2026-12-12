"""Publish ordinary cleaned HTML cards together in one local browser preview."""
import argparse
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path

import bleach


TAGS = {"h2", "p", "a", "span", "button", "svg", "defs", "clipPath", "rect"}
ATTRS = {
    "*": ["id"],
    "a": ["href", "class"],
    "button": ["type", "aria-labelledby"],
    "svg": ["width", "height"],
    "rect": ["x", "y", "width", "height", "fill", "clip-path"],
}


def card(index):
    name = ("North" if index % 2 == 0 else "South") + f" route {index:02d}"
    x = 0 if index % 2 == 0 else 48
    return (
        f'<h2 id="title">{name}</h2>'
        '<span id="verb">Reserve</span>'
        '<button type="button" aria-labelledby="title verb">Open</button>'
        '<a class="local" href="#tip">Time window</a>'
        '<a class="shared" href="#overview">Overview</a>'
        '<p id="tip">Appointment window</p>'
        '<svg width="96" height="48"><defs>'
        f'<clipPath id="shape"><rect x="{x}" y="0" width="48" height="48"></rect></clipPath>'
        '</defs>'
        '<rect width="96" height="48" fill="#2f72aa" clip-path="url(#shape)"></rect>'
        '</svg>'
    )


def publish(folder, number):
    folder.mkdir(parents=True, exist_ok=True)
    cleaner = bleach.Cleaner(tags=TAGS, attributes=ATTRS, strip=True)
    loads = 0
    clean_parse = cleaner.parser.parseFragment

    def observed(*args, **kwargs):
        nonlocal loads
        loads += 1
        return clean_parse(*args, **kwargs)

    cleaner.parser.parseFragment = observed
    cards = []
    for index in range(number):
        clean = cleaner.clean(card(index))
        cards.append(f'<article data-card="{index}">{clean}</article>')

    page = (
        '<!doctype html><meta charset=utf-8><title>Appointment cards</title>'
        '<h1 id="overview">Overview</h1><main>' + "".join(cards) + '</main>'
    )
    (folder / "index.html").write_text(page, encoding="utf-8")
    return {"site": str(folder), "html_fragment_parses": loads, "cards": number}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--cards", type=int, default=32)
    parser.add_argument("--serve", action="store_true")
    args = parser.parse_args()
    results = publish(args.output.resolve(), args.cards)
    if args.serve:
        with ThreadingHTTPServer(("127.0.0.1", 0), partial(SimpleHTTPRequestHandler, directory=results["site"])) as server:
            results["origin"] = f"http://127.0.0.1:{server.server_port}"
            print(json.dumps(results), flush=True)
            server.serve_forever()
    else:
        print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
