"""Build and serve the upstream MkDocs theme with a generated small corpus."""
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
import argparse
import json
import subprocess
import sys


class ProbeHandler(SimpleHTTPRequestHandler):
    log = None

    def log_request(self, code="-", size="-"):
        with self.log.open("a") as stream:
            print(json.dumps({"path": self.path, "response": int(code)}), file=stream)

    def log_message(self, format, *args):
        pass


def build(root, page_count, theme, prebuilt, grouped):
    chapters = root / "guide"
    chapters.mkdir()
    (chapters / "index.md").write_text("# Field Notes\n\nReference for the telescope array.\n")
    for number in range(page_count):
        words = "   ".join(f"instrument-{number}-{step}" for step in range(25))
        if number == 7:
            words += " Solitary calibration keyword: quartzpetrel."
        (chapters / f"part-{number:03}.md").write_text(
            f"# Observation {number}\n\n## Calibration wave {number}\n\n{words}\n"
        )
    config = root / "mkdocs.yml"
    text = (
        "site_name: Field Notes\n"
        "site_url: https://example.invalid/ops/guide/\n"
        "docs_dir: guide\nsite_dir: public/ops/guide\n"
        f"theme:\n  name: {theme}\n  highlightjs: false\n"
        "plugins:\n  - search:\n      lang: [en]\n"
        f"      prebuild_index: {'node' if prebuilt else 'false'}\n"
    )
    if grouped:
        text += "nav:\n  - Home: index.md\n"
        for start in range(0, page_count, 30):
            text += f"  - Sector {start // 30}:\n"
            for number in range(start, min(start + 30, page_count)):
                text += f"      - Observation {number}: part-{number:03}.md\n"
    config.write_text(text)
    subprocess.run(
        [sys.executable, "-m", "mkdocs", "build", "-f", str(config), "--quiet", "--strict"],
        check=True,
    )


def serve(root, page_count, theme, prebuilt, grouped):
    build(root, page_count, theme, prebuilt, grouped)
    logger = root / "requests.ndjson"
    logger.touch()
    ProbeHandler.log = logger
    app = partial(ProbeHandler, directory=root / "public")
    with ThreadingHTTPServer(("127.0.0.1", 0), app) as server:
        print(json.dumps({
            "address": f"http://127.0.0.1:{server.server_port}/ops/guide/",
            "log": str(logger),
            "published": str(root / "public" / "ops" / "guide"),
        }), flush=True)
        server.serve_forever()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pages", type=int, default=24)
    parser.add_argument("--theme", default="mkdocs")
    parser.add_argument("--prebuild", action="store_true")
    parser.add_argument("--grouped", action="store_true")
    args = parser.parse_args()
    with TemporaryDirectory(prefix="mkdocs-browser-") as directory:
        serve(Path(directory), args.pages, args.theme, args.prebuild, args.grouped)
