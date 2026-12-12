"""Real compile-time notice files for a synthetic package display."""
import argparse
import json
from pathlib import Path
import subprocess
from wsgiref.simple_server import make_server

from whitenoise import WhiteNoise


COMMON = "Shared fixture public notice"
CORE = "Catalogue sample notice"
DETAIL = "Inspector sample notice"
CLIENT = """\
const panel = document.querySelector("#notices");
let index;
async function showNotices() {
  const common = await fetch("./main.js.LEGAL.txt").then(response => response.text());
  panel.textContent = common;
}
document.querySelector("#read").addEventListener("click", async () => {
  await showNotices();
  panel.dataset.opened = String(Number(panel.dataset.opened || 0) + 1);
});
document.querySelector("#load").addEventListener("click", async () => {
  const info = await import("./detail.ts");
  info.open();
  document.body.dataset.detail = "ready";
});
document.querySelector("#status").textContent = "Catalogue ready";
"""


def banner(text):
    return "/*! @license Fictional-Notice-1.0 " + text + " */\n"


def build(area, esbuild):
    ts = area / "src"
    site = area / "site"
    offline = area / "build"
    for directory in (ts, site, offline):
        directory.mkdir(parents=True, exist_ok=True)
    approved = [banner(line).strip() for line in (COMMON, CORE, DETAIL)]
    (offline / "approved-notices.json").write_text(json.dumps(approved), encoding="utf-8")
    code = CLIENT
    (ts / "main.ts").write_text(banner(COMMON) + banner(CORE) + code, encoding="utf-8")
    (ts / "detail.ts").write_text(
        banner(COMMON) + banner(DETAIL) +
        'export function open() { document.querySelector("#status")!.textContent = "Inspector ready"; }\n',
        encoding="utf-8",
    )
    result = subprocess.run(
        [str(esbuild), str(ts / "main.ts"), "--bundle", "--splitting", "--format=esm", "--minify",
         "--legal-comments=external", "--chunk-names=chunk-[hash]", f"--outdir={site}",
         f"--metafile={offline / 'meta.json'}"],
        capture_output=True, check=True,
    )
    modules = list(site.glob("chunk-*.js"))
    if len(modules) != 1:
        raise RuntimeError(result.stderr.decode())
    (site / "index.html").write_text(
        '<!doctype html><meta charset=utf-8><title>Fixture notices</title>'
        '<button id="load">Open inspector</button><button id="read">Open notices</button>'
        '<p id="status">Waiting</p><pre id="notices"></pre><script type="module" src="main.js"></script>',
        encoding="utf-8",
    )
    return site


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--esbuild", type=Path, default=Path("node_modules/.bin/esbuild"))
    parser.add_argument("--serve", action="store_true")
    args = parser.parse_args()
    site = build(args.output.resolve(), args.esbuild.resolve(strict=True))
    report = {"site": str(site), "notices": {file.name: file.read_text().splitlines() for file in site.glob("*.LEGAL.txt")}}
    if args.serve:
        def missing(environ, start_response):
            start_response("404 Not Found", [])
            return [b"missing"]
        server_app = WhiteNoise(missing, root=site, index_file=True)
        with make_server("127.0.0.1", 0, server_app) as server:
            report["origin"] = f"http://127.0.0.1:{server.server_port}"
            print(json.dumps(report), flush=True)
            server.serve_forever()
    else:
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
