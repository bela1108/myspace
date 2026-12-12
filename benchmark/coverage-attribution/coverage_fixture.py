"""Generate and serve a local esbuild diagnostics demo without publishing its map."""
import argparse
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import subprocess


def generate(folder, esbuild, renamed=False):
    source = folder / "ts"
    builds = folder / "offline"
    public = folder / "site"
    for directory in (source, builds, public):
        directory.mkdir(parents=True, exist_ok=True)
    (source / "badge.ts").write_text(
        'export const welcome = "Hello 🌍 Catalog 🧭 ready";\n'
        'export const badgeLength = welcome.length;\n',
        encoding="utf-8",
    )
    detail_file = "detail_revised" if renamed else "detail"
    (source / (detail_file + ".ts")).write_text(
        'export function detail() {\n'
        '  const result = ["Welcome 😀", "Review 🔎", "Next page 🪟"];\n'
        '  const diagnostics = result.map((item, idx) => idx + ":" + item);\n'
        '  return diagnostics.join(" | ");\n}\n',
        encoding="utf-8",
    )
    (source / "entry.ts").write_text(
        'import { welcome, badgeLength } from "./badge";\n'
        f'import {{ detail }} from "./{detail_file}";\n'
        'document.querySelector("#status")!.textContent = welcome + " " + badgeLength;\n'
        'document.querySelector("#details")!.addEventListener("click", () => {\n'
        '  document.querySelector("#status")!.textContent = detail();\n'
        '});\n',
        encoding="utf-8",
    )
    bundle = builds / "listing.js"
    subprocess.run(
        [str(esbuild), str(source / "entry.ts"), "--bundle", "--minify",
         "--format=iife", "--charset=utf8", "--sourcemap=external", f"--outfile={bundle}"],
        capture_output=True, check=True,
    )
    (public / "listing.js").write_bytes(bundle.read_bytes())
    (public / "index.html").write_text(
        '<!doctype html><meta charset=utf-8><title>Catalogue coverage</title>'
        '<button id="details">Details</button><p id="status"></p><script src="listing.js"></script>',
        encoding="utf-8",
    )
    return public


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--esbuild", type=Path, default=Path("node_modules/.bin/esbuild"))
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--serve", action="store_true")
    parser.add_argument("--rename-detail", action="store_true")
    args = parser.parse_args()
    root = args.output.resolve()
    public = generate(root, args.esbuild.resolve(strict=True), args.rename_detail)
    report = {
        "bundle": str(root / "offline" / "listing.js"),
        "map": str(root / "offline" / "listing.js.map"),
    }
    if args.serve:
        with ThreadingHTTPServer(("127.0.0.1", 0), partial(SimpleHTTPRequestHandler, directory=public)) as server:
            report["origin"] = f"http://127.0.0.1:{server.server_port}"
            print(json.dumps(report), flush=True)
            server.serve_forever()
    else:
        print(json.dumps(report))


if __name__ == "__main__":
    main()
