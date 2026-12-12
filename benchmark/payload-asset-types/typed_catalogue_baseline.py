"""Real module and data artifacts on ordinary opaque publication paths."""
import argparse
from pathlib import Path
import json
import random
import subprocess
from wsgiref.simple_server import make_server

from whitenoise import WhiteNoise


TYPES = {
    "/engine/shared.payload": "text/javascript",
    "/data/shared.payload": "application/json",
    "/download/shared.payload": "application/octet-stream",
}


def built(root, esbuild):
    app = root / "site"
    sources = root / "source"
    source_map_index = root / "release-files.json"
    for key in ("engine", "data", "download"):
        (app / key).mkdir(parents=True, exist_ok=True)
    sources.mkdir(parents=True, exist_ok=True)
    source_map_index.write_text(json.dumps(TYPES, sort_keys=True), encoding="utf-8")
    rng = random.Random(212)
    values = [
        {"slot": index, "calibration": " ".join(str(rng.randint(10000, 99999)) for _ in range(9))}
        for index in range(512)
    ]
    data = json.dumps(values, separators=(",", ":"))
    (app / "data" / "shared.payload").write_text(data, encoding="utf-8")
    (app / "download" / "shared.payload").write_bytes(b"\xff\x00ARCHIVE\x01\x00")
    (sources / "engine.ts").write_text(
        'export function start(): string { return "Catalogue initialized"; }\n', encoding="utf-8",
    )
    subprocess.run([str(esbuild), str(sources / "engine.ts"), "--format=esm", "--target=esnext",
                    f"--outfile={app / 'engine' / 'shared.payload'}"],
                   capture_output=True, check=True)
    dynamic = 'const {default: rows} = await import("/data/shared.payload", {with: {type: "json"}});'
    text = (
        'import {start} from "/engine/shared.payload";\n'
        + 'document.querySelector("#ready")!.textContent = start();\n'
        + 'document.querySelector("#inspect")!.addEventListener("click", async () => {\n'
        + ' try { ' + dynamic
        + ' document.querySelector("#status")!.textContent = rows.length + " rows available";\n'
        + ' } catch { document.querySelector("#status")!.textContent = "Data not loaded"; }\n});\n'
    )
    (sources / "main.ts").write_text(text, encoding="utf-8")
    subprocess.run([str(esbuild), str(sources / "main.ts"), "--format=esm", "--target=esnext", "--minify",
                    f"--outfile={app / 'main.js'}"],
                   capture_output=True, check=True)

    page = (
        '<!doctype html><meta charset=utf-8><title>Typed catalogue</title><p id="ready">Waiting</p>'
        '<button id="inspect">Inspect collection</button><p id="status">Closed</p>'
        '<a href="/download/shared.payload">Save bundle data</a>'
        '<script src="/main.js" type="module"></script>'
    )
    (app / "index.html").write_text(page, encoding="utf-8")
    return app


def run(root, esbuild):
    site = built(root, esbuild)

    def missing(environ, start_response):
        start_response("404 Not Found", [])
        return [b"missing"]

    application = WhiteNoise(missing, root=str(site), index_file=True)
    with make_server("127.0.0.1", 0, application) as server:
        print(json.dumps({"origin": f"http://127.0.0.1:{server.server_port}",
                          "entry_bytes": (site / "main.js").stat().st_size}), flush=True)
        server.serve_forever()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--esbuild", type=Path, default=Path("node_modules/.bin/esbuild"))
    args = parser.parse_args()
    run(args.output.resolve(), args.esbuild.resolve(strict=True))
