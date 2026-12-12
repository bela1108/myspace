"""Two ordinary local launch views and their generated Web App Manifests."""
import argparse
from collections import Counter
import json
from pathlib import Path
from socketserver import ThreadingMixIn
import struct
from wsgiref.simple_server import WSGIServer, make_server
import zlib

from whitenoise import WhiteNoise


class LocalServer(ThreadingMixIn, WSGIServer):
    daemon_threads = True


def icon():
    size = 192
    rgb = bytes((46, 121, 155))
    fill = (bytes([0]) + rgb * size) * size

    def chunk(code, data):
        return (struct.pack(">I", len(data)) + code + data
                + struct.pack(">I", zlib.crc32(code + data)))
    header = struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", header) + chunk(b"IDAT", zlib.compress(fill)) + chunk(b"IEND", b"")


def manifest(name, start, scope, identity, picture):
    return {
        "id": identity,
        "name": name,
        "short_name": name,
        "start_url": start,
        "scope": scope,
        "display": "standalone",
        "icons": [{"src": picture, "sizes": "192x192", "type": "image/png"}],
    }


def write(site, filename, body):
    target = site / filename
    target.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(body, dict):
        body = json.dumps(body, separators=(",", ":"))
    if isinstance(body, str):
        body = body.encode("utf-8")
    target.write_bytes(body)


def setup(root, revision):
    site = root / "site"
    shared_path = f"dist/{revision}/catalogue.webmanifest"
    generic = manifest("Common catalogue", "./launch.html", "./", "./app", "./icon.png")
    write(site, shared_path, generic)
    write(site, f"dist/{revision}/icon.png", icon())
    write(site, f"dist/{revision}/launch.html", "<title>Common launcher</title>")

    for role in ("north", "south"):
        html = (
            '<!doctype html><meta charset=utf-8><title>Catalogue launch</title>'
            f'<link rel="manifest" href="/{shared_path}">'
            f'<h1>{role.title()} catalogue</h1>'
        )
        write(site, role + "/index.html", html)
        write(site, role + "/launch.html", f'<title>{role.title()} application</title>')
    return site


def serve(site):
    visits = Counter()

    def missing(environ, start_response):
        if environ["PATH_INFO"] == "/observed":
            start_response("200 OK", [("Content-Type", "application/json")])
            return [json.dumps(visits).encode("utf-8")]
        start_response("404 Not Found", [])
        return [b"not found"]

    site_app = WhiteNoise(missing, root=str(site), index_file=True, max_age=3600,
                          mimetypes={".webmanifest": "application/manifest+json"})

    def app(environ, start_response):
        path = environ["PATH_INFO"]
        if path.endswith("/icon.png"):
            visits[path] += 1
        return site_app(environ, start_response)

    with make_server("127.0.0.1", 0, app, server_class=LocalServer) as server:
        print(json.dumps({"origin": f"http://127.0.0.1:{server.server_port}",
                          "emitted_icon_bytes": sum(p.stat().st_size for p in site.rglob("icon.png"))}), flush=True)
        server.serve_forever()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--revision", choices=["one", "two"], default="one")
    args = parser.parse_args()
    serve(setup(args.output.resolve(), args.revision))
