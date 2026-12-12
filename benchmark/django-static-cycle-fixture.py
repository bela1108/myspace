"""Render two entry pages into the same Django staticfiles release."""
import json
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from functools import partial
from pathlib import Path
from tempfile import TemporaryDirectory

import django
from django.conf import settings


STYLES = {
    "arrival.css": (
        '@import "handover.css" (min-width: 700px);\n'
        "body { color: rgb(10, 48, 118); }"
    ),
    "handover.css": (
        '@import "arrival.css";\n'
        "body { background: rgb(250, 225, 156); }\n"
        '#mark { background-image: url("signal.svg"); width: 24px; height: 24px; }'
    ),
    "standalone.css": "body { color: rgb(70, 34, 118); }",
}


def compile_release(source, destination, version):
    from django.contrib.staticfiles.storage import ManifestStaticFilesStorage
    from django.core.files.storage import FileSystemStorage

    style_source = source / "station"
    style_source.mkdir(parents=True)
    for name, content in STYLES.items():
        (style_source / name).write_text(content, encoding="utf-8")
    color = "green" if version == "a" else "maroon"
    (style_source / "signal.svg").write_text(
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10">'
        f'<rect width="10" height="10" fill="{color}"/></svg>',
        encoding="utf-8",
    )
    destination.mkdir(parents=True)
    source_files = FileSystemStorage(location=source)
    paths = {
        file.relative_to(source).as_posix(): (
            source_files, file.relative_to(source).as_posix()
        )
        for file in sorted(style_source.iterdir())
    }
    writes = []

    class InstrumentedStorage(ManifestStaticFilesStorage):
        def _save(self, name, content):
            if name.endswith((".css", ".svg")):
                writes.append(name)
            return super()._save(name, content)

    store = InstrumentedStorage(location=destination, base_url="/assets/")
    for name in paths:
        local = destination / name
        local.parent.mkdir(parents=True, exist_ok=True)
        local.write_bytes((source / name).read_bytes())
    for _name, _hashed_name, processed in store.post_process(paths):
        if isinstance(processed, Exception):
            return {
                "status": "error", "exception": str(processed), "writes": writes
            }
    public = destination.parent.parent / "assets"
    for output in store.hashed_files.values():
        output_path = public / output
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_bytes((destination / output).read_bytes())
    for name in STYLES:
        basename = name.split(".")[0]
        path = f"station/{name}"
        published = store.url(path)
        (destination.parent / f"{basename}.html").write_text(
            '<!doctype html><title>Station log</title>'
            f'<link href="{published}" rel="stylesheet">'
            '<h1>Station log</h1><div id="mark"></div>',
            encoding="utf-8",
        )
    return {
        "status": "ready",
        "writes": writes,
        "manifest": store.hashed_files,
    }


class Handler(SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def end_headers(self):
        if self.path.startswith("/assets/"):
            self.send_header("Cache-Control", "public, max-age=31536000, immutable")
        super().end_headers()


def main():
    with TemporaryDirectory(prefix="station-static-") as directory:
        root = Path(directory)
        settings.configure(
            SECRET_KEY="station-local",
            STATIC_URL="/assets/",
            STATIC_ROOT=root / "static",
            INSTALLED_APPS=["django.contrib.staticfiles"],
        )
        django.setup()
        result = {
            version: compile_release(
                root / f"source-{version}", root / "site" / version / "assets", version
            )
            for version in ("a", "b")
        }
        handler = partial(Handler, directory=root / "site")
        with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
            origin = f"http://127.0.0.1:{server.server_port}"
            print(json.dumps({"origin": origin, "releases": result}), flush=True)
            server.serve_forever()


if __name__ == "__main__":
    main()
