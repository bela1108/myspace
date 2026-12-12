"""Serve a real MkDocs preview wall with two open pages and controlled local edits."""
import hashlib
import json
from pathlib import Path
import socket
from tempfile import TemporaryDirectory

from mkdocs.commands.build import build
from mkdocs.config import load_config
from mkdocs.livereload import LiveReloadServer


ARTICLES = {"north": "North relay", "south": "South relay"}
CSS_URL = "/manual/transfer.css"
WALL = b"""<!doctype html><title>Preview wall</title>
<iframe title="North" id="north" src="/manual/north/"></iframe>
<iframe title="South" id="south" src="/manual/south/"></iframe>"""


def write_article(documents, code, version):
    headline = ARTICLES[code] + " " + version
    paragraph = "A field receiver measures the relay under a fixed local load. " * 65
    (documents / f"{code}.md").write_text(
        f"# {headline}\n\n"
        '<p class="relay-badge">Relay reading</p>\n'
        '<label>Hold a note <input id="draft" autocomplete="off"></label>\n\n'
        + paragraph
    )


def write_css(documents, color):
    (documents / "transfer.css").write_text(f".relay-badge {{ color: {color}; }}\n")


def run(root):
    docs = root / "docs"
    target = root / "site"
    docs.mkdir()
    (docs / "index.md").write_text("# Relay preview\n")
    for code in ARTICLES:
        write_article(docs, code, "original")
    write_css(docs, "#124366")
    config_file = root / "mkdocs.yml"
    with socket.socket() as picker:
        picker.bind(("127.0.0.1", 0))
        port = picker.getsockname()[1]
    origin = f"http://127.0.0.1:{port}"
    config_file.write_text(
        "site_name: Relay field manual\n"
        f"site_url: {origin}/manual/\n"
        "extra_css: [transfer.css]\n"
        "theme: {name: mkdocs, highlightjs: false}\n"
        "nav: [Home: index.md, North: north.md, South: south.md]\n"
    )
    builds = []

    def rebuild():
        config = load_config(config_file=str(config_file), site_dir=str(target))
        build(config, serve_url=origin + "/manual/")
        digests = {}
        for name in ARTICLES:
            digests[f"/manual/{name}/"] = hashlib.sha256((target/name/"index.html").read_bytes()).hexdigest()
        digests[CSS_URL] = hashlib.sha256((target/"transfer.css").read_bytes()).hexdigest()
        builds.append(digests)

    class LabPreview(LiveReloadServer):
        def _serve_request(self, environ, start_response):
            path = environ["PATH_INFO"]
            edits = {
                "/fixture/recolor": lambda: write_css(docs, "#831b34"),
                "/fixture/replace-north": lambda: write_article(docs, "north", "revised"),
                "/fixture/restore-color": lambda: write_css(docs, "#206745"),
            }
            if path == "/fixture/wall":
                start_response("200 OK", [("Content-Type", "text/html")])
                return [WALL]
            if path in edits and environ["REQUEST_METHOD"] == "POST":
                edits[path]()
                start_response("204 No Content", [])
                return []
            if path == "/fixture/builds":
                start_response("200 OK", [("Content-Type", "application/json")])
                return [json.dumps(builds).encode()]
            return super()._serve_request(environ, start_response)

    rebuild()
    server = LabPreview(rebuild, host="127.0.0.1", port=port, root=str(target),
                        mount_path="/manual/", polling_interval=0.1)
    server.watch(str(docs))
    print(json.dumps({"origin": origin}), flush=True)
    try:
        server.serve()
    finally:
        server.shutdown()


def main():
    with TemporaryDirectory(prefix="field-preview-wall-") as directory:
        run(Path(directory))


if __name__ == "__main__":
    main()
