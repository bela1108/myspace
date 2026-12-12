"""Build a Sphinx handbook whose diagrams share geometry and have local links."""
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
from shutil import copyfile
from tempfile import TemporaryDirectory

from sphinx.cmd.build import main as build_sphinx


AREAS = 8


def prepare(root, adapter):
    source = root / "src"
    source.mkdir()
    tool = root / "graphviz.mjs"
    copyfile(adapter, tool)
    tool.chmod(0o700)
    config = (
        "project = 'Calibration atlas'\n"
        "extensions = ['sphinx.ext.graphviz']\n"
        "graphviz_output_format = 'svg'\n"
        f"graphviz_dot = {str(tool)!r}\n"
    )
    (source / "conf.py").write_text(config)
    topics = []
    layouts = []
    for number in range(AREAS):
        area = source / f"workroom-{number + 1}"
        area.mkdir()
        caption = f"Workroom {number + 1}"
        color = "#38659a" if number % 2 == 0 else "#256146"
        layout = "Bench" if number % 2 == 0 else "Rack"
        layouts.append(layout)
        (area / "diagram.rst").write_text(
            f"{caption}\n{'=' * len(caption)}\n\n"
            ".. graphviz::\n\n"
            "   digraph Wiring {\n"
            f'      source [label="{layout}", color="{color}", URL="guide.html#calibration"];\n'
            '      target [label="Output"];\n'
            '      source -> target;\n'
            "   }\n"
        )
        (area / "guide.rst").write_text(
            f"{caption} reference\n{'=' * (len(caption) + 10)}\n\n"
            "Calibration\n-----------\n\n"
            f"Readings for workroom {number + 1}.\n"
        )
        topics += [f"workroom-{number+1}/diagram", f"workroom-{number+1}/guide"]
    (source / "index.rst").write_text(
        "Calibration atlas\n=================\n\n"
        ".. toctree::\n\n" + "".join(f"   {topic}\n" for topic in topics)
    )
    logs = root / "renderer-invocations.log"
    os.environ["DS_LAYOUT_LOG"] = str(logs)
    site = root / "site"
    if build_sphinx(["-b", "html", "-q", "-W", str(source), str(site)]):
        raise RuntimeError("The field atlas failed to build")
    return site, logs.read_text().splitlines(), layouts


class ServerHandler(SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def main():
    adapter = Path(__file__).with_name("graph-layout-dot.mjs")
    os.environ.setdefault(
        "DS_GRAPHVIZ_MODULE", str(adapter.parent / "node_modules/@viz-js/viz")
    )
    with TemporaryDirectory(prefix="local-graph-atlas-") as folder:
        site, invocations, layouts = prepare(Path(folder), adapter)
        with ThreadingHTTPServer(("127.0.0.1", 0), partial(ServerHandler, directory=site)) as server:
            print(json.dumps({"origin": f"http://127.0.0.1:{server.server_port}",
                              "invocations": len(invocations), "layouts": layouts}), flush=True)
            server.serve_forever()


if __name__ == "__main__":
    main()
