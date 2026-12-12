"""Generate a static, searchable Sphinx service handbook."""
import argparse
import json
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from random import Random
from string import ascii_lowercase
from tempfile import TemporaryDirectory

from sphinx.cmd.build import main as build


def compile_handbook(root, builder):
    source = root / "src"
    docs = source / "checks"
    docs.mkdir(parents=True)
    (source / "conf.py").write_text(
        f"project = 'Service Handbook'\nhtml_theme = 'alabaster'\n"
        f"html_show_search_summary = True\n"
    )
    names = [f"checks/bay-{number:02d}" for number in range(1, 11)]
    (source / "index.rst").write_text(
        "Service Handbook\n================\n\n.. toctree::\n\n"
        + "".join(f"   {name}\n" for name in names)
    )
    inventory = Random(4581)
    stock = ["".join(inventory.choices(ascii_lowercase, k=10)) for _ in range(144)]
    for number, name in enumerate(names, 1):
        preface = f"The maintenance docket for bay {number} describes a standard receiver assembly."
        fragments = [
            " ".join(inventory.choices(stock, k=245)) for _ in range(11)
        ]
        fragments.insert(3, f"The leak test records hygrometer within the sealed inlet at bay {number}.")
        if number % 2 == 0:
            fragments.insert(9, f"Read the galvanometer beside the reserve terminal at bay {number}.")
        title = f"Bay {number:02d} field procedure"
        (source / f"{name}.rst").write_text(
            f"{title}\n{'=' * len(title)}\n\n" + "\n\n".join([preface, *fragments]) + "\n"
        )
    target = root / "site" / "manual"
    if build(["-b", builder, "-q", "-W", str(source), str(target)]):
        raise SystemExit("Building the service handbook failed")


class Handler(SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--builder", choices=("html", "dirhtml"), default="dirhtml")
    options = parser.parse_args()
    with TemporaryDirectory(prefix="service-handbook-") as directory:
        root = Path(directory)
        compile_handbook(root, options.builder)
        handler = partial(Handler, directory=root / "site")
        with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
            origin = f"http://127.0.0.1:{server.server_port}"
            print(json.dumps({"origin": origin}), flush=True)
            server.serve_forever()


if __name__ == "__main__":
    main()
