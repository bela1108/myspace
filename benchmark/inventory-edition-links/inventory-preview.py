"""Generate two published intersphinx manuals and a mixed-edition field guide."""
from collections import Counter
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread

from sphinx.cmd.build import main as sphinx_build


EDITIONS = ("beacon", "tower")
LINES = 6


class TrackingHandler(SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path.endswith("/objects.inv"):
            self.server.inventory_calls[self.path] += 1
        super().do_GET()


def build(source, result):
    if sphinx_build(["-b", "html", "-q", "-W", str(source), str(result)]):
        raise RuntimeError(f"Sphinx failed to publish {source.name}")


def protocol_for(root, edition):
    source = root / f"source-{edition}"
    source.mkdir()
    # Use native non-guessing inventories. Both manuals describe the same namespace.
    (source / "conf.py").write_text(f"project = {edition!r}\nversion = {edition!r}\n")
    filename = "radio" if edition == "beacon" else "relay"
    text = (
        f"{edition.title()} reference\n{'='*(len(edition)+10)}\n\n"
        ".. py:class:: field.Control\n\n"
        f"   {edition.title()} owns this control.\n\n"
        ".. py:method:: field.Control.start()\n\n"
        f"   {edition.title()} owns this operation.\n"
    )
    (source / f"{filename}.rst").write_text(text)
    (source / "index.rst").write_text(
        "Field reference\n===============\n\n.. toctree::\n\n"
        f"   {filename}\n"
    )
    build(source, root / "public" / edition)


def prepare(root, origin):
    built = []
    for batch in (list(range(LINES)),):
        folder = root / (f"guide-source-{batch[0]}")
        folder.mkdir()
        mapping = {item: (f"{origin}/{item}/", None) for item in EDITIONS}
        (folder / "conf.py").write_text(
            "project = 'Field guide'\nextensions=['sphinx.ext.intersphinx']\n"
            f"intersphinx_mapping = {mapping!r}\n"
        )
        pages = []
        for index in batch:
            page = f"desk-{index+1}"
            edition = EDITIONS[index % 2]
            text = (
                f":Edition: {edition}\n\n"
                f"Desk {index+1}\n======\n\n"
                ":py:class:`control <field.Control>` and "
                ":py:meth:`start <field.Control.start>`. "
                f"Local :py:class:`receipt <DeskReceipt{index+1}>`.\n\n"
                f".. py:class:: DeskReceipt{index+1}\n\n"
                "   Receipt for this desk.\n"
            )
            (folder / f"{page}.rst").write_text(text)
            pages.append(page)
        (folder / "index.rst").write_text(
            "Desk guide\n==========\n\n.. toctree::\n\n"+ "".join(f"   {page}\n" for page in pages)
        )
        directory = f"guide-{batch[0]}"
        build(folder, root / "public" / directory)
        built.extend(f"/{directory}/{page}.html" for page in pages)
    return built


def main():
    with TemporaryDirectory(prefix="inventory-preview-") as location:
        root=Path(location)
        for edition in EDITIONS:
            protocol_for(root, edition)
        handler = partial(TrackingHandler, directory=root/"public")
        with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
            origin=f"http://127.0.0.1:{server.server_port}"
            server.inventory_calls=Counter()
            thread=Thread(target=server.serve_forever,daemon=True)
            thread.start()
            pages=prepare(root,origin)
            print(json.dumps({"origin":origin,"inventoryCalls":server.inventory_calls,"pages":pages}),flush=True)
            thread.join()


if __name__=="__main__":
    main()
