"""Render eight real Sphinx literalinclude snippets from two Python workshop files."""
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from pygments.lexers import PythonLexer
from sphinx.cmd.build import main as build_sphinx

NAMES = ("fixed", "formula")
SOURCES = {
    "fixed": 'FIXED = """\nblue = report_total + 1\norange = report_total - 1\n"""\nfixed_workshop_notes = "Workshop answer sheet, omit from slides"\n',
    "formula": '# Opening worksheet\nblue = report_total + 1\norange = report_total - 1\n\nformula_workshop_notes = "Workshop answer sheet, omit from slides"\n',
}
PICKS = [(file, first, last) for first, last in ((2, 2), (3, 3), (2, 3), (2, 2)) for file in NAMES]


def prepare(root):
    source = root / "source"
    source.mkdir()
    for name, text in SOURCES.items():
        (source / f"{name}.py").write_text(text)
    (source / "conf.py").write_text("project = 'Signal workshop'\nhtml_theme = 'alabaster'\n")
    examples = ["Signal workshop\n===============\n\n"]
    for index, (name, first, last) in enumerate(PICKS, start=1):
        examples.append(
            f"Slide {index}\n-------\n\n"
            f".. literalinclude:: {name}.py\n"
            "   :language: python\n"
            "   :lineno-match:\n"
            f"   :lines: {first}-{last}\n"
            f"   :class: slide-sample-{index}\n\n"
        )
    (source / "index.rst").write_text("".join(examples))
    work = []
    original_lex = PythonLexer.get_tokens

    def measure(lexer, text, *args, **kwargs):
        work.append({"lines": len(text.splitlines()), "whole": text in SOURCES.values()})
        return original_lex(lexer, text, *args, **kwargs)

    PythonLexer.get_tokens = measure
    site = root / "site"
    try:
        if build_sphinx(["-b","html","-q","-W",str(source),str(site)]):
            raise RuntimeError("Workshop failed to build")
    finally:
        PythonLexer.get_tokens = original_lex
    return site, work


class Quiet(SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def main():
    with TemporaryDirectory(prefix="literal-context-") as folder:
        site, work = prepare(Path(folder))
        handler = partial(Quiet, directory=site)
        with ThreadingHTTPServer(("127.0.0.1",0), handler) as server:
            print(json.dumps({"origin":f"http://127.0.0.1:{server.server_port}",
                              "work":work,"picks":PICKS}), flush=True)
            server.serve_forever()


if __name__ == "__main__":
    main()
