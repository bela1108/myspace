"""Build a Sphinx theme with separate Pygments light and dark palettes."""
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import subprocess
import sys


def run(root):
    src = root / "src"
    theme = src / "themes" / "palettes"
    theme.mkdir(parents=True)
    (theme / "theme.toml").write_text(
        '[theme]\ninherit = "alabaster"\npygments_style = {default = "friendly", dark = "monokai"}\n'
    )
    (src / "conf.py").write_text(
        "project = 'Instrument Handbook'\nhtml_theme = 'palettes'\nhtml_theme_path=['themes']\n"
    )
    (src / "index.rst").write_text(
        "Instrument Handbook\n===================\n\n"
        ".. toctree::\n\n   snippet\n\n"
        "The receiver log records calibration attempts.\n"
    )
    (src / "snippet.rst").write_text(
        "Calibration reader\n==================\n\n"
        ".. code-block:: python\n\n"
        "   def calibrate(receiver):\n"
        "       for setting in receiver.settings:\n"
        "           print(receiver.probe(setting))\n"
    )
    output = root / "published"
    subprocess.run([sys.executable, "-m", "sphinx", "-b", "html", "-q", "-W", str(src), str(output)], check=True)
    with ThreadingHTTPServer(("127.0.0.1", 0), partial(SimpleHTTPRequestHandler, directory=output)) as server:
        print(json.dumps({"origin": f"http://127.0.0.1:{server.server_port}"}), flush=True)
        server.serve_forever()


if __name__ == "__main__":
    with TemporaryDirectory(prefix="sphinx-theme-browser-") as directory:
        run(Path(directory))
