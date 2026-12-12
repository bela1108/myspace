"""Compile real Sphinx HTML with a collapsed, line-numbered appendix."""
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import subprocess
import sys


def run(root):
    guide = root / "src"
    guide.mkdir()
    (guide / "conf.py").write_text("project = 'Optics Handbook'\nhtml_theme = 'alabaster'\n")
    (guide / "index.rst").write_text(
        "Optics Handbook\n===============\n\n"
        ".. toctree::\n\n   folded\n   expanded\n   plain\n"
    )
    intro = (
        "Working with field optics\n=========================\n\n"
        "Use the sample log to verify the reference unit.\n\n"
    )
    rows = [
        f"   frame_{step:03} = (probe.read({step:03}), refresh.label('stage-{step:03}'))"
        for step in range(420)
    ]
    code = ".. code-block:: python\n   :linenos:\n\n" + "\n".join(rows) + "\n\n"
    for name in ("folded", "expanded", "plain"):
        appendix = ""
        if name != "plain":
            opening = "<details open>" if name == "expanded" else "<details>"
            appendix = (
                f".. raw:: html\n\n   {opening}<summary>Calibration trace</summary><span id='trace-line'></span>\n\n"
                + code + ".. raw:: html\n\n   </details>\n\n"
            )
        (guide / f"{name}.rst").write_text(intro + appendix + "End of trace notes.\n")
    publish = root / "build"
    subprocess.run([sys.executable, "-m", "sphinx", "-b", "html", "-q", "-W", str(guide), str(publish)], check=True)
    http = partial(SimpleHTTPRequestHandler, directory=publish)
    with ThreadingHTTPServer(("127.0.0.1", 0), http) as server:
        print(json.dumps({"origin": f"http://127.0.0.1:{server.server_port}"}), flush=True)
        server.serve_forever()


if __name__ == "__main__":
    with TemporaryDirectory(prefix="sphinx-fold-") as folder:
        run(Path(folder))
