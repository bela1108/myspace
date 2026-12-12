"""Split the real Webassets JST registry while retaining a genuine client lookup."""
import argparse
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path

from webassets import Bundle, Environment


GROUPS = ("charts", "reports")
LIVE = """\
const registry = window.JST;
document.querySelector("#title").textContent = registry.welcome;
for (const kind of ["charts", "reports"]) {
  document.querySelector("#" + kind).addEventListener("click", async () => {
    await import("./built/" + kind + ".js");
    const key = kind + "/legend";
    const text = registry[key];
    const view = document.querySelector("#view");
    view.textContent = text ? text.split("\\n")[0] : "Template unavailable";
    view.dataset.steps = String(Number(view.dataset.steps ?? 0) + 1);
  });
}
"""


def render(root):
    folder = root / "templates"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "welcome.jst").write_text("Welcome catalogue", encoding="utf-8")
    for role in GROUPS:
        path = folder / role
        path.mkdir(exist_ok=True)
        name = role.title() + " legend"
        details = "\n".join(f"{name} sample {index:04d} contains approved descriptive text." for index in range(256))
        (path / "legend.jst").write_text(name + "\n" + details, encoding="utf-8")

    env = Environment(str(root), "/")
    env.cache = False
    env.manifest = False
    env.config["JST_COMPILER"] = False
    env.register("welcome", Bundle("templates/welcome.jst", filters="jst", output="built/welcome.js"))
    for role in GROUPS:
        env.register(role, Bundle(f"templates/{role}/legend.jst", filters="jst", output=f"built/{role}.js"))
        env[role].build(force=True)
    env["welcome"].build(force=True)
    (root / "panel.js").write_text(LIVE, encoding="utf-8")
    html = (
        '<!doctype html><meta charset=utf-8><title>Template panels</title>'
        '<h1 id="title">Waiting</h1><button id="charts">Chart</button>'
        '<button id="reports">Report</button><p id="view">Closed</p>'
        '<script src="built/welcome.js"></script><script type="module" src="panel.js"></script>'
    )
    (root / "index.html").write_text(html, encoding="utf-8")
    return {"site": str(root), "startup_template_bytes": (root / "built" / "welcome.js").stat().st_size}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--serve", action="store_true")
    args = parser.parse_args()
    result = render(args.output.resolve())
    if args.serve:
        with ThreadingHTTPServer(("127.0.0.1", 0), partial(SimpleHTTPRequestHandler, directory=result["site"])) as server:
            result["origin"] = f"http://127.0.0.1:{server.server_port}"
            print(json.dumps(result), flush=True)
            server.serve_forever()
    else:
        print(json.dumps(result, indent=2))
