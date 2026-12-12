"""Build a public lookup page from two relative ES module sources."""
import argparse
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path

from webassets import Bundle, Environment

ROLES = {"coast": ["Tide ready", "Harbour ready"],
         "orchard": ["Apple ready", "Pear ready"]}
MODULE = """{
  const panel = document.querySelector("#ROLE");
  panel.dataset.module = import.meta.url;
  const button = panel.querySelector("button");
  button.addEventListener("click", async () => {
    const slot = Number(panel.dataset.slot);
    const destination = import.meta.resolve("./" + ["stock", "archive"][slot] + ".json?sheet=" + slot);
    const response = await fetch(destination);
    panel.querySelector("output").textContent = response.ok ? (await response.json()).label : "Unavailable";
  });
  panel.querySelector("small").textContent = "Reference: import.meta.url";
}
"""


def write(root, location, content):
    file = root / location
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(content, encoding="utf-8")


def publish(root, reverse):
    names = list(ROLES)
    if reverse:
        names.reverse()
    for role in names:
        source = MODULE.replace("ROLE", role)
        write(root, f"{role}/panel.js", source)
        for stem, label in zip(["stock","archive"], ROLES[role]):
            write(root, f"{role}/{stem}.json", json.dumps({"label": label}))
    sources = [role + "/panel.js" for role in names]
    env = Environment(directory=str(root), url="/")
    env.cache = False
    env.manifest = False
    env.register("panel", Bundle(*sources, output="release/panels.js"))
    env["panel"].build(force=True)
    page = '<!doctype html><meta charset=utf-8><title>Outdoor records</title>'
    page += "".join(f'<section id="{role}" data-slot="0"><button>{role}</button><output></output><small></small></section>'
                    for role in ROLES)
    page += '<script type="module" src="/release/panels.js"></script>'
    write(root, "index.html", page)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--reverse", action="store_true")
    args = parser.parse_args()
    publish(args.output, args.reverse)
    handler = partial(SimpleHTTPRequestHandler, directory=args.output)
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        print(json.dumps({"origin": f"http://127.0.0.1:{server.server_port}"}), flush=True)
        server.serve_forever()
