"""Django JSON script boot configuration for independently editable cards."""
import json
import os
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from wsgiref.simple_server import make_server

CARD_COUNT = 18

SETUP = """const instances = new Map();
const $ = (root, name) => root.querySelector('[data-field=' + name + ']');
function render(card, profile) {
  $(card, 'label').textContent = profile.label === null ? 'No label' : profile.label;
  $(card, 'limit').textContent = profile.limit;
  $(card, 'count').textContent = profile.rows.length;
  $(card, 'first').textContent = profile.rows[0]?.name || '';
}
window.bootStats = {ready:false, parses:0};
function parse(node) {
  window.bootStats.parses++;
  return JSON.parse(node.textContent);
}
const roots = Array.from(document.querySelectorAll('[data-card]'));
for (const root of roots) {
  const profile = parse(document.querySelector('#card-config-' + root.dataset.card));
  instances.set(root, profile);
  render(root, profile);
}
for (const root of roots) root.querySelector('button').addEventListener('click', () => {
  const profile = instances.get(root);
  profile.rows.shift();
  render(root, profile);
});
window.bootStats.ready = true;
"""


def source() -> list[dict]:
    devices = [
        {"name": f"Gauge {i:03d} · South & west", "calibration": f"0.{i:03d} Pa",
         "reading": i * 19 + 8, "caption": "Renew reference values after the quarterly daylight review."}
        for i in range(94)
    ]
    result = []
    for number in range(CARD_COUNT):
        result.append({"key": number, "label": None if number == 2 else f"Rack {number+1}",
                       "rows": [] if number == 4 else devices,
                       "limit": 0 if number == 3 else 120})
    return result


def serve(root, publish=None, client=None):
    import django
    from django.conf import settings
    settings.configure(SECRET_KEY="local-calibration", ALLOWED_HOSTS=["127.0.0.1"], ROOT_URLCONF=__name__)
    django.setup()
    from django.core.wsgi import get_wsgi_application
    from django.http import HttpResponse, JsonResponse
    from django.template import Context, Engine
    from django.urls import path
    from django.utils.html import json_script
    from django.utils.safestring import mark_safe

    (root / "boot.js").write_text(client or SETUP)
    config = {"build": {"manifest": "manifest.json", "outDir": "published",
                        "rollupOptions": {"input": "boot.js"}}}
    (root / "vite.config.mjs").write_text("export default " + json.dumps(config))
    subprocess.run(["node", os.environ["DS_VITE_BIN"], "build", "--logLevel", "error"],
                   cwd=root, check=True, stdout=subprocess.DEVNULL)
    out = root / "published"
    entry = json.loads((out / "manifest.json").read_text())["boot.js"]["file"]
    view = Engine().from_string("""<!doctype html><meta charset="utf-8"><title>Calibration statements</title>
<link rel="icon" href="data:,"><h1>Calibration statements</h1>{{ data }}
{% for item in profiles %}<section data-card="{{ item.key }}">
<h2 data-field="label"></h2><span data-field="limit"></span>
<span data-field="count"></span><span data-field="first"></span>
<button type="button">Hide first display row</button></section>{% endfor %}
<script type="module" src="/published/{{ script }}"></script>""")
    profiles = source()
    if publish is None:
        scripts = [json_script(config, f"card-config-{number}") for number, config in enumerate(profiles)]
    else:
        scripts = publish(json_script, profiles)
    rendered = view.render(Context({"data": mark_safe("\n".join(scripts)), "profiles": profiles,
                                   "script": entry})).encode()

    global urlpatterns
    urlpatterns = [
        path("", lambda request: HttpResponse(rendered)),
        path("published/" + entry, lambda request: HttpResponse((out / entry).read_bytes(), content_type="text/javascript")),
        path("audit", lambda request: JsonResponse({"document": len(rendered), "module": (out / entry).stat().st_size})),
    ]
    with make_server("127.0.0.1", 0, get_wsgi_application()) as server:
        print(json.dumps({"url": f"http://127.0.0.1:{server.server_port}"}), flush=True)
        server.serve_forever()


if __name__ == "__main__":
    with TemporaryDirectory() as work:
        serve(Path(work))
