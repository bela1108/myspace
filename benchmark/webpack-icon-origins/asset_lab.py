"""Real webpack asset/resource URLs used by Django and the browser entry."""
import json
import os
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from wsgiref.simple_server import make_server

PAGE = """<!doctype html><meta charset="utf-8"><title>Pocket dials</title><link rel="icon" href="data:,">
{% load webpack_loader %}
<h1>Pocket dials</h1>
<img id="template-edge" src="{% webpack_asset 'edge/dial.svg' %}" alt="Edge dial">
<img id="template-local" src="{% webpack_asset 'local/dial.svg' %}" alt="Local dial">
<img id="template-shared" src="{% webpack_asset 'shared/dial.svg' %}" alt="Shared dial">
{% render_bundle "panel" "js" %}"""


def run(work, replacement=None):
    import django
    from django.conf import settings

    subprocess.run(["node", str(Path(__file__).with_name("build.mjs")), str(work)], check=True)
    manifest = work / "webpack-stats.json"
    source = json.loads(manifest.read_text())
    settings.configure(
        SECRET_KEY="local-dials",
        ALLOWED_HOSTS=["127.0.0.1"],
        ROOT_URLCONF=__name__,
        INSTALLED_APPS=["django.contrib.staticfiles", "webpack_loader"],
        STATIC_URL="/station/",
        WEBPACK_LOADER={"DEFAULT": {"STATS_FILE": str(manifest), "BUNDLE_DIR_NAME": "cal/"}},
        TEMPLATES=[{"BACKEND": "django.template.backends.django.DjangoTemplates",
                    "APP_DIRS": True}],
    )
    django.setup()
    from django.core.wsgi import get_wsgi_application
    from django.http import Http404, HttpResponse, JsonResponse
    from django.template import engines
    from django.urls import path
    from webpack_loader import utils
    if replacement:
        utils.get_asset = lambda name, config="DEFAULT": replacement(utils, name, config)

    def page(request):
        return HttpResponse(engines["django"].from_string(PAGE).render({"request": request}))

    placements = {}
    for name, asset in source["assets"].items():
        recorded = asset.get("publicPath")
        if recorded == "auto":
            url = "/station/cal/" + name
        elif recorded:
            url = recorded
        else:
            url = source["publicPath"] + name
        placements[url] = Path(asset["path"])

    def asset(request, key):
        file = placements.get(request.path)
        if file is None:
            raise Http404
        mime = "image/svg+xml" if file.suffix == ".svg" else "text/javascript"
        response = HttpResponse(file.read_bytes(), content_type=mime)
        response["Cache-Control"] = "public, max-age=3600"
        return response

    global urlpatterns
    urlpatterns = [
        path("", page),
        path("audit", lambda request: JsonResponse({"placements": list(placements), "assets": source["assets"]})),
        path("delivery/edge/<path:key>", asset),
        path("station/cal/<path:key>", asset),
        path("releases/cohort/<path:key>", asset),
    ]
    with make_server("127.0.0.1", 0, get_wsgi_application()) as server:
        print(json.dumps({"url": f"http://127.0.0.1:{server.server_port}"}), flush=True)
        server.serve_forever()


if __name__ == "__main__":
    with TemporaryDirectory() as work:
        run(Path(work))
