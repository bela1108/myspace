"""Serve a built Vite app and its assets on separate loopback origins."""
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from wsgiref.simple_server import make_server
import json
import runpy


class AssetOrigin(SimpleHTTPRequestHandler):
    origin = ""

    def end_headers(self):
        self.send_header("Access-Control-Allow-Origin", self.origin)
        self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def do_GET(self):
        if "?scope=private" in self.path and "fixture_cdn=approved" not in self.headers.get("Cookie", ""):
            self.send_error(403)
            return
        super().do_GET()


def configure(cdn, published):
    import django
    from django.conf import settings

    settings.configure(
        SECRET_KEY="loopback-only",
        ALLOWED_HOSTS=["127.0.0.1"],
        ROOT_URLCONF=__name__,
        INSTALLED_APPS=["django.contrib.staticfiles", "django_vite"],
        STATIC_URL=cdn + "/",
        STATIC_ROOT=published,
        DJANGO_VITE={"default": {"dev_mode": False, "manifest_path": published / "manifest.json"}},
        TEMPLATES=[{"BACKEND": "django.template.backends.django.DjangoTemplates", "APP_DIRS": True}],
    )
    django.setup()


def django_app():
    from django.core.wsgi import get_wsgi_application
    from django.http import HttpResponse
    from django.template import engines
    from django.urls import path

    templates = {
        "reference": '{% vite_asset "src/left.ts" crossorigin="use-credentials" %}',
        "both": '{% vite_preload_asset "src/left.ts" %}{% vite_asset "src/left.ts" crossorigin="use-credentials" %}',
        "anonymous": '{% vite_preload_asset "src/left.ts" %}{% vite_asset "src/left.ts" %}',
    }

    def render(request, mode):
        text = '{% load django_vite %}<!doctype html><title>Remote stylesheet</title>' + templates[mode]
        text += '<p id="primary" class="swatch">Primary</p>'
        html = engines["django"].from_string(text).render({}, request)
        if mode != "anonymous":
            # The fixture routes generated script URLs through a distinct CDN
            # namespace, retaining the original transport attributes.
            import re
            html = re.sub(r'(https?://[^"\s]+\.js)(?=")', r'\1?scope=private', html)
        return HttpResponse(html)

    global urlpatterns
    urlpatterns = [path("preview/<str:mode>/", render)]
    return get_wsgi_application()


def run(root):
    fixture = runpy.run_path(str(Path(__file__).with_name("asset-fixture.py")))
    published, _ = fixture["build"](root)
    asset_app = partial(AssetOrigin, directory=published)
    with make_server("127.0.0.1", 0, lambda e, s: []) as service:
        origin = f"http://127.0.0.1:{service.server_port}"
        with ThreadingHTTPServer(("127.0.0.1", 0), asset_app) as cdn:
            cdn_url = f"http://127.0.0.1:{cdn.server_port}"
            AssetOrigin.origin = origin
            configure(cdn_url, published)
            service.set_app(django_app())
            Thread(target=cdn.serve_forever, daemon=True).start()
            print(json.dumps({"origin": origin, "cdn": cdn_url}), flush=True)
            try:
                service.serve_forever()
            finally:
                cdn.shutdown()


if __name__ == "__main__":
    with TemporaryDirectory(prefix="vite-cdn-release-") as folder:
        run(Path(folder))
