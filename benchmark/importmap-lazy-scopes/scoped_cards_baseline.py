"""Render the Vite entry points for two synthetic dashboard widgets."""
import argparse
import json
from pathlib import Path
from wsgiref.simple_server import make_server


def serve(root):
    site = root / "site"
    manifest = site / ".vite" / "manifest.json"
    known = json.loads(manifest.read_text(encoding="utf-8"))
    import django
    from django.conf import settings

    settings.configure(
        SECRET_KEY="loopback-demo",
        ROOT_URLCONF=__name__,
        ALLOWED_HOSTS=["127.0.0.1"],
        STATIC_ROOT=site,
        STATIC_URL="/static/",
        INSTALLED_APPS=["django.contrib.staticfiles", "django_vite"],
        DJANGO_VITE={"default": {"dev_mode": False, "manifest_path": manifest}},
        TEMPLATES=[{"BACKEND": "django.template.backends.django.DjangoTemplates", "APP_DIRS": True}],
    )
    django.setup()
    from django.core.wsgi import get_wsgi_application
    from django.http import HttpResponse, Http404
    from django.template import engines
    from django.urls import path

    profiles = {"alpha": "/package/blue.js", "beta": "/package/copper.js"}

    def index(request):
        registry = {"imports": {"theme-data": profiles["beta"]}}
        markup = '<script type="importmap">' + json.dumps(registry) + '</script>'
        template = engines["django"].from_string(
            '{% load django_vite %}{% vite_asset "alpha.ts" %}{% vite_asset "beta.ts" %}'
        )
        body = (
            '<!doctype html><meta charset=utf-8><title>Scope fixture</title>'
            '<div id="alpha">Waiting</div><div id="beta">Waiting</div>'
            '<button id="inspect">Inspect</button><div id="details">Closed</div>'
            + markup + template.render({}, request)
        )
        return HttpResponse(body)

    def package(request, color):
        packages = {"blue.js": "Blue", "copper.js": "Copper"}
        if color not in packages:
            raise Http404
        return HttpResponse(f'export const name={json.dumps(packages[color])};', content_type="text/javascript")

    def asset(request, file):
        valid = {entry["file"] for entry in known.values()}
        if file not in valid:
            raise Http404
        return HttpResponse((site / file).read_bytes(), content_type="text/javascript")

    global urlpatterns
    urlpatterns = [path("", index), path("package/<str:color>", package), path("static/<path:file>", asset)]
    with make_server("127.0.0.1", 0, get_wsgi_application()) as service:
        print(json.dumps({"origin": f"http://127.0.0.1:{service.server_port}"}), flush=True)
        service.serve_forever()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    args = parser.parse_args()
    serve(args.root.resolve())
