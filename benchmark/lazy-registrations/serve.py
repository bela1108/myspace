"""Django Vite template entry point for the built registration fixture."""
import argparse
import json
from pathlib import Path
from wsgiref.simple_server import make_server


def run(release):
    from django.conf import settings
    import django

    manifest = release / ".vite" / "manifest.json"
    files = {item["file"] for item in json.loads(manifest.read_text(encoding="utf-8")).values()}
    settings.configure(
        SECRET_KEY="fixture-only",
        ROOT_URLCONF=__name__,
        ALLOWED_HOSTS=["127.0.0.1"],
        INSTALLED_APPS=["django.contrib.staticfiles", "django_vite"],
        STATIC_ROOT=release,
        STATIC_URL="/static/",
        DJANGO_VITE={"default": {"dev_mode": False, "manifest_path": manifest}},
        TEMPLATES=[{"BACKEND": "django.template.backends.django.DjangoTemplates", "APP_DIRS": True}],
    )
    django.setup()
    from django.core.wsgi import get_wsgi_application
    from django.http import Http404, HttpResponse
    from django.template import engines
    from django.urls import path

    def index(request):
        markup = engines["django"].from_string(
            '{% load django_vite %}{% vite_asset "index.html" %}'
        ).render({}, request)
        return HttpResponse(
            '<!doctype html><meta charset=utf-8><title>Catalogue fixtures</title>'
            '<p id="ready">Waiting</p><button id="details">Details</button>'
            '<button id="audit">Audit</button><div id="detail">Closed</div>' + markup,
        )

    def asset(request, file):
        if file not in files:
            raise Http404
        return HttpResponse((release / file).read_bytes(), content_type="text/javascript")

    global urlpatterns
    urlpatterns = [path("", index), path("static/<path:file>", asset)]
    with make_server("127.0.0.1", 0, get_wsgi_application()) as server:
        print(json.dumps({"origin": f"http://127.0.0.1:{server.server_port}"}), flush=True)
        server.serve_forever()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("published", type=Path)
    args = parser.parse_args()
    run(args.published.resolve())
