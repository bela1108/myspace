"""Serve separately built shipped Webpack applications through Django."""
from pathlib import Path
from tempfile import TemporaryDirectory
from wsgiref.simple_server import make_server
import json
import subprocess


def run(root):
    subprocess.run(["node", str(Path(__file__).with_name("webpack-isolation-build.mjs")),
                    str(root)], check=True)
    import django
    from django.conf import settings

    published = root / "public"
    settings.configure(
        SECRET_KEY="field-board",
        ALLOWED_HOSTS=["127.0.0.1"],
        ROOT_URLCONF=__name__,
        INSTALLED_APPS=["django.contrib.staticfiles", "webpack_loader"],
        STATIC_URL="/static/",
        STATIC_ROOT=published,
        WEBPACK_LOADER={
            desk.upper(): {"CACHE": True, "STATS_FILE": str(root / (desk + ".json"))}
            for desk in ("north", "south")
        },
        TEMPLATES=[{"BACKEND": "django.template.backends.django.DjangoTemplates", "APP_DIRS": True}],
    )
    django.setup()
    from django.core.wsgi import get_wsgi_application
    from django.http import HttpResponse
    from django.template import engines
    from django.urls import path, re_path
    from django.views.static import serve

    def render(request):
        template = engines["django"].from_string(
            '{% load webpack_loader %}<!doctype html><title>Field board</title>'
            '<button id="north" data-index="14">North detail</button>'
            '<button id="south" data-index="27">South detail</button>'
            + '{% render_bundle "board" config="NORTH" %}'
            + '{% render_bundle "board" config="SOUTH" %}'
        )
        return HttpResponse(template.render({}, request))

    global urlpatterns
    urlpatterns = [
        path("", render),
        re_path(r"^static/(?P<path>.*)$", serve, {"document_root": published}),
    ]
    app = get_wsgi_application()
    with make_server("127.0.0.1", 0, app) as server:
        print(json.dumps({"origin": f"http://127.0.0.1:{server.server_port}"}), flush=True)
        server.serve_forever()


def main():
    with TemporaryDirectory(prefix="webpack-runtime-scopes-") as directory:
        run(Path(directory))


if __name__ == "__main__":
    main()
