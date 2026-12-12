"""Run the real Django Debug Toolbar against a local instrumented view."""
import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from wsgiref.simple_server import make_server


def run(root, mode):
    import django
    from django.conf import settings

    settings.configure(
        SECRET_KEY="fixture-only",
        ALLOWED_HOSTS=["127.0.0.1"],
        DEBUG=True,
        ROOT_URLCONF=__name__,
        INSTALLED_APPS=["django.contrib.staticfiles", "debug_toolbar"],
        STATIC_ROOT=root / "static",
        STATIC_URL="/static/",
        DATABASES={"default": {"ENGINE": "django.db.backends.sqlite3", "NAME": root / "toolbar.sqlite"}},
        MIDDLEWARE=["debug_toolbar.middleware.DebugToolbarMiddleware"],
        DEBUG_TOOLBAR_CONFIG={
            "SHOW_TOOLBAR_CALLBACK": lambda request: True,
            "SHOW_COLLAPSED": True,
            "RENDER_PANELS": mode != "defer",
        },
        DEBUG_TOOLBAR_PANELS=[
            "debug_toolbar.panels.timer.TimerPanel",
            "debug_toolbar.panels.sql.SQLPanel",
            "debug_toolbar.panels.history.HistoryPanel",
        ],
        TEMPLATES=[{
            "BACKEND": "django.template.backends.django.DjangoTemplates",
            "APP_DIRS": True,
            "OPTIONS": {"context_processors": ["django.template.context_processors.request"]},
        }],
    )
    django.setup()

    from debug_toolbar.toolbar import debug_toolbar_urls
    from django.core.management import call_command
    from django.core.wsgi import get_wsgi_application
    from django.db import connection
    from django.http import HttpResponse
    from django.urls import path, re_path
    from django.views.static import serve

    def page(request, sample):
        with connection.cursor() as cursor:
            for index in range(8):
                cursor.execute("SELECT %s", [sample * 1000 + index])
                cursor.fetchone()
        return HttpResponse(
            f'<!doctype html><title>Measurement {sample}</title><body><p>Sample {sample}</p></body>'
        )

    global urlpatterns
    urlpatterns = [
        path("samples/<int:sample>/", page),
        re_path(r"^static/(?P<path>.*)$", serve, {"document_root": settings.STATIC_ROOT}),
        *debug_toolbar_urls(),
    ]
    call_command("collectstatic", interactive=False, verbosity=0)
    app = get_wsgi_application()
    with make_server("127.0.0.1", 0, app) as server:
        print(json.dumps({"origin": f"http://127.0.0.1:{server.server_port}"}), flush=True)
        server.serve_forever()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["eager", "defer"])
    args = parser.parse_args()
    with TemporaryDirectory(prefix="toolbar-browser-") as directory:
        run(Path(directory), args.mode)
