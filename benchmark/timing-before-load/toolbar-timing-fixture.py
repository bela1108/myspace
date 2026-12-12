"""Run the real Django Debug Toolbar against a local instrumented view."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from wsgiref.simple_server import WSGIServer, make_server
from socketserver import ThreadingMixIn
from threading import Event


def run(root):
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
            "RENDER_PANELS": True,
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

    gate = Event()

    def page(request, sample):
        with connection.cursor() as cursor:
            for index in range(8):
                cursor.execute("SELECT %s", [sample * 1000 + index])
                cursor.fetchone()
        return HttpResponse(
            f'<!doctype html><title>Measurement {sample}</title><body><p>Sample {sample}</p><img src="/hold/" width="1" height="1"></body>'
        )

    def hold(request):
        gate.wait(12)
        return HttpResponse('<svg xmlns="http://www.w3.org/2000/svg" width="1" height="1"/>',
                            content_type="image/svg+xml")

    def unlock(request):
        gate.set()
        return HttpResponse("released")

    class Server(ThreadingMixIn, WSGIServer):
        daemon_threads = True

    global urlpatterns
    urlpatterns = [
        path("samples/<int:sample>/", page),
        path("hold/", hold),
        path("unlock/", unlock),
        re_path(r"^static/(?P<path>.*)$", serve, {"document_root": settings.STATIC_ROOT}),
        *debug_toolbar_urls(),
    ]
    call_command("collectstatic", interactive=False, verbosity=0)
    app = get_wsgi_application()
    with make_server("127.0.0.1", 0, app, server_class=Server) as server:
        print(json.dumps({"origin": f"http://127.0.0.1:{server.server_port}"}), flush=True)
        server.serve_forever()


if __name__ == "__main__":
    with TemporaryDirectory(prefix="toolbar-browser-") as directory:
        run(Path(directory))
