"""Serve the ordinary Django Debug Toolbar History panel under a fixed memory limit."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from wsgiref.simple_server import make_server

def run(root):
    import django
    from django.conf import settings

    settings.configure(
        SECRET_KEY="toolbar-fixture",
        ALLOWED_HOSTS=["127.0.0.1"],
        DEBUG=True,
        ROOT_URLCONF=__name__,
        INSTALLED_APPS=["django.contrib.staticfiles", "debug_toolbar"],
        STATIC_ROOT=root / "static",
        STATIC_URL="/static/",
        MIDDLEWARE=["debug_toolbar.middleware.DebugToolbarMiddleware"],
        DEBUG_TOOLBAR_CONFIG={
            "SHOW_TOOLBAR_CALLBACK": lambda request: request.path.startswith(("/run/", "/__debug__/")),
            "SHOW_COLLAPSED": False,
            "RENDER_PANELS": False,
            "RESULTS_CACHE_SIZE": 28,
        },
        DEBUG_TOOLBAR_PANELS=["debug_toolbar.panels.history.HistoryPanel", "debug_toolbar.panels.timer.TimerPanel"],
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
    from django.http import HttpResponse
    from django.urls import path, re_path
    from django.views.static import serve

    def observe(request, number):
        return HttpResponse(f"<!doctype html><title>Run {number}</title><body>Run {number}</body>")

    global urlpatterns
    urlpatterns = [
        path("run/<int:number>/", observe),
        re_path(r"^static/(?P<path>.*)$", serve, {"document_root": settings.STATIC_ROOT}),
        *debug_toolbar_urls(),
    ]

    call_command("collectstatic", interactive=False, verbosity=0)
    app = get_wsgi_application()
    with make_server("127.0.0.1", 0, app) as server:
        print(json.dumps({"origin": f"http://127.0.0.1:{server.server_port}"}), flush=True)
        server.serve_forever()


def main():
    with TemporaryDirectory(prefix="toolbar-rolling-history-") as directory:
        run(Path(directory))


if __name__ == "__main__":
    main()
