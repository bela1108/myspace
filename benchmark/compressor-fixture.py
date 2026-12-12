"""Build production assets and render them through django-compressor."""
from pathlib import Path
import json
import runpy
from tempfile import TemporaryDirectory
from wsgiref.simple_server import make_server


def release(root):
    fixture = runpy.run_path(str(Path(__file__).with_name("asset-fixture.py")))
    published, manifest = fixture["build"](root)
    (published / "legacy-one.js").write_text(
        "document.getElementById('secondary').dataset.active='legacy';"
    )
    (published / "legacy-two.js").write_text(
        "document.getElementById('primary').dataset.active='legacy';"
    )
    (published / "review-screen.css").write_text("#primary{color:#2a5aa6}#print-only{display:none}")
    (published / "review-print.css").write_text(
        "#primary{color:black}#print-only{display:block}"
        + "".join(f'.print-{i:03}{{--local-signature:"row-{i:03}-copy";}}' for i in range(420))
    )
    (published / "review-wide.css").write_text("#primary{font-weight:700}")
    build_scripts = [
        f'<script type="module" src="/static/{manifest[name]["file"]}"></script>'
        for name in ("src/left.ts", "src/right.ts")
    ]
    classics = [
        f'<script nomodule defer src="/static/{name}"></script>'
        for name in ("legacy-one.js", "legacy-two.js")
    ]
    screen = '<link rel="stylesheet" href="/static/review-screen.css">'
    printable = '<link rel="stylesheet" media="print" href="/static/review-print.css">'
    wide = '<link rel="stylesheet" media="(min-width: 800px)" href="/static/review-wide.css">'
    variants = {
        "reference": "".join(build_scripts + classics),
        "module": "{% compress js %}" + "".join(build_scripts) + "{% endcompress %}",
        "mixed": "{% compress js %}" + "".join(build_scripts + classics) + "{% endcompress %}",
        "mixed-joint": "{% compress js %}" + "".join(build_scripts + classics) + "{% endcompress %}",
        "single": "{% compress js %}" + build_scripts[0] + classics[1] + "{% endcompress %}",
        "print-triple": "{% compress css %}" + screen + printable + wide + "{% endcompress %}",
        "print-cut": "{% compress css %}" + screen + wide + "{% endcompress %}",
        "print-raw": screen + printable + wide,
    }
    return published, variants


def run(root):
    import django
    from django.conf import settings

    published, variants = release(root)
    settings.configure(
        SECRET_KEY="fixture-only",
        ALLOWED_HOSTS=["127.0.0.1"],
        ROOT_URLCONF=__name__,
        INSTALLED_APPS=["django.contrib.staticfiles", "compressor"],
        STATIC_ROOT=published,
        STATIC_URL="/static/",
        STATICFILES_FINDERS=[
            "django.contrib.staticfiles.finders.FileSystemFinder",
            "django.contrib.staticfiles.finders.AppDirectoriesFinder",
            "compressor.finders.CompressorFinder",
        ],
        COMPRESS_ENABLED=True,
        COMPRESS_ROOT=published,
        COMPRESS_URL="/static/",
        TEMPLATES=[{
            "BACKEND": "django.template.backends.django.DjangoTemplates",
            "APP_DIRS": True,
        }],
    )
    django.setup()

    from django.core.wsgi import get_wsgi_application
    from django.http import HttpResponse
    from django.template import engines
    from django.urls import path, re_path
    from django.views.static import serve

    engine = engines["django"]
    shell = (
        '{% load compress %}<!doctype html><title>Signal review</title>'
        '<p id="primary">Primary</p><p id="secondary">Secondary</p>'
        '<p id="print-only">Certified specimen export</p>'
    )
    pages = {key: engine.from_string(shell + fragment).render({}) for key, fragment in variants.items()}

    def page(request, variant):
        return HttpResponse(pages[variant])

    global urlpatterns
    urlpatterns = [
        path("preview/<str:variant>/", page),
        re_path(r"^static/(?P<path>.*)$", serve, {"document_root": published}),
    ]
    with make_server("127.0.0.1", 0, get_wsgi_application()) as server:
        print(json.dumps({"origin": f"http://127.0.0.1:{server.server_port}"}), flush=True)
        server.serve_forever()


if __name__ == "__main__":
    with TemporaryDirectory(prefix="compressor-browser-") as directory:
        run(Path(directory))
