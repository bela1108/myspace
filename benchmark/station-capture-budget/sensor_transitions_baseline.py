"""Compare rendered transition surfaces for two partial report updates."""
import json
from pathlib import Path
from socketserver import ThreadingMixIn
from wsgiref.simple_server import WSGIServer, make_server

import django
from django.conf import settings
from django.core.wsgi import get_wsgi_application
from django.http import FileResponse, HttpResponse
from django.template import Context, Template
from django.urls import path
import django_htmx

CHANGES = {"east": (2, 17), "west": (5, 22)}
STATIC = Path(django_htmx.__file__).parent / "static" / "django_htmx"
ENDPOINT = """{% load django_htmx %}<!doctype html><meta charset=utf-8>
<title>Sensor matrix</title><meta name="htmx-config" content="transitions:true, history:false">
<style>
html { view-transition-name:none }
::view-transition-group(*) {animation-duration:180ms}
#matrix {display:grid;grid-template-columns:repeat(6,1fr);gap:3px}
.tile {padding:8px;min-height:25px;background:#dcf2ff}
.tile[data-new] {background:#dde7d2}
</style>
{% htmx_script version=4 %}
<button id="update" hx-get="/reading/{{ role }}/" hx-target="#matrix">Refresh reading</button>
<input id="draft" value="Shift note">
<section id="matrix">{{ tiles|safe }}</section>
"""


def matrix(names, changed):
    cards = []
    for index in range(24):
        key = f"station-{index}"
        animation = f' style="view-transition-name:{key}"' if index in names else ""
        delta = ' data-new=""' if index in changed else ""
        value = index + 100 if index in changed else index
        cards.append(f'<article class="tile" id="{key}"{animation}{delta}>Reading {value}</article>')
    return "".join(cards)


def page(_req, role):
    context = {
        "role": role,
        "tiles": matrix(range(24), ()),
    }
    return HttpResponse(Template(ENDPOINT).render(Context(context)))


def reading(_req, role):
    changed = CHANGES[role]
    response = HttpResponse(matrix(range(24), changed))
    response.headers["Fixture-Changed"] = ",".join(f"station-{index}" for index in changed)
    return response


def script(_req):
    return FileResponse((STATIC / "htmx-4.min.js").open("rb"), content_type="text/javascript")


urlpatterns = [path("report/<str:role>/", page), path("reading/<str:role>/", reading),
               path("static/django_htmx/htmx-4.min.js", script)]


class ThreadedWSGI(ThreadingMixIn, WSGIServer):
    daemon_threads = True


if __name__ == "__main__":
    settings.configure(SECRET_KEY="local-fixture", ROOT_URLCONF=__name__, ALLOWED_HOSTS=["127.0.0.1"],
                       STATIC_URL="/static/", INSTALLED_APPS=["django_htmx"],
                       TEMPLATES=[{"BACKEND": "django.template.backends.django.DjangoTemplates",
                                   "APP_DIRS": True}])
    django.setup()
    with make_server("127.0.0.1", 0, get_wsgi_application(), server_class=ThreadedWSGI) as server:
        print(json.dumps({"origin": f"http://127.0.0.1:{server.server_port}"}), flush=True)
        server.serve_forever()
