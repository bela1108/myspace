"""Render real Django Vite asset tags and observe same-origin release bytes."""
import argparse
from base64 import b64encode
from collections import defaultdict
from hashlib import sha384
import json
from mimetypes import guess_type
from pathlib import Path
from socketserver import ThreadingMixIn
from time import sleep
from wsgiref.simple_server import WSGIServer, make_server


class ThreadedServer(ThreadingMixIn, WSGIServer):
    daemon_threads = True


def serve(root):
    site = root / "site"
    manifest_path = site / ".vite" / "manifest.json"
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    groups = {"main": data["index.html"]["file"], "shared": data[data["index.html"]["imports"][0]]["file"],
              "style": data["index.html"]["css"][0]}
    digests = {"static/" + name: "sha384-" + b64encode(sha384((site / name).read_bytes()).digest()).decode("ascii")
               for name in groups.values()}
    events = defaultdict(list)
    import django
    from django.conf import settings
    settings.configure(
        SECRET_KEY="local-fixture",
        ALLOWED_HOSTS=["127.0.0.1"],
        ROOT_URLCONF=__name__,
        INSTALLED_APPS=["django.contrib.staticfiles", "django_vite"],
        STATIC_URL="/static/",
        STATIC_ROOT=site,
        DJANGO_VITE={"default": {"dev_mode": False, "manifest_path": manifest_path}},
        TEMPLATES=[{"BACKEND": "django.template.backends.django.DjangoTemplates", "APP_DIRS": True}],
    )
    django.setup()

    from django.core.wsgi import get_wsgi_application
    from django.http import Http404, HttpResponse, JsonResponse, StreamingHttpResponse
    from django.template import engines
    from django.urls import path

    def page(request, revision):
        if revision not in {"nominal", "drift"}:
            raise Http404
        template = engines["django"].from_string(
            '{% load django_vite %}{% vite_asset "index.html" integrity=entry_digest %}'
        )
        markup = template.render({"entry_digest": digests["static/" + groups["main"]]}, request)
        markup = markup.replace('"/static/', f'"/{revision}/')
        events[revision].clear()
        return HttpResponse('<!doctype html><meta charset=utf-8><title>Sample chart</title><p id="state">Waiting</p>' + markup)

    def asset(request, revision, name):
        if revision not in {"nominal", "drift"} or name not in groups.values():
            raise Http404
        body = (site / name).read_bytes()
        if name == groups["style"] and revision == "drift":
            body = body.replace(b"rgb(19,101,149)", b"rgb(29,131,107)").replace(b"#136595", b"#1d836b")
        media = guess_type(name)[0]
        if name == groups["main"]:
            events[revision].append("main_started")
            def chunks():
                yield body[:1]
                sleep(0.28)
                events[revision].append("main_body_ready")
                yield body[1:]
            response = StreamingHttpResponse(chunks(), content_type=media)
            response["Content-Length"] = str(len(body))
            return response
        if name == groups["shared"]:
            events[revision].append("shared_requested")
        return HttpResponse(body, content_type=media)

    global urlpatterns
    urlpatterns = [path("board/<slug:revision>/", page),
                   path("observed/<slug:revision>/", lambda request, revision: JsonResponse(events[revision], safe=False)),
                   path("<slug:revision>/<path:name>", asset)]
    with make_server("127.0.0.1", 0, get_wsgi_application(), server_class=ThreadedServer) as server:
        print(json.dumps({"origin": f"http://127.0.0.1:{server.server_port}", "groups": groups}), flush=True)
        server.serve_forever()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, required=True)
    args = parser.parse_args()
    serve(args.root.resolve())
