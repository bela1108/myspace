"""Native Django ASGI and WSGI streaming over a legacy iterator."""
import argparse
import json
import socket
import threading
import time
from wsgiref.simple_server import make_server

COUNT = 80


def serve(port=0, wsgi=False, adapt=None):
    from django.conf import settings
    settings.configure(SECRET_KEY="stream-lab", ALLOWED_HOSTS=["127.0.0.1"], ROOT_URLCONF=__name__)
    import django
    django.setup()
    from django.http import HttpResponse, JsonResponse, StreamingHttpResponse
    from django.urls import path

    audit = {}

    def source(log):
        try:
            log["threads"].append(threading.get_ident())
            log["first"] = time.time_ns() // 1_000_000
            yield (
                '<!doctype html><meta charset="utf-8"><title>Inspection page</title><link rel="icon" href="data:,">'
                '<main><p id="first">Initial inspection ready</p>'
                '<script>requestAnimationFrame(()=>{window.firstDraw=Date.now()})</script>'
                '<!--' + ' ' * 4096 + '--><ol>'
            ).encode()
            time.sleep(0.38)
            log["released"] = time.time_ns() // 1_000_000
            for row in range(COUNT):
                log["threads"].append(threading.get_ident())
                log["rows"] += 1
                yield f'<li data-id="{row}">Reader {row:03d}</li>\n'.encode()
                time.sleep(0.012)
            yield b'</ol><p id="finished">Inspection complete</p></main>'
        finally:
            log["closed"] += 1
            log["close_thread"] = threading.get_ident()

    def report(request, case):
        log = {"rows": 0, "closed": 0, "threads": [], "released": None}
        audit[case] = log
        iterator = source(log)
        return StreamingHttpResponse(adapt(iterator) if adapt else iterator,
                                     content_type="text/html; charset=utf-8")

    global urlpatterns
    urlpatterns = [
        path("report/<slug:case>", report),
        path("idle", lambda request: HttpResponse("Waiting")),
        path("audit", lambda request: JsonResponse(audit)),
    ]

    if wsgi:
        from django.core.wsgi import get_wsgi_application
        with make_server("127.0.0.1", port, get_wsgi_application()) as server:
            print(json.dumps({"url": f"http://127.0.0.1:{server.server_port}"}), flush=True)
            server.serve_forever()
    else:
        import uvicorn
        from django.core.asgi import get_asgi_application
        listener = socket.socket()
        listener.bind(("127.0.0.1", port))
        config = uvicorn.Config(get_asgi_application(), log_level="error", lifespan="off")
        print(json.dumps({"url": f"http://127.0.0.1:{listener.getsockname()[1]}"}), flush=True)
        uvicorn.Server(config).run(sockets=[listener])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--wsgi", action="store_true")
    options = parser.parse_args()
    serve(wsgi=options.wsgi)
