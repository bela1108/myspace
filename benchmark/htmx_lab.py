"""Local Django fixture for the built django-htmx 4 assets."""
import json
import os
import subprocess
import time
from pathlib import Path
from socketserver import ThreadingMixIn
from tempfile import TemporaryDirectory
from wsgiref.simple_server import WSGIServer, make_server

SOURCE = {
    "position.css": ":root{--phase-a:1}#sample{width:460px}.datum{min-height:30px}",
    "palette.css": "#sample{color:rgb(37,48,193)}",
    "fonts.css": "#sample{font-family:monospace}#sample .reading{letter-spacing:3px}",
    "section.css": ":root{--phase-b:1}#sample{background:rgb(228,238,247);min-height:128px}",
    "ice.css": "#state{color:rgb(15,80,160);min-height:40px}",
    "ember.css": "#state{color:rgb(162,36,18);min-height:52px}",
    "leaf.css": "#state{color:rgb(20,120,75);min-height:60px}",
}
HEAD_NAMES = ["position.css", "palette.css", "fonts.css", "section.css"]
THEMES = {"ice": "ice.css", "ember": "ember.css", "leaf": "leaf.css"}
SCRIPT = {
    "calibration.js": 'window.__calibrated=Symbol("calibrated");window.__steps=(window.__steps||[]).concat("calibration");window.__stylePhases=["--phase-a","--phase-b"].map(p=>getComputedStyle(document.documentElement).getPropertyValue(p).trim());',
    "analyze.js": 'window.__steps=(window.__steps||[]).concat(window.__calibrated?"analyze":"analyze-before-calibration");',
}


class ThreadedServer(ThreadingMixIn, WSGIServer):
    daemon_threads = True


def build_static(root):
    for name, content in SOURCE.items():
        (root / name).write_text(content, encoding="utf-8")
    config = {"build": {"manifest": "manifest.json", "outDir": "published",
                       "rollupOptions": {"input": list(SOURCE)}}}
    (root / "vite.config.mjs").write_text("export default " + json.dumps(config), encoding="utf-8")
    subprocess.run(["node", os.environ["DS_VITE_BIN"], "build", "--logLevel", "error"],
                   cwd=root, check=True, stdout=subprocess.DEVNULL)
    output = root / "published"
    manifest = json.loads((output / "manifest.json").read_text())
    paths = {key: "/built/" + value["file"] for key, value in manifest.items() if key in SOURCE}
    return output, paths


def main(root):
    import django
    import django_htmx
    from django.conf import settings

    htmx_root = Path(django_htmx.__file__).parent / "static/django_htmx"
    built, urls = build_static(root)
    css_names = {url.removeprefix("/built/"): name for name, url in urls.items()}
    settings.configure(
        SECRET_KEY="local-fixture-only",
        ALLOWED_HOSTS=["127.0.0.1"],
        ROOT_URLCONF=__name__,
        INSTALLED_APPS=[],
        MIDDLEWARE=["django_htmx.middleware.HtmxMiddleware"],
    )
    django.setup()
    from django.core.wsgi import get_wsgi_application
    from django.http import Http404, HttpResponse, JsonResponse
    from django.urls import path, re_path

    traces = []

    def asset(src, content_type, delay=0, cache="no-store"):
        if delay:
            time.sleep(delay)
        out = HttpResponse(src, content_type=content_type)
        out["Cache-Control"] = cache
        return out

    def bundle(request, filename):
        if filename not in css_names:
            raise Http404
        delay = 0.20 if css_names[filename] in HEAD_NAMES else 0
        return asset((built / filename).read_bytes(), "text/css", delay, "public, max-age=3600")

    def vendor(request, filename):
        if filename not in {"htmx-4.min.js", "ext/hx-head-4.min.js"}:
            raise Http404
        return asset((htmx_root / filename).read_bytes(), "text/javascript", cache="public,max-age=3600")

    def controlled_script(request, filename):
        if filename not in SCRIPT:
            raise Http404
        return asset(SCRIPT[filename], "text/javascript", 0.20 if filename == "calibration.js" else 0.02)

    def styles(names):
        return "".join(f'<link rel="stylesheet" href="{urls[name]}">' for name in names)

    def page(title, body, extension=False, head=""):
        vendor_script = '<script src="/vendor/htmx-4.min.js"></script>'
        if extension:
            vendor_script += '<script src="/vendor/ext/hx-head-4.min.js"></script>'
        return ("<!doctype html><html><head><meta charset=utf-8>"
                f"<title>{title}</title>{vendor_script}{head}</head>"
                f"<body>{body}</body></html>")

    def mark(request, body):
        traces.append(dict(path=request.get_full_path(), hx=bool(request.htmx),
                           request_type=request.htmx.request_type,
                           restore=request.htmx.history_restore_request,
                           bytes=len(body.encode("utf-8"))))
        return asset(body, "text/html")

    def head_case(request, mode, staff):
        if mode not in {"baseline", "interleaved"} or staff not in {"landing", "report"}:
            raise Http404
        if staff == "landing":
            landing = (f'<main hx-boost:inherited="true"><h1>Measurement intake</h1>'
                       f'<a id="go" href="/head/{mode}/report">Calibrated report</a></main>')
            return mark(request, page("Intake", landing, True))
        body = '<main id="sample"><h1>Calibrated report</h1><p class="reading">Spectrometer series P27</p></main>'
        calibration = '<script src="/scripts/calibration.js"></script>'
        analysis = '<script src="/scripts/analyze.js"></script>'
        if mode == "interleaved":
            extras = styles(HEAD_NAMES[:2]) + calibration + styles(HEAD_NAMES[2:]) + analysis
        else:
            extras = styles(HEAD_NAMES) + calibration + analysis
        return mark(request, page("Report P27", body, True, extras))

    def fragment(theme):
        links = "".join(
            f'<a id="go-{item}" href="/history/baseline/{item}" hx-get="/history/baseline/{item}" '
            f'hx-target="#report" hx-swap="outerHTML" hx-push-url="true">{item}</a> '
            for item in THEMES if item != theme
        )
        return (f'<article id="report"><link rel="stylesheet" href="{urls[THEMES[theme]]}">'
                f'<h2 id="state" data-theme="{theme}">Reading palette {theme}</h2>{links}</article>')

    def history_case(request, theme):
        if theme not in THEMES:
            raise Http404
        current = fragment(theme)
        if request.htmx:
            return mark(request, current)
        shell = ('<header id="shell">Calibration notebook</header>'
                 '<aside id="environment">' + ''.join(
                     f'<div>Reference calibration {i:03d} / procedure {i*i:05d}</div>'
                     for i in range(192)
                 ) + '</aside>')
        full = page("Notebook " + theme, shell + f'<main id="history-root" hx-history-elt>{current}</main>')
        return mark(request, full)

    def trace(request):
        return JsonResponse({"requests": traces})

    global urlpatterns
    urlpatterns = [
        path("head/<str:mode>/<str:staff>", head_case),
        path("history/baseline/<str:theme>", history_case),
        path("trace", trace),
        re_path(r"^vendor/(?P<filename>.+)$", vendor),
        re_path(r"^built/(?P<filename>.+)$", bundle),
        re_path(r"^scripts/(?P<filename>.+)$", controlled_script),
    ]
    with make_server("127.0.0.1", 0, get_wsgi_application(), server_class=ThreadedServer) as server:
        print(json.dumps({"origin": f"http://127.0.0.1:{server.server_port}", "urls": urls,
                          "django": django.get_version()}), flush=True)
        server.serve_forever()


if __name__ == "__main__":
    with TemporaryDirectory(prefix="htmx-browser-lab-") as directory:
        main(Path(directory))
