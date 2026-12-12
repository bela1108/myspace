"""Serve real compiled bootstrap text under Django's ordinary CSP middleware."""
import argparse
from base64 import b64encode
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from wsgiref.simple_server import make_server


PROFILES = {"gallery": "Gallery palette ready", "studio": "Studio palette ready"}
CHECK = 'document.querySelector("#annotation").textContent = "Unreleased example label";\n'


def digest(script):
    return "'sha256-" + b64encode(sha256(script.encode("utf-8")).digest()).decode("ascii") + "'"


def build(root, esbuild):
    root.mkdir(parents=True, exist_ok=True)
    sources = {
        **{key: f"const display: string = {json.dumps(text)};\n"
                'document.querySelector("#bootstrap")!.textContent = display;\n'
           for key, text in PROFILES.items()},
        "ui": (
            'const ready: boolean = document.querySelector("#bootstrap")?.textContent !== "Pending";\n'
            'document.querySelector("#app")!.textContent = ready ? "Board ready" : "Board waiting";\n'
        ),
    }
    for name, content in sources.items():
        source = root / f"{name}.ts"
        source.write_text(content, encoding="utf-8")
        subprocess.run([str(esbuild), str(source), "--target=es2020", f"--outfile={root / (name + '.js')}"],
                       capture_output=True, check=True)
    return {name: (root / f"{name}.js").read_bytes().decode("utf-8") for name in sources}


def startup(root, esbuild):
    scripts = build(root, esbuild)
    import django
    from django.conf import settings
    settings.configure(
        SECRET_KEY="local-fixture",
        ROOT_URLCONF=__name__,
        ALLOWED_HOSTS=["127.0.0.1"],
        MIDDLEWARE=["django.middleware.csp.ContentSecurityPolicyMiddleware"],
        SECURE_CSP={"default-src": ["'none'"], "script-src": ["'self'"]},
    )
    django.setup()
    from django.http import HttpResponse, Http404
    from django.urls import path
    from django.views.decorators.csp import csp_override
    from django.core.wsgi import get_wsgi_application

    def page(request, profile):
        if profile not in PROFILES:
            raise Http404
        body = scripts[profile]
        if profile == "studio":
            # The production theme applies its own line endings and
            # indentation to the emitted inline program.
            markup = "\r\n  " + body.replace("\n", "\r\n  ") + "\r\n"
        else:
            markup = body
        policy = {"default-src": ["'none'"], "script-src": ["'self'"]}
        policy["script-src"].append(digest(body))
        example = '<script data-example="approved">' + markup + '</script>'
        html = (
            '<!doctype html><meta charset=utf-8><title>Publication board</title>'
            '<p id="bootstrap">Pending</p><p id="app">Board waiting</p>'
            '<p id="annotation">Preview annotation unavailable</p>'
            '<script type="application/json" id="record">{"version":1}</script>'
            + example + '<script>' + CHECK + '</script>'
            '<script src="/built/ui.js" defer></script>'
        )
        return csp_override(policy)(lambda http_request: HttpResponse(html))(request)

    def asset(request, name):
        stem = name.removesuffix(".js")
        if stem not in scripts:
            raise Http404
        return HttpResponse(scripts[stem], content_type="text/javascript; charset=utf-8")

    global urlpatterns
    urlpatterns = [path("board/<slug:profile>/", page), path("built/<str:name>", asset)]
    with make_server("127.0.0.1", 0, get_wsgi_application()) as server:
        print(json.dumps({"origin": f"http://127.0.0.1:{server.server_port}"}), flush=True)
        server.serve_forever()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--esbuild", type=Path, default=Path("node_modules/.bin/esbuild"))
    options = parser.parse_args()
    startup(options.output.resolve(), options.esbuild.resolve(strict=True))
