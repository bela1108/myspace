"""Create and serve a field release from a real Vite multi-entry worker build."""
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
from shutil import copy2
import subprocess
from tempfile import TemporaryDirectory


def prepare(root):
    build = root / "build"
    producer = Path(__file__).with_name("vite-worker-build.mjs")
    subprocess.run(["node", str(producer), str(build)], check=True)
    manifest = json.loads((build / ".vite/manifest.json").read_text())
    preview_key = next(key for key, item in manifest.items() if item.get("isEntry") and item.get("name") == "preview")
    preview = manifest[preview_key]["file"]
    publish = {preview}
    site = root / "site"
    public = site / "assets"
    public.mkdir(parents=True)
    files = {}
    for name in sorted(publish):
        path = build / name
        copy2(path, public / path.name)
        files[name] = path.stat().st_size

    from django.conf import settings
    import django

    settings.configure(
        SECRET_KEY="field-release-fixture",
        INSTALLED_APPS=["django.contrib.staticfiles", "django_vite"],
        STATIC_URL="/",
        MEDIA_URL="/media/",
        STATIC_ROOT=site,
        DJANGO_VITE={"default": {"dev_mode": False, "manifest_path": build / ".vite/manifest.json"}},
        TEMPLATES=[{"BACKEND": "django.template.backends.django.DjangoTemplates", "APP_DIRS": True}],
    )
    django.setup()
    from django.template import engines

    html = engines["django"].from_string(
        '{% load django_vite %}<!doctype html><title>Field archive</title>'
        '<main id="board"><p id="result">Opening</p><button id="detail">Read detail</button></main>'
        '{% vite_asset preview_key %}'
    ).render({"preview_key": preview_key})
    (site / "index.html").write_text(html)
    return site, files


def main():
    with TemporaryDirectory(prefix="vite-field-release-") as directory:
        site, files = prepare(Path(directory))
        with ThreadingHTTPServer(("127.0.0.1", 0), partial(SimpleHTTPRequestHandler, directory=site)) as server:
            print(json.dumps({"origin": f"http://127.0.0.1:{server.server_port}", "release": files}), flush=True)
            server.serve_forever()


if __name__ == "__main__":
    main()
