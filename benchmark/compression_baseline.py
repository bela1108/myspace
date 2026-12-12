"""Build the synthetic board and panel programs through current django-compressor."""
import argparse
import functools
import http.server
import json
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


def source(role, count):
    entries = "\n".join(
        f'    {{ key: "{role} {i:03d}", tone: {i % 9}, accepted: true }},'
        for i in range(count)
    )
    return (
        f"// BENIGN_ORIGINAL_COMMENT::{role}\n"
        f"const {role}Fixture: {{key:string;tone:number;accepted:boolean}}[] = [\n"
        + entries
        + f"\n];\nconsole.log({role}Fixture.length);\n"
        + f'if ((globalThis as {{__FIXTURE_PART__?:string}}).__FIXTURE_PART__ === "{role}") {{\n'
        + f'    throw new Error("Local diagnostic {role}");\n}}\n'
    )


def build(root, esbuild):
    import django
    from django.conf import settings

    intermediates = root / "intermediates"
    intermediates.mkdir()
    for role in ("board", "panel"):
        original = root / f"{role}.ts"
        original.write_text(source(role, 120))
        destination = intermediates / f"{role}.js"
        subprocess.run(
            [str(esbuild), str(original), "--sourcemap=inline", "--sources-content=true",
             "--target=es2020", "--outfile=" + str(destination)],
            check=True, capture_output=True,
        )

    settings.configure(
        SECRET_KEY="fixture-only",
        INSTALLED_APPS=["django.contrib.staticfiles", "compressor"],
        STATIC_ROOT=intermediates,
        STATIC_URL="/static/",
        STATICFILES_FINDERS=[
            "django.contrib.staticfiles.finders.FileSystemFinder",
            "django.contrib.staticfiles.finders.AppDirectoriesFinder",
            "compressor.finders.CompressorFinder",
        ],
        COMPRESS_ENABLED=True,
        COMPRESS_ROOT=intermediates,
        COMPRESS_URL="/static/",
        TEMPLATES=[{
            "BACKEND": "django.template.backends.django.DjangoTemplates",
            "APP_DIRS": True,
        }],
    )
    django.setup()
    from django.template import engines

    template = engines["django"].from_string(
        '{% load compress %}{% compress js %}'
        '<script src="/static/board.js"></script>'
        '<script src="/static/panel.js"></script>'
        '{% endcompress %}'
    )
    html = template.render({})
    match = re.search(r'src="/static/([^"]+)"', html)
    source_bundle = intermediates / match[1]
    public = root / "release"
    public.mkdir()
    deployed_bundle = public / source_bundle.name
    shutil.copyfile(source_bundle, deployed_bundle)
    return public, deployed_bundle


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--esbuild", type=Path, default=Path("./node_modules/.bin/esbuild"))
    parser.add_argument("--serve", action="store_true")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="compression-release-") as directory:
        root = Path(directory).resolve()
        public, bundle = build(root, args.esbuild.resolve(strict=True))
        run = subprocess.run(["node", str(bundle)], text=True, capture_output=True, check=True)
        report = {
            "fixture": directory, "bundle_file": str(bundle),
            "public_bytes": bundle.stat().st_size,
            "visible_outputs": run.stdout.splitlines(),
        }
        if args.serve:
            handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(public))
            with http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
                report["origin"] = "http://127.0.0.1:" + str(server.server_address[1])
                report["asset"] = "/" + bundle.name
                print(json.dumps(report), flush=True)
                server.serve_forever()
        else:
            print(json.dumps(report), flush=True)
