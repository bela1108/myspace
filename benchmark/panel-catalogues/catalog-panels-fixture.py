"""Run Django's real German script catalogs for an optional two-panel dashboard."""
import json
from pathlib import Path
from struct import pack
import sys
from tempfile import TemporaryDirectory
from wsgiref.simple_server import make_server

PANEL = ("laser", "archive")
BASE = {
    "Ready": "Bereit",
    "Waiting": "Warten",
    "Reading\x00Readings": "Messwert\x00Messwerte",
}
UI = {
    "laser": {"Batch": "Messgruppe", "Reading\x00Readings": "Laserwert\x00Laserwerte"},
    "archive": {"Batch": "Ablage", "Reading\x00Readings": "Archivwert\x00Archivwerte"},
}


def write_mo(path, dictionary):
    header = (
        "Content-Type: text/plain; charset=UTF-8\n"
        "Language: de\nPlural-Forms: nplurals=2; plural=(n != 1);\n"
    )
    catalog = {"": header, **dictionary}
    originals = [key.encode() for key in sorted(catalog)]
    replies = [catalog[key].encode() for key in sorted(catalog)]
    count = len(originals)
    start = 28 + 16 * count
    target = start + sum(len(value) + 1 for value in originals)

    def index(parts, offset):
        fields = []
        for value in parts:
            fields.extend((len(value), offset))
            offset += len(value) + 1
        return pack("<" + "I" * len(fields), *fields)

    with path.open("wb") as output:
        output.write(pack("<7I", 0x950412DE, 0, count, 28, 28 + count * 8, 0, 0))
        output.write(index(originals, start))
        output.write(index(replies, target))
        output.write(b"\0".join(originals) + b"\0")
        output.write(b"\0".join(replies) + b"\0")


def prepare_locale(root):
    names = ("basepack", "laserpack", "archivepack")
    for key, name in zip(("base", *PANEL), names, strict=True):
        package = root / name
        locale = package / "locale" / "de" / "LC_MESSAGES"
        locale.mkdir(parents=True)
        (package / "__init__.py").write_text("")
        entries = dict(BASE if key == "base" else UI[key])
        if key != "base":
            entries.update({f"{key} diagnostic marker {i:04d}": f"{key} ausführliche Prüfkarte {i:04d}"
                            for i in range(620)})
        write_mo(locale / "djangojs.mo", entries)
    return names


PAGE = """<!doctype html><meta charset="utf-8"><title>Report station</title>
<p id="ready">Opening</p>
<button id="laser">Laser</button><span class="captions" id="laser-text"></span>
<button id="archive">Archive</button><span class="captions" id="archive-text"></span>
<button id="repeat">Read both again</button>
<script>
const panels = ['laser','archive'];
const wanted = new Set();
function loadScript(src) {
  return new Promise((resolve,reject)=>{
    const script = document.createElement('script');
    script.src = src;
    script.onload=resolve;
    script.onerror=reject;
    document.head.appendChild(script);
  });
}
function draw(desk) {
  for (const selected of desk ? [desk] : wanted) {
    const text=window.gettext;
    const label=(n)=>window.ngettext('Reading','Readings',n);
    document.querySelector('#'+selected+'-text').textContent =
      text('Batch')+' · '+label(1)+' · '+label(3)+' · '+text('Ready');
  }
}
async function activate(desk) {
  wanted.add(desk);
  draw(desk);
}
async function start() {
  for(const desk of ['base',...panels]) await loadScript('/script/'+desk+'/');
  for(const desk of panels) document.querySelector('#'+desk).onclick=()=>activate(desk);
  document.querySelector('#repeat').onclick=()=>draw(null);
  document.querySelector('#ready').textContent=window.gettext('Ready');
}
start();
</script>"""


def run(root):
    packages = prepare_locale(root)
    sys.path.insert(0, str(root))
    from django.conf import settings
    import django
    settings.configure(
        SECRET_KEY="catalog-panels-local",
        ALLOWED_HOSTS=["127.0.0.1"],
        ROOT_URLCONF=__name__,
        INSTALLED_APPS=packages,
        LANGUAGE_CODE="de",
        USE_I18N=True,
    )
    django.setup()
    from django.core.wsgi import get_wsgi_application
    from django.http import HttpResponse
    from django.urls import path
    from django.views.i18n import JavaScriptCatalog

    def html(request):
        return HttpResponse(PAGE)

    global urlpatterns
    urlpatterns = [path("", html)]
    for desk, package in zip(("base", *PANEL), packages, strict=True):
        urlpatterns.append(path(f"script/{desk}/", JavaScriptCatalog.as_view(packages=[package])))

    with make_server("127.0.0.1", 0, get_wsgi_application()) as server:
        print(json.dumps({"origin": f"http://127.0.0.1:{server.server_port}"}), flush=True)
        server.serve_forever()


def main():
    with TemporaryDirectory(prefix="catalog-panels-") as folder:
        run(Path(folder))


if __name__ == "__main__":
    main()
