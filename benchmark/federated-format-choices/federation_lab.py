"""Django Loader fixtures for a real federated calibration board."""
import json
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from socketserver import ThreadingMixIn
from wsgiref.simple_server import WSGIServer, make_server

PAGE = """<!doctype html><meta charset="utf-8"><title>Calibration formats</title>
<link rel="icon" href="data:,"><h1>Calibration formats</h1>
{% for name in profiles %}
<section data-station="{{ name }}"><button>{{ name|capfirst }} profile</button><output></output></section>
{% endfor %}
{{ profiles|json_script:"profiles" }}
<script>
const profiles = JSON.parse(document.getElementById('profiles').textContent);
const shareScopes = new Map();
const components = new Map();
function scopeFor(name) { return 'same-board'; }
function loadRemote(url) {
  return new Promise((accept,reject)=>{
    const script=document.createElement('script');
    script.src=url; script.onload=accept; script.onerror=reject;
    document.head.append(script);
  });
}
function station(name) {
  if (!components.has(name)) components.set(name,(async()=>{
    const profile=profiles[name];
    await loadRemote(profile.url);
    const key=scopeFor(name);
    if (!shareScopes.has(key)) shareScopes.set(key,{});
    const remote=window[profile.container];
    await remote.init(shareScopes.get(key));
    return (await remote.get('./inspection'))();
  })());
  return components.get(name);
}
for (const region of document.querySelectorAll('[data-station]')) {
  const name=region.dataset.station;
  const output=region.querySelector('output');
  region.querySelector('button').onclick=async()=>{
    const value=Number(output.dataset.turn || 0)+13;
    try {
      const widget=await station(name);
      output.dataset.turn=value;
      output.textContent=widget.station+' '+widget.reading(value);
    } catch(error) { output.textContent='Unavailable: '+error.message; }
  };
}
</script>"""


class ThreadingServer(ThreadingMixIn, WSGIServer):
    daemon_threads = True


def serve(work, page_text=PAGE):
    import django
    from django.conf import settings

    subprocess.run(["node",str(Path(__file__).with_name("build.mjs")),str(work)],check=True)
    manifest = work / "webpack-stats.json"
    stats = json.loads(manifest.read_text())
    settings.configure(
        SECRET_KEY="local-calibrations", ROOT_URLCONF=__name__, ALLOWED_HOSTS=["127.0.0.1"],
        INSTALLED_APPS=["django.contrib.staticfiles","webpack_loader"], STATIC_URL="/static/",
        WEBPACK_LOADER={"DEFAULT":{"STATS_FILE":str(manifest)}},
        TEMPLATES=[{"BACKEND":"django.template.backends.django.DjangoTemplates","APP_DIRS":True}],
    )
    django.setup()
    from django.core.wsgi import get_wsgi_application
    from django.http import Http404, HttpResponse, JsonResponse
    from django.template import engines
    from django.urls import path
    from webpack_loader.utils import get_files

    placements = {asset["publicPath"]:Path(asset["path"]) for asset in stats["assets"].values()}
    audit = []

    def board(request):
        profiles = {
            name:{**spec,"url":get_files(name,"js")[0]["url"]}
            for name,spec in stats["definitions"].items()
        }
        return HttpResponse(engines["django"].from_string(page_text).render({"profiles":profiles}))

    def asset(request, unused):
        file = placements.get(request.path)
        if file is None:
            raise Http404
        data = file.read_bytes()
        audit.append({"path":request.path,"bytes":len(data),"backing":b"loadedCalibrationFormats" in data})
        return HttpResponse(data,content_type="text/javascript")

    global urlpatterns
    urlpatterns = [
        path("",board),
        path("audit",lambda request:JsonResponse(audit,safe=False)),
        path("runtime/<path:unused>",asset),
    ]
    with make_server("127.0.0.1",0,get_wsgi_application(),server_class=ThreadingServer) as server:
        print(json.dumps({"url":f"http://127.0.0.1:{server.server_port}"}),flush=True)
        server.serve_forever()


if __name__ == "__main__":
    with TemporaryDirectory() as work:
        serve(Path(work))
