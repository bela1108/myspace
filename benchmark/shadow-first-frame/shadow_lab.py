"""Django first-frame layout for server-rendered declarative shadow roots."""
import json
import time
from socketserver import ThreadingMixIn
from wsgiref.simple_server import WSGIServer, make_server

LAYOUT = """
:host{display:block;margin:10px 0}
.card{box-sizing:border-box;width:174px;height:55px;border:7px solid #29647a;
      background:#f1f4ef;color:#182d2a;padding:2px;white-space:nowrap}
:host([data-rack="east"]) .card{width:182px;border-width:9px}
"""
EXTRAS = "\n".join(
    f'.card[data-band="{index}"] .beacon{{background-color:rgb({index % 180 + 30},{(index*7)%130 + 50},{index % 68 + 90});'
    f'outline-width:{index % 9 + 2}px;outline-style:double}}'
    for index in range(384)
)
BOOT = """
const cards = [...document.querySelectorAll('[data-rack]')];
const snapshot = () => Array.from(cards, host => {
 const el=host.shadowRoot.querySelector('.card'), rect=el.getBoundingClientRect();
 const style=getComputedStyle(el), badge=getComputedStyle(el.querySelector('.beacon'));
 return {width:rect.width,height:rect.height,visible:style.visibility,border:style.borderTopWidth,
         background:style.backgroundColor,badge:badge.backgroundColor,outline:badge.outlineWidth};
});
window.takeSnapshot=snapshot;
requestAnimationFrame(()=>{window.firstFrame={time:Date.now(),state:snapshot()}});
cards.forEach(host=>{
 const row=host.shadowRoot.querySelector('.card');
 host.shadowRoot.querySelector('button').addEventListener('click',()=>{
   const dial = host.shadowRoot.querySelector('input');
   if (dial.checkValidity()) row.dataset.band = dial.value;
 });
});
"""


class ThreadedServer(ThreadingMixIn, WSGIServer):
    daemon_threads = True


def serve(styles_for=None):
    import django
    from django.conf import settings
    settings.configure(SECRET_KEY="first-frame", ALLOWED_HOSTS=["127.0.0.1"], ROOT_URLCONF=__name__)
    django.setup()
    from django.core.wsgi import get_wsgi_application
    from django.http import HttpResponse, JsonResponse
    from django.template import Context, Engine
    from django.urls import path
    from django.utils.safestring import mark_safe

    doc = Engine().from_string("""<!doctype html><meta charset="utf-8"><title>Bench gauges</title><link rel="icon" href="data:,">
<h1>Bench gauges</h1>
{% for side in racks %}<div data-rack="{{ side }}"><template shadowrootmode="open">
{{ styles }}
<div class="card" data-band="17"><span class="beacon">Bench ready</span>
<input type="number" min="0" max="383" value="319" aria-label="Calibration group"><button type="button">Set group</button></div>
</template></div>{% endfor %}
<script>{{ boot }}</script>""")

    if styles_for is None:
        local = f"<style>{LAYOUT}{EXTRAS}</style>"
        extra_boot = "window.tailReady = true;"
    else:
        local, extra_boot = styles_for(LAYOUT, EXTRAS)

    result = doc.render(Context({"racks": ["west", "east"] * 6, "styles": mark_safe(local),
                                 "boot": mark_safe(BOOT + extra_boot)})).encode()
    log = {"document": len(result), "css": {}}

    def css(request, name):
        time.sleep(0.45)
        data = EXTRAS if name == "tail" else LAYOUT + EXTRAS
        log["css"][name] = {"released": time.time_ns() // 1_000_000, "bytes": len(data.encode())}
        response = HttpResponse(data, content_type="text/css")
        response["Cache-Control"] = "public, max-age=3600"
        return response

    global urlpatterns
    urlpatterns = [
        path("", lambda request: HttpResponse(result)),
        path("<str:name>.css", css),
        path("audit", lambda request: JsonResponse(log)),
    ]
    with make_server("127.0.0.1", 0, get_wsgi_application(), server_class=ThreadedServer) as server:
        print(json.dumps({"url": f"http://127.0.0.1:{server.server_port}"}), flush=True)
        server.serve_forever()


if __name__ == "__main__":
    serve()
