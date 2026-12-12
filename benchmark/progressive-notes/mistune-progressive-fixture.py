"""Show progressive Markdown preview from a paced loopback response."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from threading import Event

import mistune


LEAD = "# Transfer notes\n\nStart checking the dial after the bell.\n\n"
NOTES = [
    f"Sample {i:03d} showed a calibrated pulse and a reading at station {i+3}; keep the ordinary log for receipt auditing.\n\n"
    for i in range(38)
]
TRAIL = [
    "## Repeatable test\n\nUse the [calibration reference][cal] for this measurement.\n\n\x60\x60\x60python\n",
    "# log example only\n",
    "assert value == 12\n\x60\x60\x60\n\n",
    "[cal]: /materials/calibration\n\n",
]
PAGE = b"""<!doctype html><title>Transfer notes</title><article id="preview"></article>
<script>
window.framesSeen = 0;
const feed = new EventSource('/notes');
feed.onmessage = event => {
  const {markup,replace}=JSON.parse(event.data);
  const article=document.querySelector('#preview');
  if(replace)article.innerHTML=markup;
  else article.insertAdjacentHTML('beforeend',markup);
  window.framesSeen++;
};
feed.addEventListener('done',()=>{feed.close(); window.finished = true;});
</script>"""


def main():
    gate = Event()
    usage = {"characters": 0, "body_bytes": 0, "updates": 0}
    render = mistune.create_markdown(escape=True)

    class Handler(BaseHTTPRequestHandler):
        def reply(self, content_type, data):
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            if self.path == "/release":
                gate.set()
                self.reply("text/plain", b"Released")
                return
            self.send_error(404)

        def do_GET(self):
            if self.path == "/":
                self.reply("text/html", PAGE)
                return
            if self.path == "/usage":
                self.reply("application/json", json.dumps(usage).encode())
                return
            if self.path != "/notes":
                self.send_error(404)
                return
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()

            def update(markdown, *, replace):
                usage["characters"] += len(markdown)
                usage["updates"] += 1
                frame = ("data: " + json.dumps({"markup": render(markdown), "replace": replace}) + "\n\n").encode()
                usage["body_bytes"] += len(frame)
                self.wfile.write(frame)
                self.wfile.flush()

            prefix = LEAD
            update(LEAD, replace=True)
            gate.wait(12)
            for part in NOTES + TRAIL:
                prefix += part
                update(prefix, replace=True)
            self.wfile.write(b"event: done\ndata: 1\n\n")
            self.wfile.flush()

        def log_message(self, *args):
            pass

    with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
        print(json.dumps({"origin": f"http://127.0.0.1:{server.server_port}"}), flush=True)
        server.serve_forever()


if __name__ == "__main__":
    main()
