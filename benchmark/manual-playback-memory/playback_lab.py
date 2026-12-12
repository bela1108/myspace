"""Mistune guide with real browser video players in nested guide folds."""
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

import mistune
from mistune.directives import Admonition, FencedDirective

PANEL_NAMES = ("aurora","blueshift","delta")
SUBJECTS = ("shaft","belt")
SCRIPT = """<script>
for (const button of document.querySelectorAll('.play')) {
  button.onclick = () => button.nextElementSibling.play();
}
</script>"""


def source():
    sections = ["# Calibration playback", "[Open Blueshift shaft steps](#blueshift-shaft-steps)"]
    for panel in PANEL_NAMES:
        sections.append(f"::::{{note}} {panel} station\n:class: {panel}\n")
        for subject in SUBJECTS:
            tag = f"{panel}-{subject}"
            sections.append(f"""
:::{{tip}} {panel} {subject}
:class: {tag}

<h2 id="{tag}-steps">Steps for {panel} {subject}</h2>

<button class="play">Play {subject} demonstration</button><video width="320" height="180" controls muted loop playsinline preload="metadata" src="/media/{tag}.webm"></video>
:::
""")
        sections.append("::::\n")
    return "\n".join(sections)


def page(script=SCRIPT):
    def details(renderer,text,name,**attrs):
        return f'<details data-fold="{escape(attrs["class"],quote=True)}">{text}</details>\n'

    def title(renderer,text):
        return f'<summary>{text}</summary>\n'

    md=mistune.create_markdown(escape=False,plugins=[FencedDirective([Admonition()],":")])
    md.renderer.register("admonition",details)
    md.renderer.register("admonition_title",title)
    return ("<!doctype html><meta charset=utf-8><title>Calibration playback</title>"
            '<link rel="icon" href="data:,"><style>body{max-width:50em;margin:auto}'
            'summary{padding:7px;cursor:pointer}details details{padding-left:10px}video{display:block}</style>'
            +md(source())+script).encode()


def generate(folder):
    returncodes = {}
    for panel in PANEL_NAMES:
        for subject in SUBJECTS:
            name=f"{panel}-{subject}"
            hue=len(panel+subject)*19
            file=folder/f"{name}.webm"
            subprocess.run(
                ["ffmpeg","-loglevel","error","-f","lavfi","-i","testsrc2=s=320x180:r=15",
                 "-vf",f"hue=h={hue}","-t","6","-c:v","libvpx-vp9","-deadline","realtime",
                 "-cpu-used","8","-threads","2","-an",str(file)],check=True,
                stdout=subprocess.DEVNULL)
            returncodes[f"/media/{name}.webm"]=file.read_bytes()
    return returncodes


def serve(document=page):
    with TemporaryDirectory() as temp:
        movies=generate(Path(temp))
        html=document()
        audit=[]

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                path=urlsplit(self.path).path
                status=200
                headers={}
                if path=="/":
                    body,media=html,"text/html; charset=utf-8"
                elif path=="/audit":
                    body,media=json.dumps(audit).encode(),"application/json"
                elif path in movies:
                    movie=movies[path]
                    bounds=self.headers.get("Range","")
                    body,media=movie,"video/webm"
                    if bounds.startswith("bytes="):
                        start,end=bounds[6:].split("-",1)
                        lower,upper=int(start or 0), min(int(end) if end else len(movie)-1,len(movie)-1)
                        body=movie[lower:upper+1]
                        headers["Content-Range"]=f"bytes {lower}-{upper}/{len(movie)}"
                        status=206
                    headers["Accept-Ranges"]="bytes"
                    audit.append({"path":path,"bytes":len(body),"status":status,"range":bounds})
                else:
                    self.send_error(404)
                    return
                self.send_response(status)
                for name,value in headers.items():
                    self.send_header(name,value)
                self.send_header("Content-Type",media)
                self.send_header("Content-Length",str(len(body)))
                self.send_header("Cache-Control","public,max-age=3600" if path in movies else "no-store")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self,*args):
                pass

        with ThreadingHTTPServer(("127.0.0.1",0),Handler) as server:
            print(json.dumps({"url":f"http://127.0.0.1:{server.server_port}"}),flush=True)
            server.serve_forever()


if __name__=="__main__":
    serve()
