"""Publish timed-text tracks for two short clips of a synthetic recording."""
import argparse
import json
from pathlib import Path
from socketserver import ThreadingMixIn
import wave
from wsgiref.simple_server import WSGIServer, make_server

from whitenoise import WhiteNoise

CUTS = {"dock": (1000, 3000), "hall": (4000, 6000)}
WORDS = {
    "en": ("Gate opening", "Slow engine", "Leaving the dock",
           "Door closing", "Visitors arrive", "Last announcement"),
    "fr": ("Grille ouverte", "Moteur lent", "Départ du quai",
           "Porte fermée", "Arrivée du public", "Dernière annonce"),
}
TIMES = ((800, 1500), (1200, 2600), (2500, 3300),
         (3600, 4500), (4200, 5650), (5500, 6400))
HTML = """<!doctype html><meta charset=utf-8><title>Scene transcript</title>
<body>CLIPS
<script src="/player.js"></script>
"""
PLAYER = """for(const video of document.querySelectorAll('video')) {
  const element = video.querySelector('track');
  if (element) element.track.mode = 'showing';
}
globalThis.readyTracks = Promise.resolve();
"""
class ThreadedWSGI(ThreadingMixIn, WSGIServer):
    daemon_threads = True


def audio(file):
    with wave.open(str(file), "wb") as recording:
        recording.setnchannels(1)
        recording.setsampwidth(1)
        recording.setframerate(8000)
        recording.writeframes(bytes([128]) * 16000)


def original(locale):
    return [(str(i), start, end, WORDS[locale][i], 10 + i)
            for i, (start, end) in enumerate(TIMES)]


def make_vtt(rows):
    def timestamp(ms):
        return f"00:00:{ms // 1000:02d}.{ms % 1000:03d}"

    return "WEBVTT\n\n" + "\n\n".join(
        f"{ident}\n{timestamp(start)} --> {timestamp(end)} line:{line}%\n{text}"
        for ident, start, end, text, line in rows
    ) + "\n"


def build(root):
    root.mkdir(parents=True, exist_ok=True)
    audio(root / "clip.wav")
    (root / "player.js").write_text(PLAYER, encoding="utf-8")
    for locale in WORDS:
        clips = []
        for role, (start, end) in CUTS.items():
            asset = f"{locale}-{role}.vtt"
            (root / asset).write_text(make_vtt(original(locale)), encoding="utf-8")
            track = f'<track kind="captions" srclang="{locale}" label="{locale}" src="/{asset}">'
            clips.append(
                f'<video id="{role}" src="/clip.wav" preload="metadata" muted '
                f'data-source-start="{start}" data-source-end="{end}">{track}</video>'
            )
        page = HTML.replace("<!doctype html>", f'<!doctype html><html lang="{locale}">')
        (root / f"{locale}.html").write_text(page.replace("CLIPS", "".join(clips)), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    build(args.output)

    def missing(_environ, start_response):
        start_response("404 Not Found", [])
        return [b"missing"]

    site = WhiteNoise(missing, root=str(args.output.resolve()), mimetypes={".vtt": "text/vtt"})
    with make_server("127.0.0.1", 0, site, server_class=ThreadedWSGI) as server:
        print(json.dumps({"origin": f"http://127.0.0.1:{server.server_port}"}), flush=True)
        server.serve_forever()


if __name__ == "__main__":
    main()
