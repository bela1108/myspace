"""Build safe Sphinx edition handbooks covering HTML and search sidecars."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import zlib


DOCUMENTS = 32


CONFIG = """\
project = 'Calendars'
extensions = ['edition_metrics']
html_theme = 'alabaster'
html_copy_source = False
html_show_sourcelink = False
html_use_index = False
html_domain_indices = False
"""


EXTENSION = r"""import os
from pathlib import Path


def setup(app):
    reads = []

    def source_read(app, name, source):
        reads.append(name)

    def done(app, failure):
        Path(os.environ['EDITION_METRIC']).write_text('\n'.join(reads))

    app.connect('source-read', source_read)
    app.connect('build-finished', done)
    return {'parallel_read_safe': False, 'parallel_write_safe': False}
"""


def make_source(src, number):
    name = f"chapter-{number:02d}"
    title = f"Calendar Chapter {number:02d}"
    (src / f"{name}.rst").write_text(
        f"{title}\n{'=' * len(title)}\n\n"
        f".. py:currentmodule:: calendar_{number:02d}\n\n"
        f".. py:function:: public_calendar_{number:02d}()\n\n"
        "   Routine scheduling guide for published handbooks.\n\n"
        ".. only:: staff\n\n"
        f"   .. py:function:: staff_calendar_{number:02d}()\n\n"
        "      Scheduling notes for the synthetic planning practice edition.\n",
        encoding="utf-8",
    )


def materialize(src):
    src.mkdir(parents=True, exist_ok=True)
    (src / 'conf.py').write_text(
        "import sys\nfrom pathlib import Path\nsys.path.insert(0, str(Path(__file__).parent))\n" + CONFIG
    )
    (src / 'edition_metrics.py').write_text(EXTENSION)
    guide = ["Calendar Handbook", "=================", "", ".. toctree::", ""]
    for i in range(DOCUMENTS):
        make_source(src, i)
        guide.append(f"   chapter-{i:02d}")
    (src / 'index.rst').write_text("\n".join(guide) + "\n", encoding="utf-8")


def collect(path):
    counts = Counter()
    pattern = re.compile(r"(staff|public)_calendar_\d{2}")
    for f in path.glob("chapter-*.html"):
        counts.update("html_" + audience for audience in set(pattern.findall(f.read_text())))
    text = (path / "searchindex.js").read_text()
    index = json.loads(text.removeprefix("Search.setIndex(").removesuffix(")"))
    for _module, objects in index["objects"].items():
        for item in objects:
            audience = pattern.fullmatch(item[4])
            if audience:
                counts.update(["search_" + audience[1]])
    raw = (path / "objects.inv").read_bytes().split(b"\n", 4)[-1]
    for row in zlib.decompress(raw).decode().splitlines():
        audience = pattern.search(row.partition(" ")[0])
        if audience:
            counts.update(["inventory_" + audience[1]])
    return {key: counts[key] for key in (
        "html_public", "html_staff", "search_public", "search_staff",
        "inventory_public", "inventory_staff",
    )}


def run(choices):
    working = choices.output.resolve()
    working.mkdir(parents=True, exist_ok=True)
    src = working / 'docs'
    materialize(src)
    for phase, profile, changed in (
        ("review-cold", "staff", False), ("public-warm", "public", False),
        ("review-one-edit", "staff", True), ("public-warm-again", "public", False),
    ):
        if changed:
            change = src / 'chapter-00.rst'
            change.write_text(change.read_text() + "\n.. Updated benchmark text.\n")
        out = working / phase / "html"
        out.mkdir(parents=True, exist_ok=True)
        metrics_file = out.parent / "reads.txt"
        cmd = [sys.executable, '-m', 'sphinx', '-b', 'html', '-a', '-d', str(working / 'cache')]
        if profile == "staff":
            cmd += ['-t', 'staff']
        cmd += [str(src), str(out)]
        environment = dict(os.environ, EDITION_METRIC=str(metrics_file))
        proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False,
                              env=environment, text=True)
        (out.parent / "sphinx.log").write_text(proc.stdout)
        if proc.returncode:
            raise RuntimeError(proc.stdout)
        sample = collect(out)
        sample["source_reads"] = len(metrics_file.read_text().splitlines())
        print(json.dumps({phase: sample}), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    run(parser.parse_args())
