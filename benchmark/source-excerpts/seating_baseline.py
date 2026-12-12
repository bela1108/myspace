"""Build excerpt previews of a synthetic JavaScript listing."""
import argparse
from collections import Counter
from html.parser import HTMLParser
import json
import os
from pathlib import Path
import subprocess
import sys


SOURCE = """\
const appointments = [
  "first chair",
  // Include an ordinary note here.
  // Private review marker BLUE071
  // Internal copy desk excerpt reference
  "second chair",
  // Private review marker ROUND028
  "third chair",
];
"""


CONFIG = """\
project = 'Seating handbook'
extensions = ['excerpt_metrics']
exclude_patterns = ['listing.js']
html_theme = 'alabaster'
html_codeblock_linenos_style = 'inline'
html_copy_source = False
html_show_sourcelink = False
"""


METRICS = r"""
import builtins
import os
from pathlib import Path


def setup(app):
    reads = 0
    original_open = builtins.open

    def observed_open(path, *args, **kwargs):
        nonlocal reads
        if isinstance(path, (str, os.PathLike)) and Path(path).name == 'listing.js':
            reads += 1
        return original_open(path, *args, **kwargs)

    def begin(app):
        builtins.open = observed_open

    def done(app, failure):
        builtins.open = original_open
        Path(os.environ['EXCERPT_METRICS']).write_text(str(reads))

    app.connect('builder-inited', begin)
    app.connect('build-finished', done)
    return {'parallel_read_safe': False, 'parallel_write_safe': False}
"""


def directive(lines=None, original=True, emphasize=6):
    body = [".. literalinclude:: listing.js", "   :language: javascript"]
    if original:
        body.append("   :lineno-match:")
    else:
        body.append("   :linenos:")
    if lines:
        body.append("   :lines: " + lines)
    if emphasize:
        body.append(f"   :emphasize-lines: {emphasize}")
    return "\n".join(body) + "\n"


def prepare(src, count, changed):
    src.mkdir(parents=True, exist_ok=True)
    config = "import sys\nfrom pathlib import Path\nsys.path.insert(0, str(Path(__file__).parent))\n" + CONFIG
    (src / "conf.py").write_text(config, encoding="utf-8")
    (src / "excerpt_metrics.py").write_text(METRICS, encoding="utf-8")
    listing = src / "listing.js"
    listing.write_text(SOURCE.replace("second chair", "second seat") if changed else SOURCE, encoding="utf-8")
    chapters = []
    for index in range(count):
        name = "panel-%02d" % index
        chapters.append("   " + name)
        body = directive("1-3,6,8-9")
        title = "Seating panel %02d" % index
        (src / (name + ".rst")).write_text(title + "\n" + "=" * len(title) + "\n\n" + body, encoding="utf-8")
    (src / "index.rst").write_text(
        "Seating handbook\n================\n\n.. toctree::\n\n" + "\n".join(chapters) + "\n",
        encoding="utf-8",
    )


class ExtractPreview(HTMLParser):
    def __init__(self):
        super().__init__()
        self.levels = []
        self.line_labels = []
        self.highlight = []
        self.blocks = 0

    def handle_starttag(self, tag, attrs):
        options = dict(attrs)
        if tag == "pre":
            self.blocks += 1
        if tag == "span":
            self.levels.append(options.get("class", ""))

    def handle_endtag(self, tag):
        if tag == "span" and self.levels:
            self.levels.pop()

    def handle_data(self, data):
        if "linenos" in self.levels:
            self.line_labels.append(int(data.strip()))
        elif "hll" in self.levels:
            self.highlight.append(data)


def build(area, count, changed):
    docs = area / "docs"
    prepare(docs, count, changed)
    out = area / "site"
    report = area / "reads.txt"
    env = dict(os.environ, EXCERPT_METRICS=str(report))
    run = subprocess.run([sys.executable, "-m", "sphinx", "-b", "html", str(docs), str(out)],
                         env=env, text=True, capture_output=True, check=True)
    (area / "sphinx.log").write_text(run.stdout + run.stderr, encoding="utf-8")
    counts = Counter()
    label_samples = []
    for panel in sorted(out.glob("panel-*.html")):
        html = panel.read_text(encoding="utf-8")
        parser = ExtractPreview()
        parser.feed(html)
        counts["pages"] += 1
        counts["with_private_text"] += int("BLUE071" in html or "ROUND028" in html)
        counts["with_one_preview"] += int(parser.blocks == 1)
        counts["with_exact_source_labels"] += int(parser.line_labels == [1, 2, 3, 6, 8, 9])
        counts["with_exact_emphasis"] += int(("second seat" if changed else "second chair") in "".join(parser.highlight))
        if len(label_samples) == 0:
            label_samples.append(parser.line_labels)
    return dict(counts, read_calls=int(report.read_text()), labels_sample=label_samples,
                rejected_directives=(run.stdout + run.stderr).count('Cannot use "lineno-match"'))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--count", type=int, default=32)
    parser.add_argument("--changed", action="store_true")
    args = parser.parse_args()
    print(json.dumps(build(args.output.resolve(), args.count, args.changed), indent=2))
