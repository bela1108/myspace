"""Synthetic handbook presents a public asset closure and one draft-only closure."""
import argparse
import json
from pathlib import Path

import yaml
from mkdocs.commands.build import build
from mkdocs.config import load_config


def make_docs(workspace, pages):
    root = workspace / "docs"
    colors = root / "media" / "colors"
    colors.mkdir(parents=True, exist_ok=True)
    for number in range(pages):
        filename = "index.md" if number == 0 else f"chapter-{number:02d}.md"
        (root / filename).write_text(
            f"# Map sheet {number:02d}\n\n"
            "![Thumbnail](media/shared.svg)\n\n"
            '<div class="sheet-badge">Column label</div>\n',
            encoding="utf-8",
        )
    (root / "review.md").write_text(
        "# Draft map sheet\n\n"
        "![Draft thumbnail](media/review.svg)\n\n"
        '<link rel="stylesheet" href="../media/review.css">\n'
        '<div class="review-badge">Draft label</div>\n',
        encoding="utf-8",
    )
    inline_svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24">'
        '<rect width="24" height="24" fill="{fill}"/></svg>'
    )
    for name, color in {
        "shared": "#264a69", "paper": "#ffa214", "review": "#d3386f", "review-paper": "#b52a55",
    }.items():
        (root / "media" / (name + ".svg")).write_text(inline_svg.format(fill=color), encoding="utf-8")
    (root / "media" / "cards.css").write_text(
        '@import url("colors/palette.css");\n.sheet-badge { width: 120px; height: 32px; }\n',
        encoding="utf-8",
    )
    (root / "media" / "colors" / "palette.css").write_text(
        '.sheet-badge { background-color: rgb(24, 86, 129); background-image: url("../paper.svg"); }\n',
        encoding="utf-8",
    )
    (root / "media" / "review.css").write_text(
        '.review-badge { background-image: url("review-paper.svg"); }\n',
        encoding="utf-8",
    )
    for number in range(20):
        (root / "media" / f"sketch-{number:02d}.svg").write_text(
            inline_svg.format(fill="#4d663c"), encoding="utf-8"
        )
    return root


def publish(workspace, docs, args):
    staff = args.edition == "staff"
    config_path = workspace / "mkdocs.yml"
    root = workspace / "site"
    config = {
        "site_name": "Map sheets",
        "site_url": "https://example.invalid/atlas/",
        "docs_dir": str(docs),
        "site_dir": str(root),
        "theme": {"name": "mkdocs", "highlightjs": False},
        "plugins": [],
        "draft_docs": "review.md",
        "extra_css": ["media/cards.css"],
    }
    config_path.write_text(yaml.safe_dump(config), encoding="utf-8")
    if staff:
        build(load_config(config_file=str(config_path)), serve_url="http://127.0.0.1/")
    else:
        build(load_config(config_file=str(config_path)))
    output = {file.relative_to(root).as_posix(): file.stat().st_size
              for file in sorted((root / "media").rglob("*")) if file.is_file()}
    return {
        "edition": args.edition,
        "site": str(root),
        "pages": args.pages,
        "draft_html": (root / "review" / "index.html").is_file(),
        "published_media": output,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--pages", type=int, default=48)
    parser.add_argument("--edition", choices=["public", "staff"], default="public")
    args = parser.parse_args()
    area = args.output.resolve()
    print(json.dumps(publish(area, make_docs(area, args.pages), args), indent=2), flush=True)
