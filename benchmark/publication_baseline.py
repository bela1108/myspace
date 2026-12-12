"""Generate the original Mistune public rendering from synthetic review cards."""
import argparse
from pathlib import Path
import sys

import mistune


def review_cards(count):
    blocks = []
    for i in range(count):
        blocks.append("\n".join([
            f"### CARD_{i:04}",
            "",
            f'<span data-review="staff-only">INTERNAL_BADGE_{i:04} [^hidden{i}] [^shared{i}]</span>',
            "",
            f'<span lang="fr">Surface {i:04} déjà publique.</span> [^shared{i}] puis [^visible{i}].',
            "",
            "```text",
            '<span data-review="staff-only">Literal public syntax example</span>',
            "```",
            "",
            f"[^shared{i}]: SHARED_APPROVED_{i:04}",
            f"[^visible{i}]: VISIBLE_APPROVED_{i:04}",
            f"[^hidden{i}]: INTERNAL_NOTE_{i:04}",
            "",
            "",
        ]))
    return "".join(blocks)


def render_current(count):
    render = mistune.create_markdown(escape=False, plugins=["footnotes", "table"])
    return render(review_cards(count))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cards", type=int, default=128)
    parser.add_argument("--output", type=Path)
    options = parser.parse_args()
    if options.cards < 1:
        parser.error("--cards must be positive")
    output = render_current(options.cards)
    if options.output:
        options.output.write_text(output, encoding="utf-8")
    else:
        sys.stdout.write(output)
