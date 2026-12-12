"""Compact diagnostic samples for a normal browser notice."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re

import sourcemap


FRAME = re.compile(r"\((http://127\.0\.0\.1:[0-9]+/[^)]+):([0-9]+):([0-9]+)\)")


def inspect(builds, captures, repeat):
    outcomes = Counter()
    observations = {}
    for name, view in json.loads(captures.read_text(encoding="utf-8")).items():
        map_path = builds / name / "offline" / "bundle.js.map"
        index = sourcemap.load(map_path.open())
        observations[name] = {}
        for action, stack in view["samples"].items():
            mapped = []
            for line in stack.splitlines()[1:]:
                match = FRAME.search(line)
                if not match or match[1] != view["src"]:
                    continue
                location = index.lookup(int(match[2]) - 1, int(match[3]) - 1)
                mapped.append((location, match.groups()))
            token = next(token for token, _ in mapped if token.src)
            key = token.src.split("/input/")[-1]
            locator = f"{key}:{token.src_line + 1}:{token.src_col + 1}"
            outcomes[locator] += repeat
            observations[name][action] = locator
    payload = {"groups": dict(sorted(outcomes.items()))}
    wire = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return {
        "summary_bytes": len(wire),
        "group_count": len(outcomes),
        "events": sum(outcomes.values()),
        "groups": dict(sorted(outcomes.items())),
        "observations": observations,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--builds", type=Path, required=True)
    parser.add_argument("--capture", type=Path, required=True)
    parser.add_argument("--repeat", type=int, default=64)
    args = parser.parse_args()
    print(json.dumps(inspect(args.builds, args.capture, args.repeat), indent=2))
