"""Report the existing attribution of generated-browser coverage spans."""
import argparse
from bisect import bisect_right
from collections import Counter
import json
from pathlib import Path

import sourcemap


def audit_phase(index, phase, end):
    active = [span for function in phase["functions"] for span in function["ranges"] if span["count"]]
    starts = sorted({token.dst_col for token in index})
    cuts = sorted({0, end, *starts, *(range_[point] for range_ in active for point in ("startOffset", "endOffset"))})
    executed = Counter()
    absent = Counter()
    for left, right in zip(cuts, cuts[1:]):
        position = bisect_right(starts, left)
        token = index.lookup(0, starts[position - 1]) if position else None
        label = Path(token.src).name if token is not None and token.src else "unmapped"
        covered = any(item["startOffset"] <= left < item["endOffset"] for item in active)
        output = executed if covered else absent
        output[label] += right - left
    return {"executed": dict(executed), "not_executed": dict(absent)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--map", type=Path, required=True)
    parser.add_argument("--revised-map", type=Path, required=True)
    parser.add_argument("--capture", type=Path, required=True)
    parser.add_argument("--rounds", type=int, default=24)
    args = parser.parse_args()
    capture = json.loads(args.capture.read_text(encoding="utf-8"))
    output = {}
    decodes = 0
    for _ in range(args.rounds):
        for release, map_path in (("first", args.map), ("revised", args.revised_map)):
            raw_map = map_path.read_text(encoding="utf-8")
            output[release] = {}
            for phase in ("cold", "interaction"):
                output[release][phase] = audit_phase(sourcemap.loads(raw_map), capture[phase], capture["length16"])
                decodes += 1
    print(json.dumps({"profiles": args.rounds * 4, "decoded_maps": decodes, **output}, indent=2))


if __name__ == "__main__":
    main()
