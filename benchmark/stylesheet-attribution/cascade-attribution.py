"""Audit CSS color provenance as read by Chromium and map to authored coordinates."""
import argparse
import json
from pathlib import Path

import sourcemap


def audit(browser_trace, map_path):
    with map_path.open() as stream:
        index = sourcemap.load(stream)
    output = []
    for sample in browser_trace["samples"]:
        origins = []
        for candidates in sample["records"]:
            location = candidates[-1]["range"]
            token = index.lookup(location["startLine"], location["startColumn"])
            origins.append([token.src, token.src_line + 1, token.src_col + 1])
        output.append({"viewport": sample["width"], "painted": sample["color"], "origins": origins})
    return {"mapDecodes": 1, "report": output}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("trace", type=Path)
    parser.add_argument("sourcemap", type=Path)
    args = parser.parse_args()
    dataset = json.loads(args.trace.read_text())
    print(json.dumps(audit(dataset,args.sourcemap), indent=2))


if __name__ == "__main__":
    main()
