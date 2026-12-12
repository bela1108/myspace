"""Build a tiny indexed release and try the current Python decoder."""
import argparse
import json
from pathlib import Path
import subprocess

import sourcemap


def build_part(directory, esbuild, name, count):
    original = directory / f"{name}.ts"
    labels = "\n".join(f'  "{name.upper()} note {number:03d}",' for number in range(count))
    original.write_text(
        f"// SYNTHETIC_BUILD_NOTE_{name}\n"
        f"const {name}Info: string[] = [\n{labels}\n];\n"
        f"console.log({name}Info.length);\n",
        encoding="utf-8",
    )
    compiled = original.with_suffix(".js")
    subprocess.run(
        [str(esbuild), str(original), "--minify", "--sourcemap=external",
         "--sources-content=true", f"--outfile={compiled}"],
        check=True,
        capture_output=True,
    )
    generated = compiled.read_text(encoding="utf-8").rstrip("\n")
    source_map = json.loads(compiled.with_suffix(".js.map").read_text(encoding="utf-8"))
    return generated, source_map


def section(column, source_map):
    return {"offset": {"line": 0, "column": column}, "map": source_map}


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def build_release(directory, esbuild):
    board_text, board_map = build_part(directory, esbuild, "board", 3)
    review_text, review_map = build_part(directory, esbuild, "review", 1600)
    panel_text, panel_map = build_part(directory, esbuild, "panel", 5)

    separator = "    "
    review_start = len(board_text) + len(separator)
    panel_start = review_start + len(review_text) + len(separator)
    nested_map = {
        "version": 3,
        "sections": [section(0, review_map), section(panel_start - review_start, panel_map)],
    }
    combined_map = {
        "version": 3,
        "file": "launch.js",
        "sections": [section(0, board_map), section(review_start, nested_map)],
    }

    script = directory / "launch.js"
    script.write_text(separator.join((board_text, review_text, panel_text)), encoding="utf-8")
    map_path = directory / "launch.js.map"
    write_json(map_path, combined_map)

    def span(section_path, start, generated, audience):
        return {
            "section_path": section_path,
            "line": 0,
            "start_column": start,
            "end_column": start + len(generated),
            "audience": audience,
        }

    write_json(directory / "release-spans.json", [
        span([0], 0, board_text, "public"),
        span([1, 0], review_start, review_text, "diagnostic"),
        span([1, 1], panel_start, panel_text, "public"),
    ])

    frames = {"board": 0, "review": review_start, "panel": panel_start, "padding": len(board_text) + 1}
    write_json(directory / "frames.json", {
        name: {"line": 0, "column": column} for name, column in frames.items()
    })
    return script, map_path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--esbuild", type=Path, default=Path("node_modules/.bin/esbuild"))
    options = parser.parse_args()
    options.output.mkdir(parents=True, exist_ok=True)
    script, map_path = build_release(options.output.resolve(), options.esbuild.resolve(strict=True))

    execute = subprocess.run(["node", str(script)], check=True, text=True, capture_output=True)
    board_token = sourcemap.loads((script.parent / "board.js.map").read_text()).lookup(0, 0)
    error = None
    try:
        sourcemap.loads(map_path.read_text(encoding="utf-8"))
    except (KeyError, ValueError, TypeError) as exc:
        error = {"type": type(exc).__name__, "message": str(exc)}

    print(json.dumps({
        "normal_result": execute.stdout.splitlines(),
        "flat_map_source": board_token.src,
        "indexed_map_error": error,
        "fixture_path": str(script.parent),
    }, indent=2))


if __name__ == "__main__":
    main()
