"""Generate two synthetic production bundles with the existing Webassets filter."""
import argparse
import functools
import http.server
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

from webassets import Bundle, Environment


FRAGMENTS = {
    "first": "function startValue(): number {\n  return 10;\n}\n",
    "middle": "function displayValue(value: number): number {\n  return value + 32;\n}\n",
    "last": (
        "console.log(displayValue(startValue()));\n"
        "if ((globalThis as {__PROBE_DIAGNOSTIC__?: boolean}).__PROBE_DIAGNOSTIC__) "
        "throw new Error('Benign diagnostic');\n"
    ),
}


def release(work, compiler):
    temp = work / "temp"
    public = work / "public"
    for folder in (public, temp):
        folder.mkdir()
    os.environ["TMPDIR"] = str(temp)
    tempfile.tempdir = None
    log = work / "compiler-invocations.txt"
    wrapper = work / "counting-tsc"
    wrapper.write_text(
        '#!/bin/sh\n'
        'printf "%s\\n" compile >> "$BENCHMARK_COMPILER_LOG"\n'
        'exec "$BENCHMARK_COMPILER" "$@"\n'
    )
    wrapper.chmod(0o700)
    os.environ["BENCHMARK_COMPILER_LOG"] = str(log)
    os.environ["BENCHMARK_COMPILER"] = str(compiler)

    env = Environment(directory=str(work), url="/asset", cache=False, manifest=False)
    env.config["TYPESCRIPT_BIN"] = str(wrapper)
    env.config["TYPESCRIPT_CONFIG"] = "--target ES2020 --removeComments --sourceMap --inlineSources"
    for channel in ("a", "b"):
        inputs = []
        for role, text in FRAGMENTS.items():
            filename = work / f"{channel}-{role}.ts"
            filename.write_text(f"// FIXTURE_PRIVATE_REVIEW_{channel}_{role}\n{text}")
            inputs.append(str(filename))
        env.register(channel, Bundle(*inputs, filters="typescript", output=f"public/{channel}.js"))

    def build():
        for channel in ("a", "b"):
            env[channel].build()
        return len(log.read_text().splitlines())

    cold_build = build()
    warm_build = build()
    edited = work / "b-first.ts"
    edited.write_text(edited.read_text().replace("10;", "18;"))
    os.utime(edited, ns=(time.time_ns(), time.time_ns() + 1_000_000_000))
    edited_build = build()
    return public, [cold_build, warm_build, edited_build]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tsc", type=Path, default=Path("./node_modules/.bin/tsc"))
    parser.add_argument("--serve", action="store_true", help="serve final fixture assets until interrupted")
    options = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="webassets-release-") as directory:
        public, counts = release(Path(directory), options.tsc.resolve(strict=True))
        normal_results = {
            file.name: subprocess.check_output(["node", str(file)], text=True).strip()
            for file in sorted(public.glob("*.js"))
        }
        report = {"fixture": directory, "compiler_count_after_phase": counts, "normal_output": normal_results}
        if options.serve:
            handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(public))
            with http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
                report["origin"] = "http://127.0.0.1:" + str(server.server_address[1])
                print(json.dumps(report), flush=True)
                server.serve_forever()
        else:
            print(json.dumps(report), flush=True)
