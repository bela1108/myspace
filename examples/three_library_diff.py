"""Show the two levels of change in the three-library bundle fixture.

Run from the repository root with::

    python examples/three_library_diff.py

The first report moves the same bundle to a different package root.  The
second rebuilds it at that root with exactly one library reference changed.
"""

import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from macholib.bundlediff import capture_bundle, compare_snapshots  # noqa: E402
from macholib_tests.macho_fixture import (  # noqa: E402
    copy_bundle,
    make_three_library_bundle,
)


def main():
    tmpdir = tempfile.mkdtemp()
    try:
        base_root = make_three_library_bundle(os.path.join(tmpdir, "one"))
        base = capture_bundle(base_root)

        relocated_root = copy_bundle(base_root, os.path.join(tmpdir, "two", "App.app"))
        relocated = capture_bundle(relocated_root)
        print("=== package root moved only ===")
        print(compare_snapshots(base, relocated).format_text())

        shutil.rmtree(os.path.dirname(relocated_root))
        edited_root = make_three_library_bundle(
            os.path.join(tmpdir, "two"),
            app_dependencies=[
                "@executable_path/../Frameworks/libA.dylib",
                "@executable_path/../Frameworks/libC.dylib",
                "@executable_path/../Frameworks/libD.dylib",
            ],
            extra_libraries=["libD.dylib"],
        )
        edited = capture_bundle(edited_root)
        print("=== one library reference changed ===")
        print(compare_snapshots(relocated, edited).format_text())
    finally:
        shutil.rmtree(tmpdir)


if __name__ == "__main__":
    main()
