# -*- coding: utf-8 -*-
"""
Release-gate demo: same evidence field, different policy disposition.

Builds two synthetic packages that mimic normal build output:

* dev-package     - a normal development build: every component carries
  debug-build signals, and the dev-only TestHooks component ships with
  its payload.
* release-package - what the packaging stage emits for a release: the
  TestHooks payload is dropped but its AssemblyRef *declaration* is
  retained inside Contoso.Billing.Service, Contoso.Billing.Core is
  accidentally still a debug build, and Contoso.Legacy.Util ships
  without any DebuggableAttribute.

Both packages are evaluated offline.  Watch the field
'DebuggableAttribute/AssemblyFlags' on Contoso.Billing.Core: identical
evidence (DisableOptimizations + EnableEditAndContinue), allowed under
the 'dev' policy, a confirmed violation under the 'release' policy.

Run from the repository root:

    PYTHONPATH=src python examples/release_gate/run_demo.py
"""

from pathlib import Path

from dnfile.gate import Policy, evaluate, extract_package, render_text
from dnfile.gate.synthetic import AssemblySpec, write_package

HERE = Path(__file__).parent
OUTPUT = HERE / "output"

DEBUG_MODES = 0x107
RELEASE_MODES = 0x2

MSCORLIB = ("mscorlib", (4, 0, 0, 0))
CORE = ("Contoso.Billing.Core", (1, 4, 0, 0))
TESTHOOKS = ("Contoso.DevTools.TestHooks", (2, 1, 0, 0))


def build_dev_package(root: Path) -> None:
    write_package(
        root,
        [
            AssemblySpec(
                name="Contoso.Billing.Service",
                version=(1, 4, 0, 0),
                debugging_modes=DEBUG_MODES,
                assembly_flags=0xC000,
                refs=(MSCORLIB, CORE, TESTHOOKS),
                file_name="Contoso.Billing.Service.exe",
            ),
            AssemblySpec(
                name="Contoso.Billing.Core",
                version=(1, 4, 0, 0),
                debugging_modes=DEBUG_MODES,
                assembly_flags=0xC000,
                refs=(MSCORLIB,),
            ),
            AssemblySpec(
                name="Contoso.DevTools.TestHooks",
                version=(2, 1, 0, 0),
                debugging_modes=DEBUG_MODES,
                assembly_flags=0xC000,
                refs=(MSCORLIB,),
            ),
            AssemblySpec(
                name="Contoso.Legacy.Util",
                version=(0, 9, 0, 0),
                debuggable=False,
            ),
        ],
    )


def build_release_package(root: Path) -> None:
    write_package(
        root,
        [
            # packaging stage: release flags, but the dev-dependency
            # declaration (AssemblyRef -> TestHooks) is retained while
            # its payload is dropped from the package.
            AssemblySpec(
                name="Contoso.Billing.Service",
                version=(1, 4, 0, 0),
                debugging_modes=RELEASE_MODES,
                refs=(MSCORLIB, CORE, TESTHOOKS),
                file_name="Contoso.Billing.Service.exe",
            ),
            # misconfigured build: still carries debug signals.
            AssemblySpec(
                name="Contoso.Billing.Core",
                version=(1, 4, 0, 0),
                debugging_modes=DEBUG_MODES,
                assembly_flags=0xC000,
                refs=(MSCORLIB,),
            ),
            AssemblySpec(
                name="Contoso.Legacy.Util",
                version=(0, 9, 0, 0),
                debuggable=False,
            ),
        ],
    )


def main() -> None:
    dev_dir = OUTPUT / "dev-package"
    release_dir = OUTPUT / "release-package"
    build_dev_package(dev_dir)
    build_release_package(release_dir)

    dev_report = evaluate(extract_package(dev_dir), Policy.dev())
    release_report = evaluate(extract_package(release_dir), Policy.release())

    (OUTPUT / "dev-report.txt").write_text(render_text(dev_report) + "\n")
    (OUTPUT / "release-report.txt").write_text(render_text(release_report) + "\n")

    print(render_text(dev_report))
    print()
    print(render_text(release_report))
    print()
    print("reports written to {}".format(OUTPUT))


if __name__ == "__main__":
    main()
