import json
import os
import shutil
import sys
import tempfile

from macholib.bundlediff import (
    DependencySnapshot,
    capture_bundle,
    compare_snapshots,
    main,
    package_identity,
)
from macholib_tests.macho_fixture import (
    MH_DYLIB,
    copy_bundle,
    make_three_library_bundle,
    write_macho,
)

if sys.version_info[:2] <= (2, 6):
    import unittest2 as unittest
else:
    import unittest


class TestBundleIdentity(unittest.TestCase):
    def test_identity_ignores_bundle_root(self):
        one = "/tmp/build-one/App.app"
        two = "/tmp/build-two/App.app"
        self.assertEqual(
            package_identity(one + "/Contents/Frameworks/libA.dylib", one),
            package_identity(two + "/Contents/Frameworks/libA.dylib", two),
        )
        self.assertEqual(
            package_identity(one + "/Contents/MacOS/App", one),
            "Contents/MacOS/App",
        )

    def test_external_paths_keep_absolute_identity(self):
        root = "/tmp/build/App.app"
        self.assertEqual(
            package_identity("/usr/lib/libSystem.B.dylib", root),
            "/usr/lib/libSystem.B.dylib",
        )

    @unittest.skipUnless(hasattr(os, "symlink"), "symlinks are unavailable")
    def test_framework_current_and_concrete_version_share_identity(self):
        tmpdir = tempfile.mkdtemp()
        try:
            root = os.path.join(tmpdir, "App.app")
            versions = os.path.join(
                root,
                "Contents",
                "Frameworks",
                "Foo.framework",
                "Versions",
            )
            os.makedirs(os.path.join(versions, "A"))
            open(os.path.join(versions, "A", "Foo"), "wb").close()
            os.symlink("A", os.path.join(versions, "Current"))
            current = os.path.join(versions, "Current", "Foo")
            concrete = os.path.join(versions, "A", "Foo")
            self.assertEqual(
                package_identity(current, root),
                package_identity(concrete, root),
            )
        finally:
            shutil.rmtree(tmpdir)


class TestThreeLibraryFixture(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.base_root = make_three_library_bundle(os.path.join(self.tmpdir, "one"))
        self.base = capture_bundle(self.base_root)

    def tearDown(self):
        shutil.rmtree(self.tmpdir)

    def test_capture_uses_package_relative_nodes(self):
        self.assertEqual(
            sorted(self.base.nodes),
            [
                "Contents/Frameworks/libA.dylib",
                "Contents/Frameworks/libB.dylib",
                "Contents/Frameworks/libC.dylib",
                "Contents/MacOS/App",
            ],
        )
        self.assertEqual(len(self.base.edges), 4)
        self.assertEqual(self.base.unresolved_edges, [])
        self.assertTrue(
            all(
                edge.target.startswith("Contents/") for edge in self.base.edges.values()
            )
        )

    def test_rpath_references_resolve_from_load_command_evidence(self):
        root = make_three_library_bundle(
            os.path.join(self.tmpdir, "rpath"),
            app_dependencies=[
                "@rpath/libA.dylib",
                "@rpath/libB.dylib",
                "@rpath/libC.dylib",
            ],
        )
        snapshot = capture_bundle(root)
        self.assertEqual(len(snapshot.nodes), 4)
        self.assertEqual(len(snapshot.edges), 4)
        self.assertEqual(snapshot.unresolved_edges, [])
        app_edges = [
            edge
            for edge in snapshot.edges.values()
            if edge.source == "Contents/MacOS/App"
        ]
        self.assertEqual(len(app_edges), 3)
        self.assertTrue(all(edge.reference_kind == "rpath" for edge in app_edges))

    def test_main_executable_rpath_also_resolves_nested_loads(self):
        root = make_three_library_bundle(os.path.join(self.tmpdir, "nested"))
        write_macho(
            os.path.join(root, "Contents", "Frameworks", "libA.dylib"),
            filetype=MH_DYLIB,
            install_name="@rpath/libA.dylib",
            dependencies=["@rpath/libC.dylib"],
        )
        snapshot = capture_bundle(root)
        self.assertEqual(snapshot.unresolved_edges, [])
        nested = [
            edge
            for edge in snapshot.edges.values()
            if edge.source == "Contents/Frameworks/libA.dylib"
        ]
        self.assertEqual(len(nested), 1)
        self.assertEqual(nested[0].target, "Contents/Frameworks/libC.dylib")
        self.assertEqual(nested[0].reference_kind, "rpath")

    def test_root_relocation_is_not_a_content_change(self):
        relocated_root = copy_bundle(
            self.base_root, os.path.join(self.tmpdir, "two", "App.app")
        )
        relocated = capture_bundle(relocated_root)
        diff = compare_snapshots(self.base, relocated)

        self.assertTrue(diff.root_changed)
        self.assertEqual(diff.verdict, "root-relocated")
        self.assertEqual(diff.added_nodes, [])
        self.assertEqual(diff.removed_nodes, [])
        self.assertEqual(diff.added_edges, [])
        self.assertEqual(diff.removed_edges, [])
        self.assertEqual(len(diff.retained_nodes), 4)
        self.assertEqual(len(diff.retained_edges), 4)
        self.assertEqual(len(diff.relocated_nodes), 4)

    def test_one_library_reference_edit_changes_edges_and_nodes(self):
        relocated_root = copy_bundle(
            self.base_root, os.path.join(self.tmpdir, "two", "App.app")
        )
        relocated = capture_bundle(relocated_root)

        shutil.rmtree(os.path.dirname(relocated_root))
        edited_root = make_three_library_bundle(
            os.path.join(self.tmpdir, "two"),
            app_dependencies=[
                "@executable_path/../Frameworks/libA.dylib",
                "@executable_path/../Frameworks/libC.dylib",
                "@executable_path/../Frameworks/libD.dylib",
            ],
            extra_libraries=["libD.dylib"],
        )
        edited = capture_bundle(edited_root)
        diff = compare_snapshots(relocated, edited)

        self.assertFalse(diff.root_changed)
        self.assertTrue(diff.content_changed)
        self.assertEqual(diff.verdict, "changed")
        self.assertEqual(
            [node.identity for node in diff.added_nodes],
            ["Contents/Frameworks/libD.dylib"],
        )
        self.assertEqual(
            [node.identity for node in diff.removed_nodes],
            ["Contents/Frameworks/libB.dylib"],
        )
        self.assertEqual(
            [(edge.source, edge.target) for edge in diff.added_edges],
            [("Contents/MacOS/App", "Contents/Frameworks/libD.dylib")],
        )
        self.assertEqual(
            [(edge.source, edge.target) for edge in diff.removed_edges],
            [("Contents/MacOS/App", "Contents/Frameworks/libB.dylib")],
        )
        text = diff.format_text()
        self.assertIn("Verdict: changed", text)
        self.assertIn("Truly added: 1 nodes, 1 edges", text)


class TestDiffEvidence(unittest.TestCase):
    def test_absolute_reference_rewrite_is_retained(self):
        one = "/tmp/build-one/App.app"
        two = "/tmp/build-two/App.app"
        base = DependencySnapshot(one)
        target = DependencySnapshot(two)
        for snapshot, root in ((base, one), (target, two)):
            app = os.path.join(root, "Contents/MacOS/App")
            library = os.path.join(root, "Contents/Frameworks/libA.dylib")
            snapshot.add_node(app)
            snapshot.add_node(library)
            snapshot.add_edge(
                "Contents/MacOS/App",
                library,
                target_path=library,
                reference_kind="absolute",
            )

        diff = compare_snapshots(base, target)
        self.assertEqual(diff.verdict, "root-relocated")
        self.assertEqual(len(diff.retained_edges), 1)
        self.assertEqual(len(diff.added_edges), 0)
        self.assertEqual(len(diff.changed_references), 1)

    def test_unresolved_edge_is_not_a_true_addition(self):
        root = "/tmp/build/App.app"
        base = DependencySnapshot(root)
        base.add_node("Contents/MacOS/App")
        base.add_unresolved_edge(
            "Contents/MacOS/App",
            "@rpath/libD.dylib",
            reason="no-rpath",
            reference_kind="rpath",
        )

        target = DependencySnapshot(root)
        target.add_node("Contents/MacOS/App")
        target.add_node("Contents/Frameworks/libD.dylib")
        target.add_edge(
            "Contents/MacOS/App",
            "@rpath/libD.dylib",
            target="Contents/Frameworks/libD.dylib",
            reference_kind="rpath",
        )

        diff = compare_snapshots(base, target)
        self.assertEqual(diff.verdict, "inconclusive")
        self.assertEqual(diff.added_edges, [])
        self.assertEqual(diff.added_nodes, [])
        self.assertEqual(len(diff.uncertain_nodes), 1)
        self.assertEqual(len(diff.unresolved_edges), 1)
        self.assertEqual(
            diff.unresolved_edges[0]["comparison_reason"],
            "base-unresolved-target-resolved",
        )

    def test_unresolved_target_does_not_prove_removal(self):
        root = "/tmp/build/App.app"
        base = DependencySnapshot(root)
        base.add_node("Contents/MacOS/App")
        base.add_node("Contents/Frameworks/libD.dylib")
        base.add_edge(
            "Contents/MacOS/App",
            "@rpath/libD.dylib",
            target="Contents/Frameworks/libD.dylib",
            reference_kind="rpath",
        )

        target = DependencySnapshot(root)
        target.add_node("Contents/MacOS/App")
        target.add_unresolved_edge(
            "Contents/MacOS/App",
            "@rpath/libD.dylib",
            reason="no-rpath",
            reference_kind="rpath",
        )

        diff = compare_snapshots(base, target)
        self.assertEqual(diff.removed_edges, [])
        self.assertEqual(diff.removed_nodes, [])
        self.assertEqual(len(diff.uncertain_nodes), 1)
        self.assertEqual(diff.verdict, "inconclusive")

    def test_json_report_has_stable_identity_fields(self):
        one = "/tmp/build-one/App.app"
        two = "/tmp/build-two/App.app"
        base = DependencySnapshot(one)
        target = DependencySnapshot(two)
        for snapshot in (base, target):
            snapshot.add_node("Contents/MacOS/App")
        diff = compare_snapshots(base, target)
        data = json.loads(json.dumps(diff.to_dict()))
        self.assertTrue(data["root_change"]["changed"])
        self.assertEqual(data["retained"]["nodes"][0]["identity"], "Contents/MacOS/App")


class TestCommandLine(unittest.TestCase):
    def test_cli_returns_zero_for_root_relocation_only(self):
        tmpdir = tempfile.mkdtemp()
        try:
            root = make_three_library_bundle(os.path.join(tmpdir, "one"))
            copy_bundle(root, os.path.join(tmpdir, "two", "App.app"))
            output = os.path.join(tmpdir, "report.json")
            exit_code = main(
                [
                    root,
                    os.path.join(tmpdir, "two", "App.app"),
                    "--format",
                    "json",
                    "--output",
                    output,
                ]
            )
            self.assertEqual(exit_code, 0)
            with open(output) as fileobj:
                report = json.load(fileobj)
            self.assertEqual(report["summary"]["verdict"], "root-relocated")
            self.assertEqual(report["summary"]["truly_added_nodes"], 0)
        finally:
            shutil.rmtree(tmpdir)


if __name__ == "__main__":
    unittest.main()
