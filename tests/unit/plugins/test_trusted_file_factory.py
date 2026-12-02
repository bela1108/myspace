import io
import os

import fixtures
import testtools

import bandit
from bandit.core import meta_ast
from bandit.core import metrics
from bandit.core import node_visitor
from bandit.plugins import trusted_file_factory


class _CallTestSet:
    def get_tests(self, checktype):
        if checktype == "Call":
            return [trusted_file_factory.trusted_file_factory_permissions]
        return []


class TrustedFileFactoryTests(testtools.TestCase):
    def setUp(self):
        super().setUp()
        self.sample_dir = self.useFixture(fixtures.TempDir()).path

    def _run(self, source, config):
        trusted_file_factory.trusted_file_factory_permissions._config = config
        filename = os.path.join(self.sample_dir, "sample.py")
        data = source.encode("utf-8")
        with open(filename, "wb") as sample:
            sample.write(data)

        visitor = node_visitor.BanditNodeVisitor(
            filename,
            io.BytesIO(data),
            meta_ast.BanditMetaAst(),
            _CallTestSet(),
            True,
            {},
            metrics.Metrics(),
        )
        visitor.process(data)
        return visitor.tester.results

    def _config(self, **overrides):
        config = {"factories": ["sample.secure_open"]}
        config.update(overrides)
        return config

    def test_disabled_without_trusted_factory(self):
        source = """
def secure_open(path, permissions=0o600):
    return path

secure_open("safe.txt", permissions=0o644)
"""
        self.assertEqual([], self._run(source, {}))
        self.assertEqual([], self._run(source, {"factories": []}))

    def test_signature_default_and_explicit_keywords_are_checked(self):
        source = """
def secure_open(path, permissions=0o600):
    return path

secure_open("default.txt")
secure_open("keyword.txt", permissions=0o400)
secure_open("too-open.txt", permissions=0o644)
"""
        results = self._run(source, self._config())
        self.assertEqual(1, len(results))
        self.assertEqual(bandit.HIGH, results[0].severity)
        self.assertEqual(bandit.HIGH, results[0].confidence)
        self.assertEqual(7, results[0].lineno)
        self.assertIn("0o644", results[0].text)

    def test_local_factory_alias_is_resolved(self):
        source = """
def secure_open(path, permissions=0o600):
    return path

make_handle = secure_open
make_handle("alias.txt")
make_handle("unsafe-alias.txt", permissions=0o644)
"""
        results = self._run(source, self._config())
        self.assertEqual(1, len(results))
        self.assertEqual(7, results[0].lineno)
        self.assertIn("secure_open", results[0].text)

    def test_function_local_factory_alias_is_resolved(self):
        source = """
def secure_open(path, permissions=0o600):
    return path

def caller():
    local_factory = secure_open
    local_factory("safe.txt")
    local_factory("unsafe.txt", permissions=0o644)
"""
        results = self._run(source, self._config())
        self.assertEqual(1, len(results))
        self.assertEqual(8, results[0].lineno)
        self.assertEqual(bandit.HIGH, results[0].severity)

    def test_explicit_conversions_are_evaluated(self):
        source = """
import stat

def secure_open(path, permissions=0o600):
    return path

secure_open("int-base.txt", int("600", 8))
secure_open("stat-bits.txt", stat.S_IRUSR | stat.S_IWUSR)
"""
        self.assertEqual([], self._run(source, self._config()))

    def test_dynamic_argument_is_pending_review_at_its_source(self):
        source = """
def secure_open(path, permissions=0o600):
    return path

def load_permissions():
    return 0o644

secure_open("dynamic.txt", permissions=load_permissions())
"""
        results = self._run(source, self._config())
        self.assertEqual(1, len(results))
        self.assertEqual(bandit.LOW, results[0].severity)
        self.assertEqual(bandit.MEDIUM, results[0].confidence)
        self.assertEqual(8, results[0].lineno)
        self.assertIn("Manual review required", results[0].text)
        self.assertIn("sample.py:8:40", results[0].text)
        self.assertIn("load_permissions()", results[0].text)

    def test_dynamic_binding_reports_both_use_and_definition(self):
        source = """
def secure_open(path, permissions=0o600):
    return path

MODE = load_permissions()

secure_open("bound.txt", permissions=MODE)
"""
        results = self._run(source, self._config())
        self.assertEqual(1, len(results))
        self.assertEqual(bandit.LOW, results[0].severity)
        self.assertEqual(7, results[0].lineno)
        self.assertIn("sample.py:7:", results[0].text)
        self.assertIn("bound at", results[0].text)
        self.assertIn("sample.py:5:8", results[0].text)

    def test_keyword_splat_is_pending_review(self):
        source = """
def secure_open(path, permissions=0o600):
    return path

options = {"permissions": 0o600}
secure_open("splat.txt", **options)
"""
        results = self._run(source, self._config())
        self.assertEqual(1, len(results))
        self.assertEqual(bandit.LOW, results[0].severity)
        self.assertEqual(6, results[0].lineno)
        self.assertIn("'**kwargs' may supply", results[0].text)

    def test_missing_argument_and_default_is_pending_review(self):
        source = """
def secure_open(path, permissions):
    return path

secure_open("missing.txt")
"""
        results = self._run(source, self._config())
        self.assertEqual(1, len(results))
        self.assertEqual(bandit.LOW, results[0].severity)
        self.assertEqual(5, results[0].lineno)
        self.assertIn("no 'permissions' argument", results[0].text)
        self.assertIn("sample.py:5:1", results[0].text)

    def test_keyword_only_mode_argument_is_inferred(self):
        source = """
def secure_open(path, *, mode=0o600):
    return path

secure_open("mode.txt", mode=0o644)
"""
        results = self._run(source, self._config())
        self.assertEqual(1, len(results))
        self.assertEqual(bandit.HIGH, results[0].severity)
        self.assertEqual(5, results[0].lineno)
        self.assertIn("'mode'", results[0].text)

    def test_configurable_allowed_modes(self):
        source = """
def secure_open(path, mode=\"r\"):
    return path

secure_open("read.txt", mode="r")
secure_open("write.txt", mode="w")
"""
        config = self._config(
            permission_argument="mode", allowed_modes=["r", "rb"]
        )
        results = self._run(source, config)
        self.assertEqual(1, len(results))
        self.assertEqual(bandit.HIGH, results[0].severity)
        self.assertEqual(6, results[0].lineno)
        self.assertIn("not one of", results[0].text)

    def test_unknown_permission_configuration_is_manual_review(self):
        source = """
def external_factory(path):
    return path

external_factory("opaque.txt")
"""
        config = {"factories": ["sample.external_factory"]}
        results = self._run(source, config)
        self.assertEqual(1, len(results))
        self.assertEqual(bandit.LOW, results[0].severity)
        self.assertIn("no permission argument could be identified", results[0].text)
        self.assertIn("permission_argument", results[0].text)
