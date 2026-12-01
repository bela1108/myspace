#!/usr/bin/env python

from __future__ import (
    absolute_import,
    division,
    print_function,
    unicode_literals,
)

import unittest

import dlint


class TestBadConfigCertVerificationUse(dlint.test.base.BaseTest):
    """Defensive regressions for configuration-sourced certificate verification.

    The team builds a local HTTP client from layered configuration and only an
    explicitly approved strict verification mode may reach the release
    directory. These tests lock DUO139's provenance tracking across the three
    indirection shapes -- construction defaults, decorator injection, and
    local assignment -- and assert that diagnostics are anchored at the
    configuration source rather than the downstream call site.
    """

    def _lint(self, source):
        python_node = self.get_ast_node(source)
        linter = dlint.linters.BadConfigCertVerificationUseLinter()
        linter.visit(python_node)
        return linter.get_results()

    def _result(self, lineno, col_offset):
        return dlint.linters.base.Flake8Result(
            lineno=lineno,
            col_offset=col_offset,
            message=dlint.linters.BadConfigCertVerificationUseLinter._error_tmpl,
        )

    def test_rule_is_registered_with_unique_code(self):
        linter_class = dlint.linters.BadConfigCertVerificationUseLinter

        assert linter_class in dlint.linters.ALL
        assert linter_class._code == 'DUO139'

        codes = [linter._code for linter in dlint.linters.ALL]
        assert len(codes) == len(set(codes))
        assert codes.count('DUO139') == 1

    def test_multi_visitor_dispatch_reports_source(self):
        # The flake8 extension runs every linter through MultiNodeVisitor, which
        # shares one AST and namespace. DUO139's module-level provenance pass
        # must still run and anchor the single ungrounded look-alike source.
        python_node = self.get_ast_node(
            """
            import requests

            RELEASE_LAYER = {
                "tls": {
                    "verify": True,
                },
            }

            TEAM_LAYER = {
                "tls": {
                    "verify": UNGROUNDED_TLS_VERIFY,
                },
            }

            def release_fetch(url):
                return requests.get(url, verify=RELEASE_LAYER["tls"]["verify"])

            def team_fetch(url):
                verify_mode = TEAM_LAYER["tls"]["verify"]
                return requests.get(url, verify=verify_mode)
            """
        )

        instances = [linter_class() for linter_class in dlint.linters.ALL]
        duo139 = next(
            linter for linter in instances if linter._code == 'DUO139'
        )
        dlint.multi.MultiNodeVisitor(instances).visit(python_node)

        assert duo139.get_results() == [self._result(12, 8)]

    def test_construction_time_default_points_at_config_source(self):
        # The constructor defaults ``verify`` to a layered config entry. The
        # unsafe mode is introduced at the configuration layer, so the
        # diagnostic must point at the ``"certificate_verify"`` source entry
        # (line 5, column 4), not at the ``requests.get`` call on line 13.
        results = self._lint(
            """
            import requests

            release_layer = {
                "certificate_verify": False,
            }

            class LocalHttpClient(object):
                def __init__(self, verify=release_layer["certificate_verify"]):
                    self.verify = verify

                def get(self, url):
                    return requests.get(url, verify=self.verify)
            """
        )

        assert results == [self._result(5, 4)]

    def test_decorator_injection_points_at_config_source(self):
        # The decorator factory wrapper injects ``kwargs["verify"]`` from a
        # config entry whose value cannot be grounded to an approved strict
        # mode. The finding anchors at the config entry (line 6, column 4).
        results = self._lint(
            """
            import functools
            import requests

            injected_config = {
                "verify": UPSTREAM_LAYER_VERIFY,
            }

            def inject_verify(func):
                @functools.wraps(func)
                def wrapper(*args, **kwargs):
                    kwargs["verify"] = injected_config["verify"]
                    return func(*args, **kwargs)
                return wrapper

            @inject_verify
            def fetch(url, **kwargs):
                return requests.get(url, **kwargs)
            """
        )

        assert results == [self._result(6, 4)]

    def test_local_assignment_alias_points_at_config_source(self):
        # A local alias copies a layered config entry into the call. The
        # diagnostic follows the alias back to the ``"tls_verify"`` dict key
        # (line 4, column 15).
        results = self._lint(
            """
            import requests

            TEAM_CONFIG = {"tls_verify": False}

            def fetch(url):
                verify_mode = TEAM_CONFIG["tls_verify"]
                return requests.get(url, verify=verify_mode)
            """
        )

        assert results == [self._result(4, 15)]

    def test_local_assignment_unsafe_value_points_at_assignment(self):
        # When the local assignment itself declares the disabled mode, the
        # assignment target is the source that must be reviewed (line 5,
        # column 4). DUO123 cannot see through the ``verify`` alias.
        results = self._lint(
            """
            import requests

            def fetch(url):
                verify = False
                return requests.get(url, verify=verify)
            """
        )

        assert results == [self._result(5, 4)]

    def test_strict_default_with_explicit_source_passes(self):
        # An explicit strict default (``True``) traceable through the
        # constructor parameter default and a local alias is an approved
        # source and must produce no DUO139 diagnostic.
        results = self._lint(
            """
            import requests

            APPROVED_RELEASE_CONFIG = {"verify": True}

            class ApprovedClient(object):
                def __init__(self, config=APPROVED_RELEASE_CONFIG):
                    self.verify = config["verify"]

                def get(self, url):
                    return requests.get(url, verify=self.verify)

            def approved_fetch(url):
                verify_mode = APPROVED_RELEASE_CONFIG["verify"]
                return requests.get(url, verify=verify_mode)
            """
        )

        assert results == []

    def test_strict_decorator_injection_with_explicit_source_passes(self):
        # The decorator injection shape is also safe when the injected config
        # source terminates at an explicit strict literal.
        results = self._lint(
            """
            import functools
            import requests

            APPROVED_DECORATOR_CONFIG = {"verify": True}

            def inject_approved_verify(func):
                @functools.wraps(func)
                def wrapper(*args, **kwargs):
                    kwargs["verify"] = APPROVED_DECORATOR_CONFIG["verify"]
                    return func(*args, **kwargs)
                return wrapper

            @inject_approved_verify
            def fetch(url, **kwargs):
                return requests.get(url, **kwargs)
            """
        )

        assert results == []

    def test_same_named_configs_are_distinguished_by_source_basis(self):
        # Two layered configs expose the same nested key path
        # (``tls`` -> ``verify``). The release layer resolves to explicit
        # ``True`` and passes; the look-alike team layer resolves to an
        # ungrounded name and must leave exactly one missing-basis diagnostic
        # anchored at that second source entry (line 12, column 8). The
        # approved source on line 6 and both call sites must not be reported.
        results = self._lint(
            """
            import requests

            RELEASE_LAYER = {
                "tls": {
                    "verify": True,
                },
            }

            TEAM_LAYER = {
                "tls": {
                    "verify": UNGROUNDED_TLS_VERIFY,
                },
            }

            def release_fetch(url):
                return requests.get(url, verify=RELEASE_LAYER["tls"]["verify"])

            def team_fetch(url):
                verify_mode = TEAM_LAYER["tls"]["verify"]
                return requests.get(url, verify=verify_mode)
            """
        )

        assert results == [self._result(12, 8)]

    def test_urllib3_cert_reqs_alias_points_at_local_source(self):
        # The same provenance gap exists for urllib3 ``cert_reqs``: a local
        # alias to ``ssl.CERT_NONE`` is invisible to DUO132's literal
        # predicates, so DUO139 anchors the finding at the assignment.
        results = self._lint(
            """
            import ssl
            import urllib3

            def fetch():
                cert_mode = ssl.CERT_NONE
                return urllib3.PoolManager(cert_reqs=cert_mode)
            """
        )

        assert results == [self._result(6, 4)]

    def test_direct_call_site_literals_remain_with_existing_rules(self):
        # Direct literal/imported-cert call-site syntax is owned by DUO123
        # and DUO132; DUO139 must not duplicate those diagnostics.
        results_requests = self._lint(
            """
            import requests

            requests.get(url, verify=False)
            requests.get(url, verify=True)
            """
        )
        assert results_requests == []

        results_urllib3 = self._lint(
            """
            import ssl
            import urllib3
            from ssl import CERT_NONE

            urllib3.PoolManager(cert_reqs="CERT_NONE")
            urllib3.PoolManager(cert_reqs=ssl.CERT_NONE)
            urllib3.PoolManager(cert_reqs=CERT_NONE)
            urllib3.PoolManager(cert_reqs="CERT_REQUIRED")
            """
        )
        assert results_urllib3 == []


if __name__ == "__main__":
    unittest.main()
