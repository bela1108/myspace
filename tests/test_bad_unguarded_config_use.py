#!/usr/bin/env python

from __future__ import (
    absolute_import,
    division,
    print_function,
    unicode_literals,
)

import unittest

import dlint


def unguarded_message(category, linter_class=None):
    linter_class = (
        linter_class or dlint.linters.BadUnguardedConfigUseLinter
    )
    return linter_class._error_tmpl.format(
        factory=linter_class.factory_name,
        guard=linter_class.guard_name,
        category=category,
    )


def guard_message(category, linter_class=None):
    linter_class = (
        linter_class or dlint.linters.BadUnguardedConfigUseLinter
    )
    return linter_class._guard_error_tmpl.format(
        factory=linter_class.factory_name,
        guard=linter_class.guard_name,
        category=category,
    )


class FictionalSettingsLinter(dlint.linters.BadUnguardedConfigUseLinter):
    factory_name = 'build_run_settings'
    guard_name = 'enable_internal_review'


class TestBadUnguardedConfigUse(dlint.test.base.BaseTest):

    def test_empty(self):
        python_node = self.get_ast_node(
            """
            """
        )

        linter = dlint.linters.BadUnguardedConfigUseLinter()
        linter.visit(python_node)

        result = linter.get_results()
        expected = []

        assert result == expected

    def test_default_unguarded(self):
        python_node = self.get_ast_node(
            """
            config = make_review_config()
            run_review(config)
            """
        )

        linter = dlint.linters.BadUnguardedConfigUseLinter()
        linter.visit(python_node)

        result = linter.get_results()
        expected = [
            dlint.linters.base.Flake8Result(
                lineno=2,
                col_offset=9,
                message=unguarded_message('factory default')
            )
        ]

        assert result == expected

    def test_default_guarded(self):
        python_node = self.get_ast_node(
            """
            config = make_review_config()
            config.enable_internal_review()
            run_review(config)
            """
        )

        linter = dlint.linters.BadUnguardedConfigUseLinter()
        linter.visit(python_node)

        result = linter.get_results()
        expected = []

        assert result == expected

    def test_explicit_override_unguarded(self):
        python_node = self.get_ast_node(
            """
            config = make_review_config(internal_review=False)
            run_review(config)
            """
        )

        linter = dlint.linters.BadUnguardedConfigUseLinter()
        linter.visit(python_node)

        result = linter.get_results()
        expected = [
            dlint.linters.base.Flake8Result(
                lineno=2,
                col_offset=9,
                message=unguarded_message('explicit override')
            )
        ]

        assert result == expected

    def test_explicit_override_guarded(self):
        python_node = self.get_ast_node(
            """
            config = make_review_config(internal_review=False)
            config.enable_internal_review()
            run_review(config)
            """
        )

        linter = dlint.linters.BadUnguardedConfigUseLinter()
        linter.visit(python_node)

        result = linter.get_results()
        expected = []

        assert result == expected

    def test_imported_factory_not_shadowed(self):
        python_node = self.get_ast_node(
            """
            from review import make_review_config

            config = make_review_config()
            config.enable_internal_review()
            run_review(config)
            """
        )

        linter = dlint.linters.BadUnguardedConfigUseLinter()
        linter.visit(python_node)

        result = linter.get_results()
        expected = []

        assert result == expected

    def test_function_scope_shadowing(self):
        python_node = self.get_ast_node(
            """
            def generate():
                make_review_config = load_team_factory()
                config = make_review_config()
                config.enable_internal_review()
                run_review(config)
            """
        )

        linter = dlint.linters.BadUnguardedConfigUseLinter()
        linter.visit(python_node)

        result = linter.get_results()
        expected = [
            dlint.linters.base.Flake8Result(
                lineno=5,
                col_offset=4,
                message=guard_message('shadowed')
            )
        ]

        assert result == expected

    def test_module_scope_shadowing(self):
        python_node = self.get_ast_node(
            """
            make_review_config = load_team_factory()
            config = make_review_config()
            config.enable_internal_review()
            """
        )

        linter = dlint.linters.BadUnguardedConfigUseLinter()
        linter.visit(python_node)

        result = linter.get_results()
        expected = [
            dlint.linters.base.Flake8Result(
                lineno=4,
                col_offset=0,
                message=guard_message('shadowed')
            )
        ]

        assert result == expected

    def test_wrapper_default_unguarded(self):
        python_node = self.get_ast_node(
            """
            def get_config():
                return make_review_config()

            config = get_config()
            run_review(config)
            """
        )

        linter = dlint.linters.BadUnguardedConfigUseLinter()
        linter.visit(python_node)

        result = linter.get_results()
        expected = [
            dlint.linters.base.Flake8Result(
                lineno=5,
                col_offset=9,
                message=unguarded_message('factory default via wrapper')
            )
        ]

        assert result == expected

    def test_wrapper_default_guarded(self):
        python_node = self.get_ast_node(
            """
            def get_config():
                'Build the review config.'
                return make_review_config()

            config = get_config()
            config.enable_internal_review()
            run_review(config)
            """
        )

        linter = dlint.linters.BadUnguardedConfigUseLinter()
        linter.visit(python_node)

        result = linter.get_results()
        expected = []

        assert result == expected

    def test_wrapper_explicit_override_unguarded(self):
        python_node = self.get_ast_node(
            """
            def get_config():
                return make_review_config(internal_review=False)

            config = get_config()
            run_review(config)
            """
        )

        linter = dlint.linters.BadUnguardedConfigUseLinter()
        linter.visit(python_node)

        result = linter.get_results()
        expected = [
            dlint.linters.base.Flake8Result(
                lineno=5,
                col_offset=9,
                message=unguarded_message('explicit override via wrapper')
            )
        ]

        assert result == expected

    def test_non_wrapper_function_not_tracked(self):
        python_node = self.get_ast_node(
            """
            def get_config():
                config = make_review_config()
                config.enable_internal_review()
                return config

            config = get_config()
            run_review(config)
            """
        )

        linter = dlint.linters.BadUnguardedConfigUseLinter()
        linter.visit(python_node)

        result = linter.get_results()
        expected = []

        assert result == expected

    def test_unknown_provenance_guard_call(self):
        python_node = self.get_ast_node(
            """
            config = load_shared_config()
            config.enable_internal_review()
            run_review(config)
            """
        )

        linter = dlint.linters.BadUnguardedConfigUseLinter()
        linter.visit(python_node)

        result = linter.get_results()
        expected = [
            dlint.linters.base.Flake8Result(
                lineno=3,
                col_offset=0,
                message=guard_message('unknown')
            )
        ]

        assert result == expected

    def test_reassignment_clears_provenance(self):
        python_node = self.get_ast_node(
            """
            config = make_review_config()
            config = load_shared_config()
            config.enable_internal_review()
            """
        )

        linter = dlint.linters.BadUnguardedConfigUseLinter()
        linter.visit(python_node)

        result = linter.get_results()
        expected = [
            dlint.linters.base.Flake8Result(
                lineno=4,
                col_offset=0,
                message=guard_message('unknown')
            )
        ]

        assert result == expected

    def test_nested_scope_is_conservative(self):
        python_node = self.get_ast_node(
            """
            config = make_review_config()

            def run():
                config.enable_internal_review()
            """
        )

        linter = dlint.linters.BadUnguardedConfigUseLinter()
        linter.visit(python_node)

        result = linter.get_results()
        expected = [
            dlint.linters.base.Flake8Result(
                lineno=2,
                col_offset=9,
                message=unguarded_message('factory default')
            ),
            dlint.linters.base.Flake8Result(
                lineno=5,
                col_offset=4,
                message=guard_message('unknown')
            )
        ]

        assert result == expected

    def test_custom_factory_and_guard(self):
        python_node = self.get_ast_node(
            """
            settings = build_run_settings()
            run_review(settings)
            """
        )

        linter = FictionalSettingsLinter()
        linter.visit(python_node)

        result = linter.get_results()
        expected = [
            dlint.linters.base.Flake8Result(
                lineno=2,
                col_offset=11,
                message=unguarded_message(
                    'factory default',
                    linter_class=FictionalSettingsLinter,
                )
            )
        ]

        assert result == expected

    def test_demo_identical_looking_names(self):
        # Two generation scripts with fictional settings. Both contain the
        # exact same line `settings.enable_internal_review()`, but only the
        # one in generate_report_alpha provably guards the config about to
        # be reviewed: generate_report_beta rebinds the factory name in its
        # local scope, so its guard call hits a different object.
        python_node = self.get_ast_node(
            """
            def generate_report_alpha():
                settings = build_run_settings()
                settings.enable_internal_review()
                run_review(settings)

            def generate_report_beta():
                build_run_settings = load_team_factory()
                settings = build_run_settings()
                settings.enable_internal_review()
                run_review(settings)
            """
        )

        linter = FictionalSettingsLinter()
        linter.visit(python_node)

        result = linter.get_results()
        expected = [
            dlint.linters.base.Flake8Result(
                lineno=10,
                col_offset=4,
                message=guard_message(
                    'shadowed',
                    linter_class=FictionalSettingsLinter,
                )
            )
        ]

        assert result == expected


if __name__ == "__main__":
    unittest.main()
