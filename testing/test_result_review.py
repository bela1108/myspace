from __future__ import annotations

import copy

import pytest

from pluggy import approve_result
from pluggy import HookimplMarker
from pluggy import HookspecMarker
from pluggy import PluggyTeardownRaisedWarning
from pluggy import PluginManager
from pluggy import register_result_review
from pluggy import ResultReview
from pluggy import ResultReviewError
from pluggy import review_result


hookspec = HookspecMarker("review")
hookimpl = HookimplMarker("review")


class KeyPackage:
    def __init__(self, name: str) -> None:
        self.name = name
        self.attachments: list[str] = []

    def add_attachment(self, name: str) -> None:
        self.attachments.append(name)


class FirstResultHooks:
    @hookspec(firstresult=True)
    def publish(self) -> KeyPackage:
        """Return the package which must be published."""


class AllResultsHooks:
    @hookspec
    def publish(self) -> KeyPackage:
        """Return packages which must be published."""


def make_pm(
    *plugins: object,
    hooks: type[FirstResultHooks] | type[AllResultsHooks] = FirstResultHooks,
) -> PluginManager:
    pm = PluginManager("review")
    pm.add_hookspecs(hooks)
    for plugin in plugins:
        pm.register(plugin)
    return pm


class Release:
    @hookimpl
    def publish(self) -> KeyPackage:
        return KeyPackage("invoice")


class ApprovingRelease:
    """A release plugin which reports its own result as reviewed."""

    @hookimpl
    def publish(self) -> KeyPackage:
        package = KeyPackage("invoice")
        approve_result(package)
        return package


def approving_checker(style: str, *, trylast: bool = True) -> type:
    assert style in ("old", "new")
    if style == "old":

        class Checker:
            @hookimpl(hookwrapper=True, trylast=trylast)
            def publish(self):
                outcome = yield
                outcome.approve()

    else:

        class Checker:
            @hookimpl(wrapper=True, trylast=trylast)
            def publish(self):
                package = yield
                assert isinstance(package, KeyPackage)
                review_result(package)
                return package

    return Checker


@pytest.mark.parametrize("checker_style", ["old", "new"])
def test_unchanged_result_is_handed_over(checker_style: str) -> None:
    pm = make_pm(Release(), approving_checker(checker_style)())
    package = pm.hook.publish()
    assert package.name == "invoice"
    assert package.attachments == []


@pytest.mark.parametrize("checker_style", ["old", "new"])
def test_in_place_edit_after_review_is_rejected(checker_style: str) -> None:
    class GenericWrapper:
        @hookimpl(wrapper=True, tryfirst=True)
        def publish(self):
            package = yield
            package.add_attachment("unreviewed")
            return package

    pm = make_pm(Release(), approving_checker(checker_style)(), GenericWrapper())

    with pytest.raises(ResultReviewError, match="modified after review"):
        pm.hook.publish()


def test_replaced_result_after_review_is_rejected() -> None:
    class GenericWrapper:
        @hookimpl(wrapper=True, tryfirst=True)
        def publish(self):
            package = yield
            replacement = copy.deepcopy(package)
            replacement.add_attachment("replacement")
            return replacement

    pm = make_pm(Release(), approving_checker("old")(), GenericWrapper())

    with pytest.raises(ResultReviewError, match="replaced after review"):
        pm.hook.publish()


def test_old_force_result_after_review_is_rejected() -> None:
    class GenericWrapper:
        @hookimpl(hookwrapper=True, tryfirst=True)
        def publish(self):
            outcome = yield
            replacement = copy.deepcopy(outcome.get_result())
            replacement.add_attachment("forced")
            outcome.force_result(replacement)

    pm = make_pm(Release(), approving_checker("old")(), GenericWrapper())

    with pytest.raises(ResultReviewError, match="replaced after review"):
        pm.hook.publish()


def test_approving_a_legitimate_edit_permits_handover() -> None:
    class GenericWrapper:
        @hookimpl(wrapper=True, tryfirst=True)
        def publish(self):
            package = yield
            package.add_attachment("reviewed")
            register_result_review(package)
            return package

    pm = make_pm(Release(), approving_checker("old")(), GenericWrapper())
    package = pm.hook.publish()
    assert package.attachments == ["reviewed"]


def test_old_force_result_then_recheck_permits_handover() -> None:
    class GenericWrapper:
        @hookimpl(hookwrapper=True, tryfirst=True)
        def publish(self):
            outcome = yield
            replacement = KeyPackage("replacement")
            replacement.add_attachment("reviewed")
            outcome.force_result(replacement)
            assert outcome.recheck() is not None

    pm = make_pm(Release(), approving_checker("old")(), GenericWrapper())
    package = pm.hook.publish()
    assert package.name == "replacement"
    assert package.attachments == ["reviewed"]


def test_release_plugin_can_report_its_own_result() -> None:
    class GenericWrapper:
        @hookimpl(wrapper=True, tryfirst=True)
        def publish(self):
            package = yield
            package.add_attachment("unreviewed")
            return package

    pm = make_pm(ApprovingRelease(), GenericWrapper())

    with pytest.raises(ResultReviewError, match="modified after review"):
        pm.hook.publish()


def test_exception_override_stops_publication() -> None:
    class GenericWrapper:
        @hookimpl(wrapper=True, tryfirst=True)
        def publish(self):
            yield
            raise RuntimeError("publication halted")

    pm = make_pm(Release(), approving_checker("old")(), GenericWrapper())

    with pytest.raises(RuntimeError, match="publication halted"):
        pm.hook.publish()


def test_forced_exception_stops_publication() -> None:
    class GenericWrapper:
        @hookimpl(hookwrapper=True, tryfirst=True)
        def publish(self):
            outcome = yield
            outcome.force_exception(RuntimeError("publication halted"))

    pm = make_pm(Release(), approving_checker("old")(), GenericWrapper())

    with pytest.raises(RuntimeError, match="publication halted"):
        pm.hook.publish()


def test_suppressed_exception_needs_a_fresh_review() -> None:
    class RaisingChecker:
        @hookimpl(hookwrapper=True, trylast=True)
        def publish(self):
            outcome = yield
            outcome.approve()
            raise RuntimeError("inner failure")

    class SuppressingWrapper:
        @hookimpl(wrapper=True, tryfirst=True)
        def publish(self):
            try:
                yield
            except RuntimeError:
                return KeyPackage("unreviewed replacement")

    pm = make_pm(Release(), RaisingChecker(), SuppressingWrapper())

    with (
        pytest.warns(PluggyTeardownRaisedWarning),
        pytest.raises(ResultReviewError, match="replaced after review"),
    ):
        pm.hook.publish()


def test_suppressed_exception_can_be_handed_over_after_review() -> None:
    class RaisingChecker:
        @hookimpl(hookwrapper=True, trylast=True)
        def publish(self):
            outcome = yield
            outcome.approve()
            raise RuntimeError("inner failure")

    class SuppressingWrapper:
        @hookimpl(wrapper=True, tryfirst=True)
        def publish(self):
            try:
                yield
            except RuntimeError:
                package = KeyPackage("replacement")
                approve_result(package)
                return package

    pm = make_pm(Release(), RaisingChecker(), SuppressingWrapper())
    with pytest.warns(PluggyTeardownRaisedWarning):
        package = pm.hook.publish()
    assert package.name == "replacement"


def test_unreviewed_calls_keep_their_previous_behaviour() -> None:
    class MutatingWrapper:
        @hookimpl(wrapper=True, tryfirst=True)
        def publish(self):
            package = yield
            package.add_attachment("legacy")
            return package

    pm = make_pm(Release(), MutatingWrapper())
    package = pm.hook.publish()
    assert package.attachments == ["legacy"]


def test_reviewed_list_result_cannot_gain_an_extra_item() -> None:
    class ReleaseOne:
        @hookimpl
        def publish(self) -> KeyPackage:
            return KeyPackage("one")

    class ListChecker:
        @hookimpl(hookwrapper=True, trylast=True)
        def publish(self):
            outcome = yield
            outcome.approve()

    class ListMutator:
        @hookimpl(wrapper=True, tryfirst=True)
        def publish(self):
            packages = yield
            packages.append(KeyPackage("unreviewed"))
            return packages

    pm = make_pm(ReleaseOne(), ListChecker(), ListMutator(), hooks=AllResultsHooks)

    with pytest.raises(ResultReviewError, match="modified after review"):
        pm.hook.publish()


def test_reviews_do_not_leak_between_calls() -> None:
    pm = make_pm(Release(), approving_checker("old")())
    first = pm.hook.publish()
    second = pm.hook.publish()
    assert first is not second
    assert second.attachments == []


def test_review_record_checks_identity_and_contents() -> None:
    package = KeyPackage("invoice")
    review = ResultReview(package)
    assert review.result is package
    assert review.matches(package)

    package.add_attachment("later edit")
    assert not review.matches(package)

    replacement = copy.deepcopy(package)
    assert not review.matches(replacement)
