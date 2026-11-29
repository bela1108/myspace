from __future__ import annotations

import pytest

from dissect.fat.compare import (
    ROOT_CLUSTER,
    CrossCheck,
    DirectoryImage,
    ShortEntry,
    Verdict,
    demo_images,
    first_divergence,
)


def checks_by_parent(checks: list, cluster: int) -> list:
    return [check for check in checks if check.cluster == cluster]


def test_trusted_parent_links() -> None:
    crosscheck = CrossCheck(demo_images())

    assert crosscheck.trusted_parent(3) == ROOT_CLUSTER
    assert crosscheck.trusted_parent(5) == 3
    assert crosscheck.trusted_parent(12) is None


def test_conflicting_claim_shows_both_paths_and_earliest_divergence() -> None:
    crosscheck = CrossCheck(demo_images())
    claims = {check.claimed_parent: check for check in checks_by_parent(crosscheck.check_claims(), 5)}

    # The root listing hand-filled SUBDIR1 directly under the root.
    root_claim = claims[ROOT_CLUSTER]
    assert root_claim.verdict is Verdict.CONFLICT
    assert root_claim.claimed_path == "/SUBDIR1"
    assert root_claim.trusted_path == "/DATA/SUBDIR1"
    assert root_claim.divergence_depth == 1

    # The DATA image claims the same directory, matching its trusted parent link.
    data_claim = claims[3]
    assert data_claim.verdict is Verdict.MATCH
    assert data_claim.claimed_path == "/DATA/SUBDIR1"
    assert data_claim.trusted_path == "/DATA/SUBDIR1"


def test_unobtained_directory_is_unknown_not_fabricated() -> None:
    crosscheck = CrossCheck(demo_images())
    (orphan,) = checks_by_parent(crosscheck.check_claims(), 12)

    assert orphan.verdict is Verdict.UNKNOWN
    assert orphan.claimed_path == "/ORPHAN"
    assert orphan.trusted_parent is None
    assert orphan.trusted_path is None


def test_recursion_into_unobtained_directory_marks_unknown() -> None:
    images = (
        DirectoryImage(ROOT_CLUSTER, (ShortEntry("DEEP", 2, True),)),
        DirectoryImage(
            2,
            (
                ShortEntry(".", 2, True),
                ShortEntry("..", 7, True),
            ),
        ),
    )
    crosscheck = CrossCheck(images)

    lineage, truncated = crosscheck.trusted_lineage(2)
    assert lineage == [7]
    assert truncated

    (claim,) = crosscheck.check_claims()
    assert claim.verdict is Verdict.CONFLICT
    assert claim.claimed_path == "/DEEP"
    assert claim.trusted_path == "/?/<#7>/DEEP"
    assert claim.divergence_depth == 1


def test_trusted_path_of_root_child() -> None:
    crosscheck = CrossCheck(demo_images())

    assert crosscheck.trusted_path(3) == "/DATA"
    assert crosscheck.trusted_path(5) == "/DATA/SUBDIR1"


def test_duplicate_image_identity_rejected() -> None:
    image = DirectoryImage(3, (ShortEntry(".", 3, True),))
    with pytest.raises(ValueError, match="Duplicate image identity"):
        CrossCheck((image, image))


def test_identity_issue_detected() -> None:
    images = (
        DirectoryImage(ROOT_CLUSTER, (ShortEntry("DATA", 3, True),)),
        DirectoryImage(
            3,
            (
                ShortEntry(".", 4, True),
                ShortEntry("..", ROOT_CLUSTER, True),
            ),
        ),
    )
    (issue,) = CrossCheck(images).identity_issues()

    assert issue.identity == 3
    assert issue.dot_cluster == 4


def test_first_divergence() -> None:
    assert first_divergence("/SUBDIR1", "/DATA/SUBDIR1") == 1
    assert first_divergence("/A/B", "/A/C") == 2
    assert first_divergence("/A", "/A/B") == 2


def test_report_lists_conflict_unknown_and_match() -> None:
    report = CrossCheck(demo_images()).format_report()

    assert "CONFLICT  /SUBDIR1" in report
    assert "trusted path: /DATA/SUBDIR1" in report
    assert "earliest divergence at depth 1" in report
    assert "UNKNOWN   /ORPHAN" in report
    assert "MATCH     /DATA/SUBDIR1" in report
