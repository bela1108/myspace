import re

from bleach import clean
from bleach.srcset import (
    DEFAULT_DESCRIPTOR,
    SrcsetApprovalPolicy,
    parse_srcset,
    serialize_srcset,
)


TAGS = {"img"}

#: Local attachment manifest: two approved derived sizes plus an
#: individually approved fallback image
MANIFEST = [
    ("/attachments/cat-480.jpg", "480w"),
    ("/attachments/cat-960.jpg", "960w"),
    ("/attachments/cat-480.jpg", None),
]


def get_policy(approvals=MANIFEST):
    return SrcsetApprovalPolicy(approvals)


def clean_img(text, policy):
    return clean(text, tags=TAGS, attributes={"img": policy})


def get_srcset(html):
    match = re.search('srcset="([^"]*)"', html)
    return match.group(1) if match else None


def test_parse_srcset():
    assert parse_srcset("a.jpg 480w, b.jpg 960w") == [
        ("a.jpg", "480w"),
        ("b.jpg", "960w"),
    ]


def test_parse_srcset_normalizes_bare_candidate():
    assert parse_srcset("a.jpg") == [("a.jpg", DEFAULT_DESCRIPTOR)]


def test_serialize_round_trip():
    candidates = [("a.jpg", "480w"), ("b.jpg", "2x")]
    assert parse_srcset(serialize_srcset(candidates)) == candidates


SRCSET_THREE_CANDIDATES = (
    "/attachments/cat-480.jpg 480w, "
    "/attachments/cat-960.jpg 960w, "
    "/attachments/cat-1440.jpg 1440w"
)


def test_unregistered_candidate_is_dropped():
    """Only approved derived images make it into the final srcset"""
    policy = get_policy()
    text = (
        '<img src="/attachments/cat-480.jpg" srcset="' + SRCSET_THREE_CANDIDATES + '">'
    )
    result = clean_img(text, policy)
    assert result == (
        '<img src="/attachments/cat-480.jpg" '
        'srcset="/attachments/cat-480.jpg 480w, '
        '/attachments/cat-960.jpg 960w">'
    )


def test_every_delivered_candidate_has_an_approval_record():
    """Every candidate in the delivered srcset exists in the manifest"""
    policy = get_policy()
    text = (
        '<img src="/attachments/cat-480.jpg" srcset="' + SRCSET_THREE_CANDIDATES + '">'
    )
    delivered = parse_srcset(get_srcset(clean_img(text, policy)))
    assert delivered
    for candidate in delivered:
        assert candidate in policy.approved_candidates


def test_clean_serialize_reread_agree_on_final_set():
    """Cleaning, re-serializing and re-reading agree on the final set"""
    policy = get_policy()
    text = (
        '<img src="/attachments/cat-480.jpg" srcset="' + SRCSET_THREE_CANDIDATES + '">'
    )
    once = clean_img(text, policy)
    twice = clean_img(once, policy)
    assert once == twice
    assert parse_srcset(get_srcset(twice)) == parse_srcset(get_srcset(once))


def test_conflicting_descriptors_drop_srcset_but_keep_fallback():
    """Conflicting descriptors drop the whole srcset attribute, but the
    individually approved fallback image is preserved"""
    policy = get_policy(
        [
            ("/attachments/cat-480.jpg", "480w"),
            ("/attachments/cat-480@2x.jpg", "480w"),
            ("/attachments/cat-480.jpg", None),
        ]
    )
    text = (
        '<img src="/attachments/cat-480.jpg" '
        'srcset="/attachments/cat-480.jpg 480w, '
        '/attachments/cat-480@2x.jpg 480w">'
    )
    result = clean_img(text, policy)
    assert result == '<img src="/attachments/cat-480.jpg">'
    # Re-cleaning the result keeps the approved fallback stable
    assert clean_img(result, policy) == result


def test_unapproved_fallback_is_dropped():
    policy = get_policy()
    text = (
        '<img src="/attachments/cat-1440.jpg" srcset="/attachments/cat-480.jpg 480w">'
    )
    assert clean_img(text, policy) == ('<img srcset="/attachments/cat-480.jpg 480w">')


def test_no_approved_candidates_drops_srcset():
    policy = get_policy()
    text = '<img srcset="/attachments/cat-1440.jpg 1440w">'
    assert clean_img(text, policy) == "<img>"
