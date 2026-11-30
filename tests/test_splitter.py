import re

import pytest

import bleach
from bleach import Cleaner


TAGS = {"p", "a", "b", "em", "strong"}
ATTRS = {"a": ["href", "title"]}
ENTITY_RE = re.compile(r"&(?:#[0-9]+|#[xX][0-9A-Fa-f]+|[A-Za-z][A-Za-z0-9]*);")


def make_cleaner():
    return Cleaner(tags=TAGS, attributes=ATTRS)


def assert_publishable(result, budget):
    cleaner = make_cleaner()
    for segment in result:
        assert isinstance(segment, str)
        assert len(segment.encode("utf-8")) <= budget
        assert segment.byte_length <= budget
        # Re-cleaning the segment must be a fixed point.  This catches an
        # unclosed tag, a cut attribute, or an anchor whose state crossed the
        # split boundary.
        assert cleaner.clean(segment) == segment
        # A bare ``&`` or a partial entity must never survive publication.
        assert segment.count("&") == len(ENTITY_RE.findall(segment))

    delivered = "".join(segment.text for segment in result)
    assert delivered + result.remaining_text == bleach.visible_text(
        "".join(result) + result.remaining, tags=TAGS, attributes=ATTRS
    )


def test_closing_tags_count_toward_utf8_budget():
    result = bleach.split_clean("<p>你好世界</p>", 10, tags=TAGS, attributes=ATTRS)

    assert [str(segment) for segment in result] == ["<p>你</p>", "<p>好</p>"]
    assert [segment.byte_length for segment in result] == [10, 10]
    assert result.remaining == "<p>世界</p>"
    assert result.remaining_text == "世界"
    assert result.remaining_range == range(2, 4)
    assert result.complete is False
    assert_publishable(result, 10)


def test_entity_is_atomic_and_visible_offsets_stay_aligned():
    result = bleach.split_clean(
        "<p>a&amp;b&nbsp;c</p>", 12, tags=TAGS, attributes=ATTRS
    )

    assert [str(segment) for segment in result] == ["<p>a</p>", "<p>&amp;</p>"]
    assert result.remaining == "<p>b&nbsp;c</p>"
    assert result.remaining_text == "b\u00a0c"
    assert result.remaining_range == range(2, 5)
    assert_publishable(result, 12)


def test_multibyte_and_emoji_clusters_are_not_cut():
    result = bleach.split_clean(
        "<p>中文😀测试</p>", 10, tags=TAGS, attributes=ATTRS
    )

    for segment in result:
        segment.encode("utf-8").decode("utf-8")
        assert len(segment.encode("utf-8")) <= 10
    assert "😀" in result.remaining_text or any("😀" in s.text for s in result)
    assert_publishable(result, 10)


def test_nested_links_are_reparsed_independently():
    html = (
        '<p>前 <a href="http://a">外 '
        '<a href="http://b">内文</a> 尾</a> 后</p>'
    )
    result = bleach.split_clean(html, 40, tags=TAGS, attributes=ATTRS)

    assert result.remaining_text == " 后"
    assert "".join(segment.text for segment in result) + result.remaining_text == (
        "前 外 内文 尾 后"
    )
    for segment in result:
        assert segment.count("<a ") == segment.count("</a>")
        assert not segment.startswith("</a>")
        assert make_cleaner().clean(segment) == segment
    assert_publishable(result, 40)


def test_split_inside_anchor_closes_and_reopens_it():
    html = '<a href="http://a" title="t">一个很长的链接文本</a>'
    result = bleach.split_clean(html, 40, tags=TAGS, attributes=ATTRS)

    assert len(result) == 2
    for segment in result:
        assert segment.count("<a ") == segment.count("</a>")
        assert 'title="t"' in segment
    assert_publishable(result, 40)


def test_broken_attributes_never_reach_a_segment():
    html = (
        '<p><a href="http://a" title="kept whole">'
        "链接文字不能出现在半个属性里</a></p>"
    )
    result = bleach.split_clean(html, 45, tags=TAGS, attributes=ATTRS)

    for segment in result:
        if "<a " in segment:
            assert 'href="http://a"' in segment
            assert 'title="kept whole"' in segment
    assert_publishable(result, 45)


def test_same_policy_is_used_for_every_segment():
    html = '<p>ok<script>alert(1)</script> &amp; tail</p>'
    result = bleach.split_clean(html, 18, tags={"p"}, attributes={})
    cleaner = Cleaner(tags={"p"}, attributes={})

    assert all(cleaner.clean(segment) == segment for segment in result)
    assert all("script" not in segment for segment in result)
    assert all(len(segment.encode("utf-8")) <= 18 for segment in result)


def test_too_small_budget_returns_minimum_and_remaining_range():
    result = bleach.split_clean("<p>中</p>", 2, tags={"p"}, attributes={})

    assert list(result) == []
    assert result.minimum == "中"
    assert result.minimum_bytes == 3
    assert result.minimum_range == range(0, 1)
    assert result.remaining == "<p>中</p>"
    assert result.remaining_range == range(0, 1)
    assert result.budget_sufficient is False
    assert result.complete is False


def test_degraded_part_is_delivered_when_tags_do_not_fit():
    result = bleach.split_clean("<p>中</p>", 3, tags={"p"}, attributes={})

    assert [str(segment) for segment in result] == ["中"]
    assert result[0].degraded is True
    assert result.complete is True
    assert result.remaining_range == range(1, 1)


def test_parts_limit_and_tuple_helper():
    html = "<p>abcdefgh</p>"
    result = bleach.split_clean(html, 10, parts=1, tags={"p"}, attributes={})
    segments, remaining = bleach.split_with_remainder(
        html, 10, parts=1, tags={"p"}, attributes={}
    )

    assert len(result) == 1
    assert segments == list(result)
    assert remaining == result.remaining


@pytest.mark.parametrize(
    "html,budget",
    [
        ("<p>你好世界</p>", 10),
        ("<p>a&amp;b&nbsp;c</p>", 12),
        ('<p>前 <a href="http://a">外 <a href="http://b">内文</a></a> 后</p>', 40),
    ],
)
def test_budget_is_never_exceeded(html, budget):
    result = bleach.split_clean(html, budget, tags=TAGS, attributes=ATTRS)
    assert_publishable(result, budget)


def test_cleaner_methods_share_policy():
    cleaner = Cleaner(tags={"p"}, attributes={})
    result = cleaner.split("<p>abcdef</p>", 10)

    assert cleaner.project("<p>abcdef</p>", 10) == result
    assert cleaner.clean_split("<p>abcdef</p>", 10) == result
    assert all(cleaner.clean(segment) == segment for segment in result)
