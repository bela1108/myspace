import json

import pytest

from webob.negotiation import (
    PUBLIC_DATA_LEVEL,
    NegotiationResult,
    Variant,
    authorized_variants,
    negotiate,
    negotiate_response,
)
from webob.request import Request


def make_request(**headers):
    return Request.blank("/", headers=headers)


@pytest.fixture
def registry():
    return [
        Variant(
            "text/plain",
            language="zh-CN",
            charset="utf-8",
            payload="公开合同文本",
        ),
        Variant(
            "text/html",
            language="zh-CN",
            charset="utf-8",
            payload="<p>公开合同文本</p>",
        ),
        Variant(
            "text/html",
            language="en",
            charset="utf-8",
            payload="<p>public contract</p>",
        ),
        Variant(
            "text/html",
            language="zh-CN",
            charset="gb18030",
            payload="<p>公开合同文本</p>",
        ),
        Variant(
            "text/html",
            language="zh-TW",
            charset="utf-8",
            data_level=1,
            payload="<p>内部合同文本</p>",
        ),
        Variant(
            "application/json",
            language="fr",
            charset="utf-8",
            data_level=2,
            payload='{"contract": "classifie"}',
        ),
    ]


class TestAuthorizedVariants:
    def test_scope_container_filters_by_data_level(self, registry):
        candidates = authorized_variants(registry, {PUBLIC_DATA_LEVEL})
        assert all(c.data_level == PUBLIC_DATA_LEVEL for c in candidates)
        assert len(candidates) == 4

    def test_int_scope_means_levels_up_to_and_including(self, registry):
        candidates = authorized_variants(registry, 1)
        assert [c.data_level for c in candidates] == [0, 0, 0, 0, 1]

    def test_registration_order_is_preserved(self, registry):
        candidates = authorized_variants(registry, {0, 2})
        expected = [registry[0], registry[1], registry[2], registry[3], registry[5]]
        assert candidates == expected

    def test_empty_scope_yields_no_candidates(self, registry):
        assert authorized_variants(registry, set()) == []


class TestSelection:
    def test_combined_mime_language_charset(self, registry):
        request = make_request(
            Accept="text/html",
            **{
                "Accept-Language": "zh-CN",
                "Accept-Charset": "gb18030",
            },
        )
        result = negotiate(request, registry, {0})
        assert result.variant is registry[3]

    def test_mime_quality_dominates(self, registry):
        request = make_request(Accept="text/plain;q=0.9, text/html;q=0.1")
        result = negotiate(request, registry, {0})
        assert result.variant is registry[0]

    def test_language_quality_breaks_ties(self, registry):
        request = make_request(
            Accept="text/html",
            **{"Accept-Language": "en;q=0.9, zh-CN;q=0.1"},
        )
        result = negotiate(request, registry, {0})
        assert result.variant is registry[2]

    def test_tie_broken_by_registration_order(self, registry):
        request = make_request(Accept="text/html", **{"Accept-Language": "zh-CN"})
        result = negotiate(request, registry, {0})
        # registry[1] (utf-8) and registry[3] (gb18030) tie: no
        # Accept-Charset header, so both are fully acceptable and the
        # first registered candidate wins.
        assert result.variant is registry[1]

    def test_wildcard_media_range_matches_all(self, registry):
        request = make_request(Accept="*/*")
        result = negotiate(request, registry, {0})
        assert result.variant is registry[0]

    def test_more_specific_media_range_wins_over_wildcard(self, registry):
        request = make_request(Accept="*/*;q=0.5, text/html;q=0.9")
        result = negotiate(request, registry, {0})
        assert result.variant is registry[1]

    def test_language_wildcard(self, registry):
        request = make_request(
            Accept="text/html", **{"Accept-Language": "fr;q=0.1, *;q=0.8"}
        )
        result = negotiate(request, registry, {0})
        assert result.variant is registry[1]

    def test_charset_wildcard(self, registry):
        request = make_request(
            Accept="text/html",
            **{
                "Accept-Language": "zh-CN",
                "Accept-Charset": "iso-8859-1;q=0.1, *;q=0.5",
            },
        )
        result = negotiate(request, registry, {0})
        assert result.variant is registry[1]

    def test_q_zero_excludes_candidate(self, registry):
        request = make_request(Accept="text/html;q=0, text/*;q=0.5")
        result = negotiate(request, registry, {0})
        assert result.variant is registry[0]

    def test_q_zero_language_excludes_candidate(self):
        variants = [
            Variant("text/plain", language="en", payload="en"),
            Variant("text/plain", language="zh", payload="zh"),
        ]
        request = make_request(**{"Accept-Language": "en;q=0, zh;q=0.5"})
        result = negotiate(request, variants, {0})
        assert result.variant is variants[1]

    def test_no_accept_headers_selects_first_candidate(self, registry):
        result = negotiate(make_request(), registry, {0})
        assert result.variant is registry[0]

    def test_invalid_accept_header_treated_as_absent(self, registry):
        request = make_request(Accept="not a valid accept header ;;")
        result = negotiate(request, registry, {0})
        assert result.variant is registry[0]

    def test_scope_gates_classified_variants(self, registry):
        request = make_request(Accept="application/json", **{"Accept-Language": "fr"})
        low = negotiate(request, registry, {0})
        high = negotiate(request, registry, {0, 1, 2})
        assert low.variant is None
        assert high.variant is registry[5]


class TestLowPrivilegeStability:
    def test_same_candidate_regardless_of_classified_variants(self, registry):
        request = make_request(
            Accept="text/html", **{"Accept-Language": "zh-TW, zh-CN;q=0.8"}
        )
        public_only = [v for v in registry if v.is_public]
        with_classified = negotiate(request, registry, {0})
        without_classified = negotiate(request, public_only, {0})
        assert with_classified.variant is not None
        assert with_classified.variant == without_classified.variant
        assert with_classified.vary == without_classified.vary

    def test_same_rejection_regardless_of_classified_variants(self, registry):
        request = make_request(Accept="application/json")
        public_only = [v for v in registry if v.is_public]
        with_classified = negotiate(request, registry, {0})
        without_classified = negotiate(request, public_only, {0})
        assert with_classified.variant is None
        assert without_classified.variant is None
        assert with_classified.available == without_classified.available
        assert with_classified.vary == without_classified.vary

    def test_rejection_identical_across_scopes(self, registry):
        request = make_request(Accept="image/png")
        low = negotiate(request, registry, {0})
        high = negotiate(request, registry, {0, 1, 2})
        assert low.variant is None and high.variant is None
        assert low.available == high.available
        assert low.to_response().body == high.to_response().body


class TestVary:
    def test_vary_covers_all_negotiated_dimensions(self, registry):
        result = negotiate(make_request(), registry, {0})
        assert result.vary == ("Accept", "Accept-Language", "Accept-Charset")

    def test_vary_omits_charset_when_no_candidate_declares_one(self):
        variants = [Variant("text/plain", language="en", payload="x")]
        result = negotiate(make_request(), variants, {0})
        assert result.vary == ("Accept", "Accept-Language")

    def test_vary_omits_language_when_no_candidate_declares_one(self):
        variants = [Variant("text/plain", charset="utf-8", payload="x")]
        result = negotiate(make_request(), variants, {0})
        assert result.vary == ("Accept", "Accept-Charset")

    def test_vary_empty_when_no_candidates(self, registry):
        result = negotiate(make_request(), registry, set())
        assert result.vary == ()

    def test_vary_ignores_classified_variants(self, registry):
        # The classified variants must not affect a low-privilege Vary.
        result = negotiate(make_request(), registry, {0})
        public_only = [v for v in registry if v.is_public]
        assert result.vary == negotiate(make_request(), public_only, {0}).vary


class TestRejection:
    def test_rejection_lists_only_public_variants(self, registry):
        request = make_request(Accept="image/png")
        result = negotiate(request, registry, {0, 1, 2})
        assert result.variant is None
        assert result.available == tuple(v for v in registry if v.is_public)

    def test_rejection_response_is_406_with_public_listing(self, registry):
        request = make_request(Accept="image/png")
        response = negotiate(request, registry, {0, 1, 2}).to_response()
        assert response.status_code == 406
        body = json.loads(response.body.decode("utf-8"))
        assert body["error"] == "Not Acceptable"
        assert body["available"] == [
            {
                "media_type": v.media_type,
                "language": v.language,
                "charset": v.charset,
            }
            for v in registry
            if v.is_public
        ]
        assert "zh-TW" not in response.text
        assert "classifie" not in response.text

    def test_rejection_response_carries_vary(self, registry):
        request = make_request(Accept="image/png")
        response = negotiate(request, registry, {0}).to_response()
        assert response.vary == ("Accept", "Accept-Language", "Accept-Charset")

    def test_rejection_when_nothing_authorized(self, registry):
        result = negotiate(make_request(), registry, set())
        assert not result.acceptable
        response = result.to_response()
        assert response.status_code == 406
        assert "Vary" not in response.headers


class TestSuccessResponse:
    def test_response_carries_variant_metadata(self, registry):
        request = make_request(
            Accept="text/html",
            **{
                "Accept-Language": "zh-CN",
                "Accept-Charset": "gb18030",
            },
        )
        response = negotiate(request, registry, {0}).to_response()
        assert response.status_code == 200
        assert response.content_type == "text/html"
        assert response.charset == "gb18030"
        assert response.content_language == ("zh-CN",)
        assert response.vary == ("Accept", "Accept-Language", "Accept-Charset")

    def test_str_payload_encoded_with_variant_charset(self):
        variants = [Variant("text/plain", charset="gb18030", payload="合同")]
        response = negotiate(make_request(), variants, {0}).to_response()
        assert response.body == "合同".encode("gb18030")

    def test_bytes_payload_served_as_is(self):
        variants = [Variant("application/pdf", payload=b"%PDF-1.4")]
        response = negotiate(make_request(), variants, {0}).to_response()
        assert response.body == b"%PDF-1.4"
        assert response.content_language is None

    def test_none_payload_gives_empty_body(self):
        variants = [Variant("text/plain")]
        response = negotiate(make_request(), variants, {0}).to_response()
        assert response.body == b""

    def test_negotiate_response_shortcut(self, registry):
        request = make_request(Accept="text/plain")
        response = negotiate_response(request, registry, {0})
        assert response.status_code == 200
        assert response.text == "公开合同文本"


class TestResultObject:
    def test_acceptable_property(self, registry):
        result = negotiate(make_request(), registry, {0})
        assert result.acceptable
        rejected = negotiate(make_request(Accept="image/png"), registry, {0})
        assert not rejected.acceptable

    def test_repr(self, registry):
        result = negotiate(make_request(), registry, {0})
        assert "NegotiationResult(" in repr(result)

    def test_result_attributes_are_tuples(self):
        result = NegotiationResult(None, ["Accept"], [])
        assert result.vary == ("Accept",)
        assert result.available == ()


class TestVariant:
    def test_defaults(self):
        variant = Variant("text/plain")
        assert variant.language is None
        assert variant.charset is None
        assert variant.data_level == PUBLIC_DATA_LEVEL
        assert variant.payload is None
        assert variant.is_public

    def test_classified_variant_is_not_public(self):
        variant = Variant("text/plain", data_level=3)
        assert not variant.is_public

    def test_language_neutral_variant_matches_any_language(self):
        variants = [
            Variant("text/plain", language=None, payload="neutral"),
            Variant("text/plain", language="en", payload="english"),
        ]
        request = make_request(**{"Accept-Language": "fr"})
        result = negotiate(request, variants, {0})
        # "en" does not match "fr"; the language-neutral variant does.
        assert result.variant is variants[0]

    def test_charset_free_variant_ignores_accept_charset(self):
        variants = [Variant("application/json", payload="{}")]
        request = make_request(**{"Accept-Charset": "utf-16"})
        result = negotiate(request, variants, {0})
        assert result.variant is variants[0]
