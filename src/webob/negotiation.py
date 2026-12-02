"""
Authorization-scoped server-driven content negotiation.

This module is a server-side adaptation entry point built on top of the
Accept* header parsers in :mod:`webob.acceptparse`. It is meant for
services that expose the same resource (for example, the text of a
contract) in several representations -- different media types, languages
and charsets -- where each representation also carries a data
classification level and may only be served to requests whose
authorization scope covers that level.

The negotiation is performed in two strictly separated phases:

1.  :func:`authorized_variants` reduces the registered variants to the
    candidate set allowed by the request's authorization scope. Variants
    outside the scope never take part in -- and never influence -- the
    rest of the negotiation.
2.  :func:`negotiate` scores the remaining candidates against the
    request's Accept, Accept-Language and Accept-Charset headers and
    picks the representation with the highest combined quality.

The selection is fully deterministic:

*   Each candidate's score is the product of its MIME, language and
    charset quality values. A candidate with a zero quality value in any
    of the negotiated dimensions is not acceptable.
*   Ties (including ties produced by wildcard ranges such as */* or *)
    are broken by the order in which the variants were registered, so
    the registration order acts as the server's preference order.

Because only authorized candidates are consulted, a low-privilege
request always yields the same selected variant -- or the same
rejection -- no matter which classified variants happen to be
registered at the time.

The Vary header of the resulting response covers exactly the
negotiation dimensions that took part in the selection, and a rejection
only ever discloses the publicly disclosable (data level
:data:`PUBLIC_DATA_LEVEL`) variants.
"""

from collections import namedtuple

from webob.response import Response

__all__ = [
    "PUBLIC_DATA_LEVEL",
    "NegotiationResult",
    "Variant",
    "authorized_variants",
    "negotiate",
    "negotiate_response",
]

#: Data level of publicly disclosable variants. Only variants at this
#: level are listed in rejection responses.
PUBLIC_DATA_LEVEL = 0


class Variant(
    namedtuple(
        "Variant",
        ("media_type", "language", "charset", "data_level", "payload"),
        defaults=(None, None, PUBLIC_DATA_LEVEL, None),
    )
):
    """
    A single servable representation of a resource.

    :ivar media_type: (str) the representation's media type, e.g.
        "text/html". Required.
    :ivar language: (str or None) the representation's language tag,
        e.g. "zh-CN". None means the representation is language-neutral
        and matches any Accept-Language header.
    :ivar charset: (str or None) the charset the payload is encoded
        with, e.g. "utf-8". None means the representation does not
        participate in charset negotiation.
    :ivar data_level: (int) the data classification level of the
        representation. PUBLIC_DATA_LEVEL (0) is publicly disclosable;
        higher levels require a corresponding authorization scope.
    :ivar payload: the response body to serve for this representation
        (str or bytes), or None.
    """

    __slots__ = ()

    @property
    def is_public(self):
        """Whether the variant may be disclosed to any requester."""
        return self.data_level == PUBLIC_DATA_LEVEL


class NegotiationResult:
    """
    The outcome of :func:`negotiate`.

    :ivar variant: the selected :class:`Variant`, or None if no
        authorized candidate was acceptable.
    :ivar vary: (tuple of str) the names of the request headers that
        took part in the selection, suitable for the Vary response
        header.
    :ivar available: (tuple of :class:`Variant`) the publicly
        disclosable variants, i.e. the only information a rejection may
        reveal about the registered variants.
    """

    __slots__ = ("variant", "vary", "available")

    def __init__(self, variant, vary, available):
        self.variant = variant
        self.vary = tuple(vary)
        self.available = tuple(available)

    @property
    def acceptable(self):
        """Whether an authorized candidate matched the request."""
        return self.variant is not None

    def __repr__(self):
        return (
            f"{type(self).__name__}(variant={self.variant!r}, "
            f"vary={self.vary!r}, available={self.available!r})"
        )

    def to_response(self):
        """
        Render the negotiation outcome as a :class:`webob.Response`.

        A successful outcome is a 200 response carrying the selected
        variant's payload, media type, charset and language. A rejection
        is a 406 Not Acceptable response whose body lists only the
        publicly disclosable variants. Both carry a Vary header covering
        the dimensions that took part in the selection.
        """
        if self.variant is None:
            response = Response(
                status=406,
                json_body={
                    "error": "Not Acceptable",
                    "available": [
                        _variant_description(variant) for variant in self.available
                    ],
                },
            )
        else:
            variant = self.variant
            content_type = variant.media_type
            if variant.charset is not None:
                content_type = f"{variant.media_type}; charset={variant.charset}"
            body = variant.payload
            if body is None:
                body = b""
            elif isinstance(body, str):
                body = body.encode(variant.charset or "utf-8")
            response = Response(body=body, content_type=content_type)
            if variant.language is not None:
                response.content_language = [variant.language]
        if self.vary:
            response.vary = list(self.vary)
        return response


def _variant_description(variant):
    return {
        "media_type": variant.media_type,
        "language": variant.language,
        "charset": variant.charset,
    }


def authorized_variants(variants, scope):
    """
    Reduce variants to the candidates allowed by the authorization scope.

    :param variants: (iterable of :class:`Variant`) all registered
        variants, in the server's order of preference.
    :param scope: the request's authorization scope: either a container
        of permitted data levels (tested with "in"), or an int meaning
        every level from PUBLIC_DATA_LEVEL up to and including that
        value.
    :return: (list of :class:`Variant`) the authorized candidates, in
        registration order.
    """
    if isinstance(scope, int):
        allowed = frozenset(range(PUBLIC_DATA_LEVEL, scope + 1))
    else:
        allowed = scope
    return [variant for variant in variants if variant.data_level in allowed]


def negotiate(request, variants, scope):
    """
    Select the best representation for the request.

    The registered variants are first reduced to the candidates
    permitted by the authorization scope (see
    :func:`authorized_variants`); only those candidates take part in the
    content negotiation against the request's Accept, Accept-Language
    and Accept-Charset headers.

    :param request: a :class:`webob.Request`.
    :param variants: (iterable of :class:`Variant`) all registered
        variants, in the server's order of preference.
    :param scope: the request's authorization scope, see
        :func:`authorized_variants`.
    :return: a :class:`NegotiationResult`.
    """
    variants = list(variants)
    candidates = authorized_variants(variants, scope)
    available = tuple(variant for variant in variants if variant.is_public)
    vary = _vary_dimensions(candidates)
    if not candidates:
        return NegotiationResult(None, vary, available)

    mime_qualities = _mime_qualities(request, candidates)
    language_qualities = _language_qualities(request, candidates)
    charset_qualities = _charset_qualities(request, candidates)

    best = None
    best_score = 0.0
    for index, candidate in enumerate(candidates):
        score = mime_qualities[index] * language_qualities[index]
        score *= charset_qualities[index]
        # A strictly greater score is required to win, so candidates
        # with a zero quality value in any dimension are excluded, and
        # ties are broken by registration order.
        if score > best_score:
            best = candidate
            best_score = score
    return NegotiationResult(best, vary, available)


def negotiate_response(request, variants, scope):
    """
    Convenience wrapper: :func:`negotiate` rendered as a response.

    Equivalent to negotiate(request, variants, scope).to_response().
    """
    return negotiate(request, variants, scope).to_response()


def _vary_dimensions(candidates):
    # The Vary header must cover every negotiation dimension that took
    # part in the selection. A dimension takes part whenever at least
    # one candidate declares a value for it; a dimension no candidate
    # declares can never influence the outcome.
    if not candidates:
        return ()
    vary = ["Accept"]
    if any(candidate.language is not None for candidate in candidates):
        vary.append("Accept-Language")
    if any(candidate.charset is not None for candidate in candidates):
        vary.append("Accept-Charset")
    return tuple(vary)


def _mime_qualities(request, candidates):
    offers = [candidate.media_type for candidate in candidates]
    matched = dict(request.accept.acceptable_offers(offers))
    return [matched.get(offer, 0.0) for offer in offers]


def _language_qualities(request, candidates):
    accept_language = request.accept_language
    if not accept_language:
        # No (or an invalid) Accept-Language header: every language is
        # equally acceptable.
        return [1.0] * len(candidates)
    offers = [candidate.language for candidate in candidates]
    matched = dict(accept_language.basic_filtering([o for o in offers if o]))
    return [1.0 if o is None else matched.get(o, 0.0) for o in offers]


def _charset_qualities(request, candidates):
    accept_charset = request.accept_charset
    if not accept_charset:
        # No (or an invalid) Accept-Charset header: every charset is
        # equally acceptable.
        return [1.0] * len(candidates)
    offers = [candidate.charset for candidate in candidates]
    matched = dict(accept_charset.acceptable_offers([o for o in offers if o]))
    return [1.0 if o is None else matched.get(o, 0.0) for o in offers]
