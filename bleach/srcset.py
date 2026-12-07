"""Candidate-source validation for ``srcset`` attributes.

Internal comments may attach several locally derived images of the same
attachment, one per screen width. Only derived images with an approval
record in the local attachment manifest may be delivered in the final
``srcset``.
"""

#: Descriptor assigned to srcset candidates that have no explicit
#: descriptor; per the HTML spec a bare candidate is equivalent to "1x"
DEFAULT_DESCRIPTOR = "1x"


def parse_srcset(value):
    """Parses a srcset attribute value into candidates

    :arg str value: the srcset attribute value

    :returns: list of ``(url, descriptor)`` tuples; candidates without an
        explicit descriptor get ``DEFAULT_DESCRIPTOR``

    .. Note::

       This parser targets local derived-image URLs. It splits candidates
       on commas, so it does not support data: URIs in srcset.

    """
    candidates = []
    for part in value.split(","):
        part = part.strip()
        if not part:
            continue
        bits = part.split(None, 1)
        url = bits[0]
        descriptor = ""
        if len(bits) > 1:
            descriptor = " ".join(bits[1].split())
        candidates.append((url, descriptor or DEFAULT_DESCRIPTOR))
    return candidates


def serialize_srcset(candidates):
    """Serializes candidates into a canonical srcset attribute value

    :arg candidates: list of ``(url, descriptor)`` tuples

    :returns: canonical srcset string that ``parse_srcset`` reads back as
        the same candidate set

    """
    return ", ".join("{} {}".format(url, descriptor) for url, descriptor in candidates)


class SrcsetApprovalPolicy:
    """Attribute policy validating srcset candidates against a manifest

    The manifest is an iterable of ``(url, descriptor)`` approval records:

    * ``(url, "480w")`` approves that derived image as a srcset candidate
      with that descriptor
    * ``(url, None)`` approves that image as a plain ``src`` fallback

    Rules:

    * srcset candidates without an approval record are dropped
    * if the remaining approved candidates have conflicting (duplicate)
      descriptors, the whole srcset attribute is dropped
    * the fallback ``src`` attribute is judged on its own approval record,
      independently of what happens to the srcset attribute

    Since the policy emits a canonical serialization of the approved
    candidates, cleaning, re-serializing and re-reading all agree on the
    final candidate set.

    Use it as an attribute filter::

        from bleach.sanitizer import Cleaner
        from bleach.srcset import SrcsetApprovalPolicy

        policy = SrcsetApprovalPolicy(manifest)
        cleaner = Cleaner(tags={"img"}, attributes={"img": policy})

    """

    def __init__(self, approvals):
        """Initializes the policy

        :arg approvals: iterable of ``(url, descriptor)`` approval records;
            a ``None`` descriptor approves the url as a ``src`` fallback

        """
        self.approved_candidates = frozenset(
            (url, descriptor) for url, descriptor in approvals if descriptor
        )
        self.approved_fallbacks = frozenset(
            url for url, descriptor in approvals if not descriptor
        )

    def __call__(self, tag, attr, value):
        if attr == "srcset":
            return self.filter_srcset(value)
        if attr == "src":
            return value in self.approved_fallbacks
        return False

    def filter_srcset(self, value):
        """Filters a srcset value down to its approved candidates

        :arg str value: the srcset attribute value

        :returns: canonical srcset string of the approved candidates, or
            ``False`` if no approved candidates remain or their descriptors
            conflict

        """
        approved = [
            (url, descriptor)
            for url, descriptor in parse_srcset(value)
            if (url, descriptor) in self.approved_candidates
        ]
        if not approved:
            return False

        descriptors = [descriptor for url, descriptor in approved]
        if len(set(descriptors)) != len(descriptors):
            # Conflicting descriptors make the candidate set ambiguous, so
            # drop the whole attribute; the fallback src is judged on its
            # own approval record
            return False

        return serialize_srcset(approved)
