from __future__ import annotations

from django import template

from csp.templatetags.csp import FragmentRequirementNode
from csp.templatetags.csp import fragment as fragment_tag

register = template.Library()

# The fragments library exposes the same explicit registration tag as the main
# csp library under both the descriptive and short tag names.
register.tag("csp_fragment", fragment_tag)
register.tag("fragment", fragment_tag)

__all__ = ["FragmentRequirementNode", "fragment_tag", "register"]
