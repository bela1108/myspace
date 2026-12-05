from __future__ import annotations

from django import template

register = template.Library()


class TemplateRenderError(RuntimeError):
    pass


class AbortingNode(template.Node):
    def render(self, context: template.Context) -> str:
        raise TemplateRenderError("Template rendering was aborted.")


@register.tag(name="abort_rendering")
def abort_rendering(parser: template.Parser, token: template.Token) -> AbortingNode:
    return AbortingNode()
