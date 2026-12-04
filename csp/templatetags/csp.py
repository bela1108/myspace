from __future__ import annotations

from typing import TYPE_CHECKING

from django import template
from django.template.base import token_kwargs

from csp.fragments import register_fragment_requirement
from csp.utils import build_script_tag

if TYPE_CHECKING:
    from django.template.base import FilterExpression, NodeList, Parser, Token
    from django.template.context import Context

register = template.Library()


def _unquote(s: str) -> str:
    """Helper func that strips single and double quotes from inside strings"""
    return s.replace('"', "").replace("'", "")


@register.tag(name="script")
def script(parser: Parser, token: Token) -> NonceScriptNode:
    # Parse out any keyword args
    token_args = token.split_contents()
    kwargs = token_kwargs(token_args[1:], parser)

    nodelist = parser.parse(("endscript",))
    parser.delete_first_token()

    return NonceScriptNode(nodelist, **kwargs)


class NonceScriptNode(template.Node):
    def __init__(self, nodelist: NodeList, **kwargs: FilterExpression) -> None:
        self.nodelist = nodelist
        self.script_attrs = {}
        for k, v in kwargs.items():
            self.script_attrs[k] = self._get_token_value(v)

    def _get_token_value(self, t: FilterExpression) -> str | None:
        if hasattr(t, "token") and t.token:
            return _unquote(t.token)
        return None

    def render(self, context: Context) -> str:
        output = self.nodelist.render(context).strip()
        request = context.get("request")
        nonce = str(getattr(request, "csp_nonce", ""))
        self.script_attrs.update({"nonce": nonce, "content": output})

        return build_script_tag(**self.script_attrs)


def _as_bool(value: object) -> bool | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("true", "1", "yes", "on")


@register.tag(name="fragment")
@register.tag(name="csp_fragment")
def fragment(parser: Parser, token: Token) -> FragmentRequirementNode:
    """Register the CSP sources required by the current page fragment.

    Usage::

        {% load csp %}
        {% csp_fragment name="internal-widget" directive="script-src" sources="https://scripts.internal.example.com/app.js" %}

    The tag renders nothing; the requirement is recorded on the request-scoped
    fragment registry and checked before the CSP header is published.
    """
    token_args = token.split_contents()
    kwargs = token_kwargs(token_args[1:], parser)
    if not ("name" in kwargs or "fragment" in kwargs):
        raise template.TemplateSyntaxError('{% csp_fragment %} requires a "name" argument identifying the fragment.')
    origin = getattr(parser, "origin", None)
    origin_name = getattr(origin, "name", None)
    lineno = getattr(token, "lineno", None) or getattr(token, "position", None)
    location = None
    if origin_name and lineno is not None:
        location = f"{origin_name}:{lineno}"
    elif origin_name:
        location = origin_name
    return FragmentRequirementNode(kwargs, location=location)


class FragmentRequirementNode(template.Node):
    def __init__(self, kwargs: dict[str, FilterExpression], *, location: str | None = None) -> None:
        self.kwargs = kwargs
        self.location = location

    @staticmethod
    def _resolve(value: FilterExpression | None, context: Context) -> object:
        if value is None:
            return None
        if hasattr(value, "resolve"):
            return value.resolve(context)
        return value

    def render(self, context: Context) -> str:
        name = self._resolve(self.kwargs.get("name") or self.kwargs.get("fragment"), context)
        if not name:
            raise template.TemplateSyntaxError('{% csp_fragment %} requires a non-empty "name".')
        directive = self._resolve(self.kwargs.get("directive"), context) or "script-src"
        sources = self._resolve(
            self.kwargs.get("sources") or self.kwargs.get("source") or self.kwargs.get("src"),
            context,
        )
        cached = _as_bool(self._resolve(self.kwargs.get("cached"), context))
        location = self._resolve(self.kwargs.get("location"), context) or self.location

        request = context.get("request")
        register_fragment_requirement(
            request,
            str(name),
            sources,
            directive=str(directive),
            cached=cached,
            location=str(location) if location else None,
        )
        return ""
