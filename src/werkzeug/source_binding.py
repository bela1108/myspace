"""Bind routing and error responses to a request's *source*.

Multiple repositories can be served by one WSGI front process. Each
repository is represented by a :class:`Source` with its own URL rules and
recommended entries. The source is resolved once per request and attached to
the request through a context variable. Matching only ever considers the
rules of the bound source, and a 404 page only shows that source's label and
recommendations when the request holds the source's qualification.

The binding is deliberately not stored on the exception object. Error
objects may be reused across requests, so :class:`SourceNotFound` reads the
active binding while rendering. A response generated for a second request can
therefore never keep a restricted label from the first request.
"""

from __future__ import annotations

import typing as t
import wsgiref.types as wt
from contextvars import ContextVar
from contextvars import Token
from dataclasses import dataclass

from markupsafe import escape

from .exceptions import HTTPException
from .exceptions import MethodNotAllowed
from .exceptions import NotFound
from .routing import Map
from .routing import MapAdapter
from .routing import Rule
from .routing.exceptions import NoMatch
from .routing.exceptions import RequestRedirect
from .wrappers.response import Response

if t.TYPE_CHECKING:
    from .wrappers.request import Request


@dataclass(frozen=True)
class RecommendedEntry:
    """A link shown on a source's 404 page.

    :param path: The path of a route that exists in the owning source's map.
    :param label: The human-readable text of the link.
    :param methods: The HTTP methods the route must accept. Defaults to
        ``GET``. Stored together with :attr:`path` as :attr:`route_scope` so
        the entry can be checked against the source's routes.
    """

    path: str
    label: str
    methods: frozenset[str] = frozenset({"GET"})

    def __post_init__(self) -> None:
        if not self.path.startswith("/"):
            raise ValueError("A recommended entry path must start with '/'.")

        if not self.methods:
            raise ValueError("A recommended entry must allow at least one method.")

    @property
    def route_scope(self) -> tuple[str, frozenset[str]]:
        """The path and methods this entry is verifiable against."""
        return self.path, frozenset(self.methods)


@dataclass(frozen=True)
class Source:
    """A repository served behind the shared WSGI front process.

    A source without a :attr:`qualification` is public. A source with one is
    restricted: its rules and label are only usable when the request is
    qualified for that source.

    :param name: The unique identity of the source, never rendered.
    :param label: The human-readable name rendered on eligible responses.
    :param qualification: The qualification required to use the source, or
        ``None`` for a public source.
    :param rules: The URL rules owned by this source.
    :param recommend: Recommended entries rendered on eligible 404 pages.
    """

    name: str
    label: str
    qualification: str | None = None
    rules: tuple[Rule, ...] = ()
    recommend: tuple[RecommendedEntry, ...] = ()

    def __post_init__(self) -> None:
        # Normalize any iterable while keeping the instance frozen.
        object.__setattr__(self, "rules", tuple(self.rules))
        object.__setattr__(self, "recommend", tuple(self.recommend))

    @property
    def restricted(self) -> bool:
        """Whether requests must be qualified to use this source."""
        return self.qualification is not None


@dataclass(frozen=True)
class _Binding:
    source: Source
    qualified: bool

    @property
    def eligible(self) -> bool:
        """Whether the response may carry the source's label and entries."""
        return not self.source.restricted or self.qualified


_source_context: ContextVar[_Binding | None] = ContextVar(
    "werkzeug.source_binding", default=None
)


def current_binding() -> _Binding | None:
    """Return the binding active for the current request, if any."""
    return _source_context.get()


def current_source() -> Source:
    """Return the source bound to the current request.

    :raises LookupError: If no source context is active.
    """
    binding = _source_context.get()

    if binding is None:
        raise LookupError("No source is bound to the current request.")

    return binding.source


class SourceMap:
    """Holds one routing :class:`~werkzeug.routing.Map` per :class:`Source`.

    Sources never share rules. A request is bound to exactly one source and
    matching is confined to that source's map, so a path from another
    repository can never match or be recommended.
    """

    def __init__(self, sources: t.Iterable[Source]) -> None:
        self.sources: dict[str, Source] = {}
        self._maps: dict[str, Map] = {}

        for source in sources:
            if source.name in self.sources:
                raise ValueError(f"Duplicate source name {source.name!r}.")

            self.sources[source.name] = source
            self._maps[source.name] = Map(list(source.rules))

        for source in self.sources.values():
            self._check_recommendations(source)

    def _check_recommendations(self, source: Source) -> None:
        adapter = self._maps[source.name].bind(server_name="localhost", path_info="/")

        for entry in source.recommend:
            path, methods = entry.route_scope

            try:
                rule, _ = adapter.match(
                    path, method=next(iter(methods)), return_rule=True
                )
            except (NotFound, MethodNotAllowed, NoMatch) as e:
                raise ValueError(
                    f"Recommended entry {entry.label!r} for source {source.name!r}"
                    f" does not match a route for {sorted(methods)} {path!r}."
                ) from e

            allowed = rule.methods if rule.methods is not None else methods

            if not methods.issubset(allowed):
                raise ValueError(
                    f"Recommended entry {entry.label!r} for source {source.name!r}"
                    f" claims unsupported methods {sorted(methods - allowed)!r}."
                )

    def map_for(self, source: Source) -> Map:
        """Return the routing map owned by ``source``."""
        try:
            return self._maps[source.name]
        except KeyError as e:
            raise LookupError(
                f"Source {source.name!r} is not part of this source map."
            ) from e

    def bind_to_source(self, source: Source, *, qualified: bool) -> SourceAdapter:
        """Create an adapter confined to one source's routes.

        :param source: The source the current request belongs to.
        :param qualified: Whether the request holds the source's qualification.
        """
        if source.name not in self.sources:
            raise LookupError(f"Source {source.name!r} is not part of this source map.")

        return SourceAdapter(self, source, qualified)

    def source_context(self, source: Source, *, qualified: bool) -> SourceContext:
        """Bind a source to the current request context.

        The returned object works as a context manager and also supports the
        token's ``reset`` method::

            binding = source_map.source_context(source, qualified=True)
            try:
                ...
            finally:
                binding.reset()
        """
        token = _source_context.set(_Binding(source, qualified))
        return SourceContext(token)

    @staticmethod
    def reset_context(token: Token[_Binding | None]) -> None:
        """Reset the source context using a token from :meth:`source_context`."""
        _source_context.reset(token)


class SourceContext:
    """Handle returned by :meth:`SourceMap.source_context`.

    It is both a context manager and a thin wrapper around the
    :class:`~contextvars.Token` so callers can use either style.
    """

    def __init__(self, token: Token[_Binding | None]) -> None:
        self.token = token

    def reset(self) -> None:
        """Restore the source binding that existed before this context."""
        _source_context.reset(self.token)

    def __enter__(self) -> SourceContext:
        return self

    def __exit__(self, *exc: object) -> None:
        self.reset()


class SourceAdapter:
    """A routing adapter that only matches one source and enforces access."""

    def __init__(self, source_map: SourceMap, source: Source, qualified: bool) -> None:
        self.source_map = source_map
        self.source = source
        self.qualified = qualified
        self.adapter: MapAdapter = source_map.map_for(source).bind(
            server_name="localhost", path_info="/"
        )

    @property
    def eligible(self) -> bool:
        """Whether the current request may use the source."""
        return not self.source.restricted or self.qualified

    def _not_found(self) -> SourceNotFound:
        return SourceNotFound(self.source, self.qualified)

    @t.overload
    def match(
        self,
        path_info: str | None = None,
        method: str | None = None,
        return_rule: t.Literal[False] = False,
        query_args: t.Mapping[str, t.Any] | str | None = None,
        websocket: bool | None = None,
    ) -> tuple[t.Any, t.MutableMapping[str, t.Any]]: ...

    @t.overload
    def match(
        self,
        path_info: str | None = None,
        method: str | None = None,
        return_rule: t.Literal[True] = True,
        query_args: t.Mapping[str, t.Any] | str | None = None,
        websocket: bool | None = None,
    ) -> tuple[Rule, t.MutableMapping[str, t.Any]]: ...

    def match(
        self,
        path_info: str | None = None,
        method: str | None = None,
        return_rule: bool = False,
        query_args: t.Mapping[str, t.Any] | str | None = None,
        websocket: bool | None = None,
    ) -> tuple[t.Any | Rule, t.MutableMapping[str, t.Any]]:
        """Match within the bound source's map.

        A restricted source denies every route until the request is qualified,
        without revealing whether the path exists. Other routing failures
        become a source-bound 404 carrying the source's recommendations.
        """
        if not self.eligible:
            raise self._not_found()

        try:
            return self.adapter.match(
                path_info=path_info,
                method=method,
                return_rule=return_rule,
                query_args=query_args,
                websocket=websocket,
            )
        except RequestRedirect:
            raise
        except (NotFound, MethodNotAllowed, NoMatch):
            raise self._not_found() from None


class SourceNotFound(NotFound):
    """A 404 that renders according to the request's active source binding.

    The source and qualification are recorded for inspection, but rendering
    always consults :data:`_source_context`. Reusing one of these objects in a
    later request renders that request's source, never a stale restricted
    label from an earlier request.
    """

    def __init__(
        self,
        source: Source,
        qualified: bool,
        description: str | None = None,
    ) -> None:
        super().__init__(description=description)
        self.source = source
        self.qualified = qualified

    @property
    def binding(self) -> _Binding | None:
        """The binding used while rendering, if one is active."""
        return _source_context.get()

    @property
    def recommendations(self) -> tuple[RecommendedEntry, ...]:
        """Entries visible to the request currently being rendered."""
        binding = _source_context.get()

        if binding is None or not binding.eligible:
            return ()

        return binding.source.recommend

    def get_response(self, environ: None = None, scope: None = None) -> Response:
        binding = _source_context.get()

        if binding is None or not binding.eligible:
            # No usable source context: render a generic public 404 without
            # any source label or recommendation.
            return super().get_response()

        response = super().get_response()
        source = binding.source
        parts = [
            response.get_data(as_text=True).removesuffix("</body>\n</html>\n"),
            f'<section class="source-recommendations">\n'
            f"<h2>{escape(source.label)}</h2>\n"
            f"<p>You may try one of these available pages:</p>\n"
            "<ul>\n",
        ]

        for entry in source.recommend:
            parts.append(
                f'<li><a href="{escape(entry.path)}">{escape(entry.label)}</a></li>\n'
            )

        parts.append("</ul>\n</section>\n</body>\n</html>\n")
        response.set_data("".join(parts))
        return response


class SourceBinder:
    """WSGI front process binding each request to a resolved source.

    :param source_map: The sources and their routes.
    :param resolver: Given a request, return the matching
        :class:`Source` and whether the request is qualified for it.
    :param app: The inner WSGI application. It can use
        :func:`current_source` and :meth:`SourceMap.bind_to_source` while
        handling the request.
    """

    def __init__(
        self,
        source_map: SourceMap,
        resolver: t.Callable[[Request], tuple[Source, bool]],
        app: wt.WSGIApplication,
    ) -> None:
        self.source_map = source_map
        self.resolver = resolver
        self.app = app

    def __call__(
        self, environ: wt.WSGIEnvironment, start_response: wt.StartResponse
    ) -> t.Iterable[bytes]:
        from .wrappers.request import Request

        request = Request(environ, shallow=True)
        source, qualified = self.resolver(request)
        context = self.source_map.source_context(source, qualified=qualified)

        try:
            try:
                return self.app(environ, start_response)
            except HTTPException as error:
                # Re-render against the active binding so a reused error can
                # never keep a restricted label from a previous request.
                response = error.get_response()
                return response(environ, start_response)
        finally:
            context.reset()

    def bind_to_request(self, request: Request) -> SourceAdapter:
        """Create the adapter for the source already bound to ``request``."""
        binding = _source_context.get()

        if binding is None:
            raise LookupError("Resolve and bind a source before matching.")

        return self.source_map.bind_to_source(
            binding.source, qualified=binding.qualified
        )
