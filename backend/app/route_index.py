"""Finds the row of the route table for an incoming request, before FastAPI has routed it.

The middleware has to decide before the router runs, so it needs the route template ("/api/hosts/{host_id}") of a path. The
templates and their order are read once from the registered routes; a request is matched the way the router matches it: the
first route whose path fits and that takes the method.
"""
from __future__ import annotations

from dataclasses import dataclass

from fastapi.routing import APIRoute
from starlette._utils import get_route_path
from starlette.routing import Match, Route, compile_path

from app.route_permissions import ROUTES

TABLE = {(method, path): (permission, flags) for method, path, permission, flags in ROUTES}


@dataclass(frozen=True)
class Entry:
    methods: frozenset[str]
    regex: object
    template: str
    permission: str | None      # None: the route is not in the table (refused)
    flags: str


def _flatten(routes, prefix: str = ""):
    for route in routes:
        if isinstance(route, APIRoute):
            yield prefix + route.path, route
        elif hasattr(route, "original_router"):
            context = getattr(route, "include_context", None)
            yield from _flatten(route.original_router.routes, prefix + (getattr(context, "prefix", "") or ""))


_INDEX: list[Entry] | None = None


def build(app) -> list[Entry]:
    entries = []
    for path, route in _flatten(app.routes):
        regex, _, _ = compile_path(path)
        for method in sorted(route.methods or ()):
            permission, flags = TABLE.get((method, path), (None, ""))
            entries.append(Entry(frozenset({method}), regex, path, permission, flags))
    return entries


def resolve(app, method: str, path: str) -> Entry | None:
    """The table row for this request; None when no route matches at all (the router then answers 404 or 405)."""
    global _INDEX
    if _INDEX is None:
        _INDEX = build(app)
    method = method.upper()
    wanted = "GET" if method == "HEAD" else method
    for entry in _INDEX:
        if wanted in entry.methods and entry.regex.match(path):
            return entry
    return None


def routed(app, scope) -> bool:
    """Would the router itself serve this request (a full match of some route)? The second opinion for "the table has no row":
    when the router would answer but the table cannot name the route, the request is refused, never let through unchecked."""
    for route in app.router.routes:
        if isinstance(route, Route) and not isinstance(route, APIRoute):
            continue          # the schema (/api/openapi.json) is a plain route that any signed-in account reads
        if route.matches(scope)[0] == Match.FULL:
            return True
    return False


def route_path(scope) -> str:
    """The path the router matches on (the middleware must decide about exactly this one, not about a differently cut string)."""
    return get_route_path(scope)


def reset() -> None:
    global _INDEX
    _INDEX = None
