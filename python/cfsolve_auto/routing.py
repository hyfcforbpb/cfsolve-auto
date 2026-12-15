"""Route resolution for direct, system, named, and proxy routes."""

from __future__ import annotations

from .models import RouteIdentity


class RouteResolver:
    """Resolve route specifiers into immutable :class:`RouteIdentity` objects."""

    def resolve(self, specifier: str) -> RouteIdentity:
        """Return the route identity for ``specifier``.

        Supported forms:
        - ``"direct"`` — no proxy.
        - ``"system"`` — system proxy (named route).
        - ``"named:<name>"`` — a named route.
        - ``"<scheme>://<host>:<port>"`` — an explicit proxy URL without
          userinfo.
        """
        if not specifier:
            raise ValueError("route must be non-empty")
        if specifier == "direct":
            return RouteIdentity.direct()
        if specifier == "system":
            return RouteIdentity.named("system")
        if specifier.startswith("named:"):
            name = specifier[len("named:") :]
            if not name:
                raise ValueError("named route must have a non-empty name")
            return RouteIdentity.named(name)
        if "://" in specifier:
            return RouteIdentity.proxy(specifier)
        raise ValueError(f"unknown route specifier: {specifier!r}")
