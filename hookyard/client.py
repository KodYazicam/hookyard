"""HTTP client pieces shared by the loopback inspector clients.

``hookyard mcp`` and ``hookyard tail`` both send the inspector's bearer token
with every request. urllib copies the ``Authorization`` header into a
redirected request, so a redirect is only followed inside the origin the user
configured: a wrong port or a misbehaving local server must not hand the token
to an unrelated host. The opener is also proxy-free, so an environment proxy
never receives loopback traffic either.
"""

from __future__ import annotations

from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, build_opener

DEFAULT_PORTS = {"http": 80, "https": 443}


def origin(url: str) -> tuple[str, str, int] | None:
    """Return the ``(scheme, host, port)`` origin of an absolute URL.

    Default ports are filled in and the host is lowercased, so
    ``HTTP://Example.com`` and ``http://example.com:80/path`` share an origin.
    Returns None when the URL has no usable http(s) origin (including an
    invalid port).
    """
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if scheme not in DEFAULT_PORTS or not host:
        return None
    return scheme, host, port if port is not None else DEFAULT_PORTS[scheme]


class SameOriginRedirectHandler(HTTPRedirectHandler):
    """Follow a redirect only when it stays on the original origin."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        if origin(newurl) != origin(req.full_url):
            # The message names no URL: a Location may carry credentials.
            raise URLError("refusing a redirect to another origin")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def loopback_opener():  # type: ignore[no-untyped-def]
    """Proxy-free opener that keeps the bearer token on its origin."""
    return build_opener(ProxyHandler({}), SameOriginRedirectHandler())
