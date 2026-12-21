from __future__ import annotations

import asyncio
import hmac
import ipaddress
import json
import math
import re
from html import escape as html_escape
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import urlparse, urlsplit

from fastapi import Body, FastAPI, Request, WebSocket, WebSocketDisconnect
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import Headers
from starlette.routing import get_route_path
from starlette.types import Message, Receive, Scope, Send

from . import __version__
from .archive import ARCHIVE_VERSION, ArchiveError, export_payload, import_archive, parse_archive
from .audit import (
    AUDIT_BUFFER_SIZE,
    ReplayAudit,
    ReplayLimiter,
    resolve_replay_rate_limit,
)
from .curl import DEFAULT_TARGET as DEFAULT_CURL_TARGET
from .curl import curl_command
from .diff import diff_requests
from .openapi import Operation, match_operation, operations
from .persist import DataFileConflictError
from .presets import ReplayPreset
from .replay import pretty_json, replay
from .share import render_share
from .signatures import inspect_headers, sign_replay
from .store import DOT_SEGMENT_IDS, MemoryStore, new_record

STATIC = Path(__file__).parent / "static"
TEMPLATES = Path(__file__).parent / "templates"
BIN_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
HTTP_METHOD_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,32}$")
# Private-use suffixes no internet attacker can register (RFC 6761/6762 and
# the ICANN-reserved .internal). A Host ending in one of these cannot be a
# DNS-rebinding name.
TRUSTED_HOST_SUFFIXES = (".localhost", ".local", ".internal")
MAX_BODY = 1_000_000
# FastAPI reads and JSON-parses the whole body of the JSON API routes before a
# handler runs, so a single request could otherwise exhaust memory. The catch
# route is exempt: it streams its body and stops at MAX_BODY itself.
MAX_API_BODY = 16_000_000
MAX_CURL_TARGET = 4096
# How deep the echoed input of a validation error is kept. The detail only
# helps a caller see what was wrong; a whole deeply nested body would recurse
# as deep as the body itself.
MAX_ERROR_DEPTH = 50
DEFAULT_LIMIT = 100
MAX_LIMIT = 500
# Methods a browser can send cross-site without a CORS preflight are the ones
# that must not change state: the Origin check below guards every other one.
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
DEFAULT_AUDIT_LIMIT = 50
# A live-feed client that cannot take one message in this long is dropped:
# a stalled browser tab must never delay a webhook acknowledgement.
WS_SEND_TIMEOUT = 2.0


class Hub:
    def __init__(self) -> None:
        self.clients: list[WebSocket] = []

    async def connect(self, ws: WebSocket) -> None:
        await ws.accept()
        self.clients.append(ws)

    def disconnect(self, ws: WebSocket) -> None:
        if ws in self.clients:
            self.clients.remove(ws)

    async def broadcast(self, payload: dict[str, Any]) -> None:
        # A send yields, so a client can connect or disconnect while we are
        # iterating; snapshot the list instead of walking the live one.
        clients = list(self.clients)
        if not clients:
            return
        # Serialize once for every client: send_json() would re-encode the
        # whole captured body per connected UI, and its ensure_ascii=False
        # output cannot encode a lone surrogate from an imported record.
        message = json.dumps(payload)
        # Sends run together and each one is bounded: one stalled client can
        # neither block the others nor hold up the capture that is broadcasting.
        results = await asyncio.gather(
            *(asyncio.wait_for(ws.send_text(message), timeout=WS_SEND_TIMEOUT) for ws in clients),
            return_exceptions=True,
        )
        for ws, result in zip(clients, results, strict=True):
            if isinstance(result, BaseException):
                self.disconnect(ws)


# A cookie value is printable latin-1 without separators: RFC 6265's
# cookie-octet, i.e. no space, double quote, comma, semicolon, or backslash.
COOKIE_VALUE_RE = re.compile(r"^[\x21\x23-\x2b\x2d-\x3a\x3c-\x5b\x5d-\x7e]+$")


def _token_eq(left: str, right: str) -> bool:
    """Constant-time token comparison that still accepts non-ASCII tokens."""
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))


def _cookie_value_ok(token: str) -> bool:
    """Whether a token can be stored in a cookie without breaking the header.

    Tokens are compared as UTF-8 bytes, so --token may be any text. A cookie
    is a latin-1 header without control characters or separators, so exotic
    tokens are authenticated through the query string or Authorization
    header instead of being remembered in a cookie.
    """
    return bool(COOKIE_VALUE_RE.fullmatch(token))


def _combined_headers(headers: Headers) -> dict[str, str]:
    """Header fields as one mapping, repeats combined as HTTP defines.

    ``dict(headers.items())`` kept only the last value of a repeated field, so
    a capture (and its replay) silently carried less than the sender sent.
    RFC 9110 joins repeated fields with ``, ``; ``Cookie`` repeats are joined
    with ``; `` (RFC 6265).
    """
    combined: dict[str, str] = {}
    for name, value in headers.items():
        key = name.lower()
        if key in combined:
            separator = "; " if key == "cookie" else ", "
            combined[key] = f"{combined[key]}{separator}{value}"
        else:
            combined[key] = value
    return combined


class SafeJSONResponse(JSONResponse):
    """JSON response that cannot fail on text UTF-8 cannot encode.

    A captured body may contain an unpaired surrogate (a hand-edited data
    file or an imported archive). Starlette encodes JSON with
    ``ensure_ascii=False``, which raises ``UnicodeEncodeError`` for those;
    replacing only the unencodable characters keeps the rest readable.
    """

    def render(self, content: Any) -> bytes:
        return json.dumps(
            content,
            ensure_ascii=False,
            allow_nan=False,
            indent=None,
            separators=(",", ":"),
        ).encode("utf-8", errors="replace")


def _renderable_errors(errors: Any) -> Any:
    """Make FastAPI's validation-error detail safe to render.

    The detail echoes the offending input. A JSON body can carry a lone
    surrogate or a non-finite float (json.loads accepts NaN and Infinity),
    and a raw request body is arbitrary bytes: Starlette's JSONResponse
    crashes on all of them instead of answering 422.
    """

    def clean(value: Any, depth: int = 0) -> Any:
        # Past this depth the structure is no longer useful in an error
        # message, and walking it would recurse as deep as the input: a
        # deeply nested invalid body raised RecursionError here (and in
        # jsonable_encoder afterwards), turning the 422 into a 500.
        if depth > MAX_ERROR_DEPTH:
            return "..."
        if isinstance(value, str):
            return value.encode("utf-8", "replace").decode("utf-8")
        if isinstance(value, (bytes, bytearray)):
            return bytes(value).decode("utf-8", "replace")
        if isinstance(value, float) and not math.isfinite(value):
            return repr(value)
        if isinstance(value, dict):
            return {
                str(clean(key, depth + 1)): clean(item, depth + 1) for key, item in value.items()
            }
        if isinstance(value, (list, tuple)):
            return [clean(item, depth + 1) for item in value]
        return value

    return clean(errors)


def _bearer_credentials(header: str) -> str | None:
    """Return the credentials of a ``Bearer`` Authorization header.

    RFC 9110 makes the auth-scheme case-insensitive and allows one or more
    spaces before the credentials, so ``bearer  <token>`` is valid too.
    """
    parts = header.split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    return parts[1].strip()


def _origin_allowed(origin: str | None, host: str) -> bool:
    """Whether a browser WebSocket origin matches the inspector's host.

    WebSockets are not subject to CORS, so without this check any page could
    connect to the live feed and read captured webhooks. A missing Origin is
    allowed: non-browser clients (scripts, MCP clients) do not send one, and
    only browsers can be tricked into opening a cross-site socket. The
    X-Forwarded-Host fallback keeps the UI working behind a reverse proxy that
    rewrites Host.

    Hostnames are compared, then ports: a Host header without a port means the
    origin scheme's default port, and an explicit default port matches an
    omitted one (``example.com:443`` vs ``https://example.com``), because a
    proxy may spell the same origin either way.
    """
    if origin is None:
        return True
    try:
        parts = urlparse(origin)
        # .port validates the number: an out-of-range or non-numeric port
        # raises ValueError instead of returning None.
        origin_port = parts.port
    except ValueError:
        return False
    if parts.scheme not in {"http", "https"} or not parts.netloc:
        return False
    expected = (host.split(",", 1)[0] or "").strip()
    if not expected:
        return False
    try:
        expected_parts = urlsplit(f"//{expected}")
        expected_port = expected_parts.port
    except ValueError:
        return False
    expected_host = expected_parts.hostname
    if not expected_host or parts.hostname is None:
        return False
    if parts.hostname.lower() != expected_host.lower():
        return False
    default_port = 443 if parts.scheme == "https" else 80
    return (origin_port or default_port) == (
        expected_port if expected_port is not None else default_port
    )


def _hostname_of(host_header: str) -> str | None:
    """Return the lowercased hostname of a Host header, or None if unusable.

    Only the hostname matters: the port never changes which site a browser is
    talking to. A malformed authority (an unbalanced IPv6 bracket) is None
    instead of an exception.
    """
    value = (host_header or "").strip()
    if not value:
        return None
    try:
        hostname = urlsplit(f"//{value}").hostname
    except ValueError:
        return None
    if not hostname:
        return None
    name = hostname.lower().rstrip(".")
    return name or None


def _is_local_hostname(hostname: str) -> bool:
    """Whether a hostname is local rather than a registrable public name.

    An IP literal is trusted because a browser can only address one when the
    URL really spells that address: DNS rebinding keeps the attacker's
    hostname, it cannot turn it into ``127.0.0.1`` in the Host header.

    A single-label name (``localhost``, ``mypc``) is resolved by the local
    resolver/search domain and cannot be registered by an attacker; the
    reserved suffixes are private-use names (RFC 6761/6762 and ICANN's
    ``.internal``). Everything else is a public name that DNS rebinding can
    point at loopback.
    """
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        pass
    if "." not in hostname:
        return True
    return hostname.endswith(TRUSTED_HOST_SUFFIXES)


def _normalize_allowed_hosts(entries: list[str] | None) -> set[str]:
    """Validate explicit trusted hostnames (bare names, no scheme or port)."""
    normalized: set[str] = set()
    for entry in entries or []:
        value = (entry or "").strip().lower().rstrip(".")
        hostname = _hostname_of(value)
        if (
            not value
            or hostname is None
            or hostname != value
            or any(character.isspace() for character in value)
        ):
            raise ValueError(
                f"invalid allowed host {entry!r}; pass a bare hostname like tunnel.example.com"
            )
        normalized.add(hostname)
    return normalized


def _token_ok(request: Request, token: str | None) -> bool:
    if not token:
        return True
    credentials = _bearer_credentials(request.headers.get("authorization", ""))
    if credentials is not None and _token_eq(credentials, token):
        return True
    if _token_eq(request.query_params.get("token") or "", token):
        return True
    cookie = request.cookies.get("hookyard_token") or ""
    return _token_eq(cookie, token)


async def _send_too_large(send: Send) -> None:
    body = b'{"error": "request body too large"}'
    await send(
        {
            "type": "http.response.start",
            "status": 413,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})


class BodyLimitMiddleware:
    """Bound an HTTP request body before FastAPI buffers it.

    The ``Content-Length`` header is only an early hint: a chunked request has
    none, so the body is counted while it is read. Up to ``max_body`` bytes are
    kept and replayed downstream, so later readers still see the whole body;
    past the cap the request is answered ``413`` and nothing is buffered beyond
    it. ``exempt_prefixes`` are routes that enforce their own limit.
    """

    def __init__(
        self,
        app: Any,
        max_body: int,
        exempt_prefixes: tuple[str, ...] = (),
    ) -> None:
        self.app = app
        self.max_body = max_body
        self.exempt_prefixes = exempt_prefixes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or get_route_path(scope).startswith(self.exempt_prefixes):
            await self.app(scope, receive, send)
            return
        for name, value in scope["headers"]:
            if name == b"content-length":
                try:
                    declared = int(value)
                except ValueError:
                    break
                if declared > self.max_body:
                    await _send_too_large(send)
                    return
                break
        chunks: list[bytes] = []
        total = 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunk = message.get("body", b"")
            total += len(chunk)
            if total > self.max_body:
                await _send_too_large(send)
                return
            chunks.append(chunk)
            if not message.get("more_body", False):
                break
        body = b"".join(chunks)
        replayed = False

        async def replay() -> Message:
            nonlocal replayed
            if replayed:
                return await receive()
            replayed = True
            return {"type": "http.request", "body": body, "more_body": False}

        await self.app(scope, replay, send)


def create_app(
    store: MemoryStore | None = None,
    secrets: dict[str, str] | None = None,
    allow_remote_replay: bool = False,
    token: str | None = None,
    hmac_header: str = "x-signature",
    openapi_spec: dict[str, Any] | None = None,
    openapi_base_url: str | None = None,
    replay_presets: list[ReplayPreset] | None = None,
    replay_rate_limit: int | None = None,
    allowed_hosts: list[str] | None = None,
) -> FastAPI:
    store = store or MemoryStore()
    secrets = secrets or {}
    hub = Hub()
    trusted_hosts = _normalize_allowed_hosts(allowed_hosts)
    openapi_operations: list[Operation] = (
        operations(openapi_spec, openapi_base_url) if openapi_spec else []
    )
    presets = {preset.name: preset for preset in (replay_presets or [])}
    app = FastAPI(
        title="hookyard",
        # The document served at /openapi.json must not claim a placeholder
        # version: clients generated from it carry the value.
        version=__version__,
        docs_url=None,
        redoc_url=None,
        default_response_class=SafeJSONResponse,
    )
    app.state.store = store
    app.state.secrets = secrets
    app.state.hub = hub
    app.state.token = token
    app.state.openapi_operations = openapi_operations
    app.state.replay_presets = presets
    replay_limit = resolve_replay_rate_limit(replay_rate_limit)
    app.state.replay_limiter = ReplayLimiter(replay_limit)
    app.state.replay_audit = ReplayAudit()

    def _host_allowed(host_header: str) -> bool:
        """Whether a Host may reach the UI/API/feed.

        A configured token already gates those routes, so any Host is fine
        then. Without one, only a local name (localhost, a single-label or
        private-use name, an IP literal) or an explicitly trusted hostname is
        served: a DNS-rebinding page is stuck with its own public hostname in
        the Host header.
        """
        if token:
            return True
        hostname = _hostname_of(host_header)
        if hostname is None:
            return False
        return _is_local_hostname(hostname) or hostname in trusted_hosts

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(request: Request, exc: RequestValidationError) -> Response:
        # The default handler renders the echoed input with JSONResponse,
        # which cannot encode a surrogate, a non-finite float, or bytes that
        # are not UTF-8. The request is still invalid, so answer 422.
        return SafeJSONResponse(
            {"detail": jsonable_encoder(_renderable_errors(exc.errors()))},
            status_code=422,
        )

    @app.exception_handler(DataFileConflictError)
    async def data_file_conflict(request: Request, exc: DataFileConflictError) -> Response:
        # Another process rewrote the data file, so this in-memory snapshot is
        # stale and nothing was saved. Reads keep working; a capture answers
        # 500 so the sender retries after the operator restarts the inspector.
        return SafeJSONResponse({"error": str(exc)}, status_code=500)

    if STATIC.exists():
        app.mount("/static", StaticFiles(directory=STATIC), name="static")

    # Registered before the HTTP middlewares below so it runs inside them:
    # an unauthorized or foreign-host request is refused without its body
    # being read. /b/ streams its own body and enforces MAX_BODY.
    app.add_middleware(BodyLimitMiddleware, max_body=MAX_API_BODY, exempt_prefixes=("/b/",))

    @app.middleware("http")
    async def auth_gate(request: Request, call_next):  # type: ignore[no-untyped-def]
        # The router matches against the path minus the mount prefix; prefix
        # decisions (public catch URLs, API auth) must use the same path or a
        # deployment under a subpath silently skips them.
        path = get_route_path(request.scope)
        if path.startswith("/b/") or path == "/health":
            return await call_next(request)
        if path.startswith("/static/"):
            return await call_next(request)
        if not _host_allowed(request.headers.get("host", "")):
            # A browser page on another site can rebind its own hostname to
            # 127.0.0.1 and then read these routes same-origin. It cannot
            # change the Host header, so a foreign name is refused unless a
            # token (or --allow-host) vouches for the caller.
            if path.startswith(("/api", "/ws")):
                return SafeJSONResponse({"error": "host not allowed"}, status_code=403)
            html = (
                "<!doctype html><meta charset=utf-8><title>hookyard</title>"
                "<p>This inspector refuses a request addressed to a foreign "
                "hostname. Open it through <code>127.0.0.1</code> or "
                "<code>localhost</code>, pass <code>--token</code>, or trust the "
                "hostname with <code>--allow-host</code>.</p>"
            )
            return HTMLResponse(html, status_code=403)
        if path.startswith("/api") and request.method not in SAFE_METHODS:
            # A browser attaches Origin to every unsafe request, and a form,
            # fetch(no-cors), or beacon POST reaches the API without CORS
            # (which only hides the response): without this check any web page
            # could create bins, import an archive, or trigger a replay on a
            # tokenless inspector. Non-browser clients send no Origin.
            origin_host = request.headers.get("x-forwarded-host") or request.headers.get("host", "")
            if not _origin_allowed(request.headers.get("origin"), origin_host):
                return SafeJSONResponse({"error": "cross-origin request refused"}, status_code=403)
        if not _token_ok(request, token):
            if path.startswith(("/api", "/ws")):
                return SafeJSONResponse({"error": "unauthorized"}, status_code=401)
            html = (
                "<!doctype html><meta charset=utf-8><title>hookyard</title>"
                "<p>This inspector is token-protected. Open "
                "<code>/?token=YOUR_TOKEN</code> or send "
                "<code>Authorization: Bearer …</code>.</p>"
            )
            return HTMLResponse(html, status_code=401)
        response = await call_next(request)
        if (
            token
            and _cookie_value_ok(token)
            and _token_eq(request.query_params.get("token") or "", token)
        ):
            response.set_cookie(
                "hookyard_token",
                token,
                httponly=True,
                samesite="lax",
                # Behind the usual tunnel the UI is HTTPS: never let the
                # browser send this cookie over plain HTTP to the same host.
                # scope["scheme"], not request.url: building the URL decodes the
                # whole query string as UTF-8 and would answer one non-UTF-8 byte
                # with a 500 even though the token itself matched.
                secure=request.scope.get("scheme") == "https",
            )
        return response

    @app.middleware("http")
    async def response_hardening(request: Request, call_next):  # type: ignore[no-untyped-def]
        # Declared after auth_gate so it wraps that middleware's early
        # responses too: the most recently added middleware runs first.
        # Captured payloads and token-bearing pages must not be cached, and a
        # URL that carries ?token= must not leak through a Referer header.
        # Read the route path before call_next: the router's Mount rewrites
        # scope["root_path"] in place, so afterwards it no longer names this route.
        path = get_route_path(request.scope)
        response = await call_next(request)
        if not path.startswith("/static/"):
            response.headers.setdefault("Cache-Control", "no-store")
            response.headers.setdefault("Referrer-Policy", "no-referrer")
            response.headers.setdefault("X-Content-Type-Options", "nosniff")
            # The inspector is a full app with one-click mutations (remove a
            # bin, replay, import): never let another page frame it and steer
            # clicks into those controls.
            response.headers.setdefault("X-Frame-Options", "DENY")
        return response

    @app.get("/", response_class=HTMLResponse)
    async def index(request: Request) -> HTMLResponse:
        # The UI's asset and API URLs are absolute, so a browser underneath a
        # mount prefix (root_path) would address them outside the mount. The
        # prefix is injected into the template, and app.js reads it back from
        # the meta tag for the URLs it builds itself.
        root = request.scope.get("root_path", "").rstrip("/")
        template = (TEMPLATES / "index.html").read_text(encoding="utf-8")
        return HTMLResponse(template.replace("{{ROOT}}", html_escape(root, quote=True)))

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "name": "hookyard"}

    @app.post("/api/bins")
    async def create_bin(
        payload: Annotated[dict[str, Any] | None, Body()] = None,
    ) -> Response:
        bin_id = (payload or {}).get("id")
        if bin_id is not None and not isinstance(bin_id, str):
            return SafeJSONResponse({"error": "id must be a string"}, status_code=400)
        if bin_id is not None and not BIN_ID_RE.fullmatch(bin_id):
            return SafeJSONResponse(
                {"error": "id must match [A-Za-z0-9._-]{1,64}"}, status_code=400
            )
        if bin_id in DOT_SEGMENT_IDS:
            # A client removes the dot segment from the URL before sending it,
            # so the bin could never be listed or opened again.
            return SafeJSONResponse({"error": "id must not be a dot segment"}, status_code=400)
        return SafeJSONResponse({"id": await run_in_threadpool(store.create_bin, bin_id)})

    @app.post("/api/bins/import")
    async def import_bin(
        payload: Annotated[Any, Body()] = None,
        rename: bool = False,
    ) -> Response:
        try:
            loaded = parse_archive(payload)
            # A persisting store rewrites and fsyncs the whole data file.
            destination = await run_in_threadpool(import_archive, store, loaded, rename=rename)
        except DataFileConflictError:
            # The inspector cannot save, which is the same JSON 500 as every
            # other route: the ValueError below would answer it as a 400.
            raise
        except (ArchiveError, ValueError) as error:
            return SafeJSONResponse({"error": str(error)}, status_code=400)
        return SafeJSONResponse(
            {
                "ok": True,
                "bin": destination,
                "archive_bin": loaded.bin_id,
                "renamed": destination != loaded.bin_id,
                "requests": len(loaded.records),
                "version": ARCHIVE_VERSION,
            }
        )

    @app.get("/api/bins")
    async def list_bins() -> dict[str, list[str]]:
        return {"bins": store.bins(), "pinned": store.pinned_bins()}

    @app.get("/api/presets")
    async def list_presets() -> dict[str, list[dict[str, str | None]]]:
        return {"presets": [preset.to_dict() for preset in presets.values()]}

    @app.get("/api/bins/{bin_id}")
    async def list_requests(
        bin_id: str,
        q: str | None = None,
        method: str | None = None,
        limit: str | None = None,
        include_body: bool = True,
    ) -> Response:
        query_text = (q or "").strip()
        method_filter = (method or "").strip().upper()
        if method_filter and not HTTP_METHOD_RE.match(method_filter):
            return SafeJSONResponse(
                {"error": "method must be a valid HTTP method token"},
                status_code=400,
            )
        if limit is None:
            max_items = DEFAULT_LIMIT
        else:
            try:
                max_items = int(limit)
            except ValueError:
                return SafeJSONResponse({"error": "limit must be an integer"}, status_code=400)
            if max_items < 1:
                return SafeJSONResponse({"error": "limit must be >= 1"}, status_code=400)
        max_items = min(max_items, store.limit, MAX_LIMIT)

        def build() -> SafeJSONResponse:
            # Filtering scans every stored body and the response copies them:
            # run the whole read in the threadpool so a large bin cannot stall
            # captures, /health, or the live feed.
            rows = []
            for record in store.list(
                bin_id,
                limit=max_items,
                q=query_text or None,
                method=method_filter or None,
            ):
                data = record.to_dict()
                if not include_body:
                    data.pop("body", None)
                rows.append(data)
            return SafeJSONResponse({"bin": bin_id, "requests": rows})

        return await run_in_threadpool(build)

    @app.delete("/api/bins/{bin_id}")
    async def clear_bin(bin_id: str, purge: bool = False) -> Response:
        if not purge:
            return {"cleared": await run_in_threadpool(store.clear, bin_id)}
        if not await run_in_threadpool(store.remove_bin, bin_id):
            return SafeJSONResponse({"error": "not found"}, status_code=404)
        return {"removed": True, "bin": bin_id}

    @app.delete("/api/bins/{bin_id}/{request_id}")
    async def delete_request(bin_id: str, request_id: str) -> Response:
        if not await run_in_threadpool(store.delete, bin_id, request_id):
            return SafeJSONResponse({"error": "not found"}, status_code=404)
        return {"deleted": True, "bin": bin_id, "id": request_id}

    @app.get("/api/bins/{bin_id}/diff")
    async def diff_bin_requests(
        bin_id: str,
        left: str | None = None,
        right: str | None = None,
    ) -> Response:
        if not left or not right:
            return SafeJSONResponse(
                {"error": "left and right request ids are required"},
                status_code=400,
            )

        def compare() -> SafeJSONResponse:
            # Two full bodies plus a unified diff: keep it off the event loop.
            left_record = store.get(bin_id, left)
            right_record = store.get(bin_id, right)
            if not left_record or not right_record:
                return SafeJSONResponse({"error": "not found"}, status_code=404)
            return SafeJSONResponse({"bin": bin_id, **diff_requests(left_record, right_record)})

        return await run_in_threadpool(compare)

    @app.get("/api/bins/{bin_id}/export")
    async def export_bin(bin_id: str) -> Response:
        def build() -> SafeJSONResponse:
            # Every request is copied into the archive document, so the whole
            # read and its serialization run in the threadpool.
            if bin_id not in store.bins():
                return SafeJSONResponse({"error": "not found"}, status_code=404)
            # One snapshot: a count read separately could belong to a moment
            # before a capture while the records below belong to after it,
            # silently dropping the oldest record from the archive.
            records = store.snapshot(bin_id)
            try:
                payload = export_payload(bin_id, records)
            except ArchiveError as error:
                # A bin loaded from a hand-edited data file (or created through
                # the library) may not have a URL-safe id, so its archive could
                # never be imported again. Report that instead of failing 500.
                return SafeJSONResponse({"error": str(error)}, status_code=400)
            return SafeJSONResponse(payload)

        return await run_in_threadpool(build)

    @app.get("/api/bins/{bin_id}/share")
    async def share_bin(bin_id: str, redact: bool = True, limit: str | None = None) -> Response:
        requested: int | None = None
        if limit is not None:
            try:
                requested = int(limit)
            except ValueError:
                return SafeJSONResponse({"error": "limit must be an integer"}, status_code=400)
            if requested < 1:
                return SafeJSONResponse({"error": "limit must be >= 1"}, status_code=400)

        def build() -> Response:
            # Rendering escapes and embeds every captured value; a full bin can
            # produce a document far larger than the payloads themselves.
            if bin_id not in store.bins():
                return SafeJSONResponse({"error": "not found"}, status_code=404)
            # One snapshot, for the same reason as the export: the capture
            # cap is not a read cap, and a count read separately could drop
            # the oldest record when a capture lands in between.
            records = store.snapshot(bin_id)
            if requested is not None:
                records = records[:requested]
            filename = re.sub(r"[^A-Za-z0-9._-]", "_", bin_id)[:64] or "bin"
            return HTMLResponse(
                render_share(bin_id, records, redact=redact),
                headers={
                    "Content-Disposition": f'attachment; filename="{filename}.html"',
                    "Content-Security-Policy": (
                        "default-src 'none'; style-src 'unsafe-inline'; "
                        "base-uri 'none'; form-action 'none'"
                    ),
                    "X-Content-Type-Options": "nosniff",
                    "Referrer-Policy": "no-referrer",
                },
            )

        return await run_in_threadpool(build)

    @app.put("/api/bins/{bin_id}/pin")
    async def set_bin_pin(
        bin_id: str,
        payload: Annotated[dict[str, Any] | None, Body()] = None,
    ) -> Response:
        pinned = (payload or {}).get("pinned", True)
        if not isinstance(pinned, bool):
            return SafeJSONResponse({"error": "pinned must be a boolean"}, status_code=400)
        if bin_id not in store.bins():
            return SafeJSONResponse({"error": "not found"}, status_code=404)
        try:
            if pinned:
                await run_in_threadpool(store.pin, bin_id)
            else:
                await run_in_threadpool(store.unpin, bin_id)
        except KeyError:
            # The bin was pruned between the check and the pin.
            return SafeJSONResponse({"error": "not found"}, status_code=404)
        return {"bin": bin_id, "pinned": store.is_pinned(bin_id)}

    @app.get("/api/bins/{bin_id}/{request_id}")
    async def get_request(bin_id: str, request_id: str) -> Response:
        def load() -> SafeJSONResponse:
            # Pretty-printing a large body parses and re-serializes it: off the
            # event loop together with the record copy.
            record = store.get(bin_id, request_id)
            if not record:
                return SafeJSONResponse({"error": "not found"}, status_code=404)
            data = record.to_dict()
            data["pretty"] = pretty_json(record.body)
            return SafeJSONResponse(data)

        return await run_in_threadpool(load)

    @app.get("/api/bins/{bin_id}/{request_id}/curl")
    async def curl_for_request(
        bin_id: str,
        request_id: str,
        target: str | None = None,
        redact: bool = False,
    ) -> Response:
        record = store.get(bin_id, request_id)
        if not record:
            return SafeJSONResponse({"error": "not found"}, status_code=404)
        resolved = (target or "").strip() or DEFAULT_CURL_TARGET
        if len(resolved) > MAX_CURL_TARGET:
            return SafeJSONResponse({"error": "target is too long"}, status_code=400)
        try:
            parsed = urlparse(resolved)
            # urlsplit() accepts a non-numeric or out-of-range port; only .port
            # raises, and a curl command with such a URL can never work.
            _ = parsed.port
        except ValueError:
            # A malformed IPv6 literal raises instead of returning a URL.
            return SafeJSONResponse({"error": "target must be an http(s) URL"}, status_code=400)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            return SafeJSONResponse({"error": "target must be an http(s) URL"}, status_code=400)
        return {"curl": curl_command(record, resolved, redact_sensitive=redact)}

    @app.get("/api/bins/{bin_id}/{request_id}/openapi")
    async def openapi_match(bin_id: str, request_id: str) -> Response:
        record = store.get(bin_id, request_id)
        if not record:
            return SafeJSONResponse({"error": "not found"}, status_code=404)
        if not openapi_operations:
            return {"matched": False, "reason": "no OpenAPI spec loaded"}
        operation = match_operation(openapi_operations, record.method, record.path)
        if operation is None:
            return {"matched": False, "reason": "no matching operation"}
        return {
            "matched": True,
            "operation": operation.to_dict(),
            "target": operation.target,
        }

    @app.post("/api/bins/{bin_id}/{request_id}/replay")
    async def replay_request(bin_id: str, request_id: str, payload: dict[str, Any]) -> Response:
        record = store.get(bin_id, request_id)
        if not record:
            return SafeJSONResponse({"error": "not found"}, status_code=404)
        target = payload.get("target")
        preset_name = payload.get("preset")
        preset: ReplayPreset | None = None
        extra_headers: dict[str, str] | None = None
        if preset_name is not None:
            if target is not None:
                return SafeJSONResponse(
                    {"error": "send target or preset, not both"},
                    status_code=400,
                )
            if not isinstance(preset_name, str) or preset_name not in presets:
                return SafeJSONResponse({"error": "unknown preset"}, status_code=400)
            preset = presets[preset_name]
            target = preset.target
            if preset.sign:
                try:
                    extra_headers = sign_replay(
                        preset.sign,
                        record.body.encode("utf-8"),
                        secrets.get(preset.sign, ""),
                        hmac_header,
                    )
                except ValueError as error:
                    return SafeJSONResponse({"error": str(error)}, status_code=400)
        if target is not None and not isinstance(target, str):
            return SafeJSONResponse({"error": "target must be a string"}, status_code=400)
        if not target:
            return SafeJSONResponse({"error": "target required"}, status_code=400)
        limiter: ReplayLimiter = app.state.replay_limiter
        audit: ReplayAudit = app.state.replay_audit
        allowed, retry_after = limiter.acquire()
        if not allowed:
            audit.record(bin_id, target, 429)
            return SafeJSONResponse(
                {
                    "error": "replay rate limit exceeded",
                    "limit": limiter.limit,
                    "retry_after": retry_after,
                },
                status_code=429,
                headers={"Retry-After": str(retry_after)},
            )
        status = 0
        try:
            # replay() does blocking DNS, connect, and read work; keep it off
            # the event loop so captures and /health stay responsive.
            result = await run_in_threadpool(
                replay,
                record,
                target,
                allow_remote=allow_remote_replay,
                extra_headers=extra_headers,
            )
            status = int(result.get("status") or 0)
        finally:
            audit.record(bin_id, target, status)
        if preset is not None:
            result["preset"] = preset.name
            result["signed"] = preset.sign
        return SafeJSONResponse(result)

    @app.get("/api/replay-audit")
    async def replay_audit(limit: str | None = None) -> Response:
        if limit is None:
            max_items = DEFAULT_AUDIT_LIMIT
        else:
            try:
                max_items = int(limit)
            except ValueError:
                return SafeJSONResponse({"error": "limit must be an integer"}, status_code=400)
            if max_items < 1:
                return SafeJSONResponse({"error": "limit must be >= 1"}, status_code=400)
        max_items = min(max_items, AUDIT_BUFFER_SIZE)
        return {"entries": app.state.replay_audit.recent(max_items)}

    @app.websocket("/ws")
    async def ws_feed(ws: WebSocket) -> None:
        if not _host_allowed(ws.headers.get("host", "")):
            # Same rebinding defense as the HTTP middleware: the browser
            # Origin equals the attacker's Host, so only Host can tell.
            await ws.close(code=1008)
            return
        host = ws.headers.get("x-forwarded-host") or ws.headers.get("host", "")
        if not _origin_allowed(ws.headers.get("origin"), host):
            # Policy rejection: the UI reconnects only for other close codes.
            await ws.close(code=1008)
            return
        if token:
            credentials = _bearer_credentials(ws.headers.get("authorization", ""))
            query_token = ws.query_params.get("token") or ""
            cookie = ws.cookies.get("hookyard_token") or ""
            if not (
                (credentials is not None and _token_eq(credentials, token))
                or _token_eq(query_token, token)
                or _token_eq(cookie, token)
            ):
                await ws.close(code=1008)
                return
        await hub.connect(ws)
        try:
            while True:
                message = await ws.receive()
                if message["type"] == "websocket.disconnect":
                    break
                # The feed is server-to-client: text and binary frames from the
                # client are both ignored. receive_text() would raise KeyError
                # on a binary frame and log a traceback.
        except WebSocketDisconnect:
            pass
        finally:
            # Any receive error also ends the loop; never leave the socket
            # registered in the hub.
            hub.disconnect(ws)

    # The catch URLs take any HTTP request a vendor sends; they are not a
    # client-facing API. FastAPI derives one operation id per route from the
    # route's method set, so registering them would repeat the same id for
    # every method. Keep them out of /openapi.json.
    @app.api_route(
        "/b/{bin_id}",
        methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"],
        include_in_schema=False,
    )
    @app.api_route(
        "/b/{bin_id}/{path:path}",
        methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"],
        include_in_schema=False,
    )
    async def catch(bin_id: str, request: Request) -> Response:
        if not BIN_ID_RE.fullmatch(bin_id) or bin_id in DOT_SEGMENT_IDS:
            return SafeJSONResponse({"error": "invalid bin id"}, status_code=400)
        # Read the path from the matched route. Declaring it in the signature
        # would bind a ?path= query parameter on the shorter /b/{bin_id} route.
        path = request.path_params.get("path") or ""
        chunks: list[bytes] = []
        total = 0
        async for chunk in request.stream():
            total += len(chunk)
            if total > MAX_BODY:
                return SafeJSONResponse({"error": "body too large"}, status_code=413)
            chunks.append(chunk)
        body = b"".join(chunks)
        if bin_id not in store.bins():
            await run_in_threadpool(store.create_bin, bin_id)
        headers = _combined_headers(request.headers)
        signatures = inspect_headers(body, headers, secrets, hmac_header)
        record = new_record(
            bin_id=bin_id,
            method=request.method,
            path="/" + path if path else "/",
            # The query string arrives as raw bytes: decode it like the body.
            # request.url decodes it as UTF-8 strictly, so one non-UTF-8 byte
            # answered a vendor's webhook with a 500 instead of capturing it.
            query=request.scope.get("query_string", b"").decode("utf-8", errors="replace"),
            headers=headers,
            body=body.decode("utf-8", errors="replace"),
            remote=request.client.host if request.client else "",
            signatures=signatures,
            # The received byte count, not the length of the replacement text.
            size=len(body),
        )
        # A persisting store fsyncs the whole data file on add; keep that off
        # the event loop so captures and the live feed stay responsive.
        record = await run_in_threadpool(store.add, record)
        await hub.broadcast({"type": "request", "record": record.to_dict()})
        media_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        if media_type == "application/json":
            try:
                parsed = json.loads(record.body)
                if isinstance(parsed, dict):
                    if parsed.get("type") == "url_verification":
                        # Slack's Events API handshake: echo the challenge.
                        challenge = parsed.get("challenge")
                        if isinstance(challenge, str):
                            return SafeJSONResponse({"challenge": challenge})
                    ping_type = parsed.get("type")
                    if (
                        isinstance(ping_type, int)
                        and not isinstance(ping_type, bool)
                        and ping_type == 1
                    ):
                        if "discord" not in secrets:
                            return SafeJSONResponse(
                                {"error": "discord public key is required to ACK PINGs"},
                                status_code=401,
                            )
                        if signatures.get("discord"):
                            return SafeJSONResponse({"type": 1})
                        return SafeJSONResponse(
                            {"error": "invalid discord signature"}, status_code=401
                        )
            except (ValueError, RecursionError):
                # Deep nesting exhausts the scanner and a huge integer hits
                # the int-digit limit; both raise from json.loads. The body
                # was still a valid capture, so answer normally.
                pass
        return SafeJSONResponse({"ok": True, "id": record.id, "bin": bin_id})

    return app
