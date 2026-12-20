"""Follow a running inspector from the terminal.

The command polls the same token-protected HTTP API as the UI, so the base
install needs no WebSocket client. It prints only requests that arrive after
it starts, oldest first.
"""

from __future__ import annotations

import http.client
import json
import math
import time
from collections.abc import Callable, Iterable
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import Request

from .client import loopback_opener

DEFAULT_URL = "http://127.0.0.1:4242"
DEFAULT_INTERVAL = 1.0
MIN_INTERVAL = 0.1
REQUEST_LIMIT = 500
MAX_RESPONSE_BYTES = 8 * 1024 * 1024

# Like the MCP client: never let an environment proxy receive the bearer
# token or captured payloads meant for the inspector, and never carry the
# token across a redirect to another origin.
_OPENER = loopback_opener()


class TailError(RuntimeError):
    """A bad URL, an unreachable inspector, or an unexpected API response."""


def normalize_url(raw: str) -> str:
    """Validate an inspector base URL and drop a trailing slash."""
    value = (raw or "").strip()
    if not value:
        raise TailError("URL is empty")
    try:
        parts = urlsplit(value)
        # Accessing .port validates a numeric, in-range port.
        _ = parts.port
    except ValueError as error:
        raise TailError(f"invalid URL: {error}") from error
    if parts.scheme not in {"http", "https"} or not parts.netloc:
        raise TailError("URL must be http:// or https://")
    if parts.username or parts.password:
        raise TailError("URL must not contain credentials; pass --token instead")
    if parts.query or parts.fragment:
        raise TailError("URL must not contain a query string or fragment")
    return value.rstrip("/")


def _quote(value: str, label: str) -> str:
    """Percent-encode one path or query value.

    argv decodes invalid bytes with ``surrogateescape`` and a filter may carry
    a lone surrogate from JSON, so the value may not be encodable as UTF-8.
    ``quote`` would raise for that; report it like every other bad argument.
    """
    try:
        return quote(value, safe="")
    except UnicodeEncodeError as error:
        raise TailError(f"{label} is not valid UTF-8 text") from error


def fetch_requests(
    url: str,
    bin_id: str,
    token: str,
    *,
    include_body: bool,
    q: str | None = None,
    method: str | None = None,
    timeout: float = 10.0,
) -> list[dict[str, Any]]:
    """Read up to the store cap of requests for one bin, newest first.

    ``q`` and ``method`` are forwarded to the inspector API, which matches
    ``q`` case-insensitively against path, query, body, and headers.
    """
    filters = [
        f"limit={REQUEST_LIMIT}",
        f"include_body={'true' if include_body else 'false'}",
    ]
    if q:
        filters.append(f"q={_quote(q, '--q')}")
    if method:
        filters.append(f"method={_quote(method, '--method')}")
    request = Request(
        f"{url}/api/bins/{_quote(bin_id, 'bin id')}?{'&'.join(filters)}",
        headers={"Accept": "application/json"},
    )
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    try:
        with _OPENER.open(request, timeout=timeout) as response:
            payload = response.read(MAX_RESPONSE_BYTES + 1)
    except HTTPError as error:
        try:
            detail = error.read(500).decode("utf-8", "replace")
        finally:
            error.close()
        raise TailError(f"hookyard returned HTTP {error.code}: {detail}") from error
    except URLError as error:
        raise TailError(f"cannot reach hookyard at {url} ({error.reason})") from error
    except (OSError, http.client.HTTPException, ValueError) as error:
        raise TailError(f"cannot reach hookyard at {url} ({error})") from error
    if len(payload) > MAX_RESPONSE_BYTES:
        raise TailError("hookyard response is too large")
    try:
        data = json.loads(payload)
    except (ValueError, RecursionError) as error:
        # JSONDecodeError and UnicodeDecodeError are ValueErrors; an integer
        # past the int-digit limit is a plain ValueError, and deep nesting a
        # RecursionError. All mean the same thing: not a response we can read.
        raise TailError("hookyard returned invalid JSON") from error
    rows = data.get("requests") if isinstance(data, dict) else None
    if not isinstance(rows, list):
        raise TailError("hookyard returned an unexpected payload")
    return [row for row in rows if isinstance(row, dict) and isinstance(row.get("id"), str)]


# Terminal control characters can recolor the screen, move the cursor, or
# hide earlier output. Keep newline and tab (they cannot rewrite what was
# printed) and show every other C0/C1 control and DEL as an escape.
_CONTROL_ESCAPES = {
    code: f"\\x{code:02x}"
    for code in (*range(0x20), 0x7F, *range(0x80, 0xA0))
    if code not in {0x09, 0x0A}
}


def text_safe(value: object) -> str:
    """Make a captured value safe for a UTF-8 terminal.

    Keeps newline and tab readable; every other control character is escaped.
    Shared by ``hookyard tail`` and the offline ``hookyard list`` output so a
    crafted payload can never recolor or move the cursor.
    """
    text = str(value).encode("utf-8", errors="replace").decode("utf-8")
    return text.translate(_CONTROL_ESCAPES)


def _clock(created_at: object) -> str:
    if isinstance(created_at, bool) or not isinstance(created_at, (int, float)):
        return "--:--:--"
    try:
        return time.strftime("%H:%M:%S", time.localtime(created_at))
    except (OverflowError, OSError, ValueError):
        return "--:--:--"


def format_request(row: dict[str, Any], *, include_body: bool) -> str:
    """One human-readable line (plus the body when asked)."""
    path = text_safe(row.get("path") or "/")
    query = row.get("query")
    if query:
        path += f"?{text_safe(query)}"
    line = (
        f"{_clock(row.get('created_at'))}  "
        f"{text_safe(row.get('method') or '?'):<7} "
        f"{path}  [{text_safe(row.get('id'))}]"
    )
    body = row.get("body")
    if include_body and body:
        line += "\n" + text_safe(body)
    return line


class _RecentIds:
    """Ids remembered from recent polls, plus a monotonic history floor.

    The API returns at most ``REQUEST_LIMIT`` rows (newest first) and a
    request can be deleted from anywhere in a bin, so an id that leaves the
    window can come back. Remembering every id forever would grow with every
    captured request, so instead the oldest row of each poll raises a
    watermark: a row at or below it is history - it existed before it could
    have been printed - and is skipped even when a delete brings it back into
    the window. Ids still inside the window are kept exactly, so a row is
    printed once while it stays visible.

    This assumes ``created_at`` does not decrease between captures, which is
    what the inspector's clock gives: without that, no bounded state can tell
    a re-entering row from a new one.
    """

    def __init__(self) -> None:
        self._seen: set[str] = set()
        self._floor: int | float = float("-inf")

    def add(self, ident: str) -> None:
        self._seen.add(ident)

    def retain(self, rows: Iterable[dict[str, Any]]) -> None:
        """Keep only ids in ``rows`` and raise the floor to their oldest time."""
        idents: list[str] = []
        oldest: int | float | None = None
        for row in rows:
            idents.append(row["id"])
            created = row.get("created_at")
            if isinstance(created, bool) or not isinstance(created, (int, float)):
                continue
            if oldest is None or created < oldest:
                oldest = created
        if oldest is not None:
            self._floor = max(self._floor, oldest)
        self._seen.intersection_update(idents)

    def is_history(self, row: dict[str, Any]) -> bool:
        """Whether ``row`` predates the newest oldest-row this tail has seen."""
        created = row.get("created_at")
        if isinstance(created, bool) or not isinstance(created, (int, float)):
            return False
        return created <= self._floor

    def __contains__(self, ident: object) -> bool:
        return ident in self._seen


def follow(
    bin_id: str,
    *,
    url: str = DEFAULT_URL,
    token: str = "",
    interval: float = DEFAULT_INTERVAL,
    once: bool = False,
    include_body: bool = False,
    as_json: bool = False,
    q: str | None = None,
    method: str | None = None,
    output: Callable[[str], None] | None = None,
    fetch: Callable[..., list[dict[str, Any]]] = fetch_requests,
    sleep: Callable[[float], None] = time.sleep,
) -> int:
    """Print new requests until interrupted (or once with ``once``).

    ``q`` and ``method`` filter the followed requests (the same match as the
    inspector's search and method filters). Raises :class:`TailError` for a
    bad URL or a failed API call, and lets ``KeyboardInterrupt`` propagate so
    the CLI can exit quietly.
    """
    if not math.isfinite(interval) or interval < MIN_INTERVAL:
        raise TailError(f"interval must be >= {MIN_INTERVAL}")
    base = normalize_url(url)
    write = output or (lambda line: print(line, flush=True))
    # Everything already in the bin is history: start at "now". Raising the
    # history floor from the first window too (not just from the first poll)
    # keeps a delete that happens right after start from reprinting an older
    # row that re-enters the window.
    seen = _RecentIds()
    initial = fetch(base, bin_id, token, include_body=include_body, q=q, method=method)
    for row in initial:
        seen.add(row["id"])
    seen.retain(initial)
    while True:
        rows = fetch(base, bin_id, token, include_body=include_body, q=q, method=method)
        for row in reversed(rows):
            if row["id"] in seen or seen.is_history(row):
                continue
            seen.add(row["id"])
            # ensure_ascii keeps a captured surrogate from breaking stdout.
            write(json.dumps(row) if as_json else format_request(row, include_body=include_body))
        # Keep ids that are still in the window and raise the history floor to
        # its oldest row: an id that left the window can come back after a
        # delete, but a row at or below the floor is then recognized as old.
        seen.retain(rows)
        if once:
            return 0
        try:
            sleep(interval)
        except OverflowError as error:
            # A finite interval past the platform's time_t range.
            raise TailError(f"interval {interval:g} is too large for this platform") from error
