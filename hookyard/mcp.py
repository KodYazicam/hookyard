"""MCP server for a running hookyard inspector.

Read tools talk to the local hookyard HTTP API. Archive and prune tools operate
on the inspector data file named by HOOKYARD_DATA_FILE. The server never starts
a second inspector and refuses non-loopback URLs; only an explicit import_bin,
prune_bins, or pin_bin call mutates stored state.
"""

from __future__ import annotations

import http.client
import json
import os
import sys
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import Request

from .archive import (
    ARCHIVE_VERSION,
    ArchiveError,
    import_archive,
    load_archive,
    same_file,
    write_archive,
)
from .client import loopback_opener
from .persist import JsonFileStore
from .retention import prune_data_file, resolve_retention

DEFAULT_URL = "http://127.0.0.1:4242"
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
SENSITIVE_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
}
MAX_BODY_CHARS = 200_000
MAX_EXAMPLE_CHARS = 4_000
MAX_RESPONSE_BYTES = 8 * 1024 * 1024
# The inspector may spend its full 10 s replay timeout before answering.
REPLAY_TIMEOUT = 30
TRUTHY = {"1", "true", "yes", "on"}

# The inspector is loopback-only: an environment proxy must never receive the
# bearer token or captured payloads meant for 127.0.0.1, and a redirect must
# not carry the token to another origin.
_OPENER = loopback_opener()


def _base_url() -> str:
    raw = os.environ.get("HOOKYARD_URL", DEFAULT_URL).strip()
    if not raw:
        raise ValueError("HOOKYARD_URL is empty")
    try:
        parts = urlsplit(raw)
        # Accessing .port validates a numeric, in-range port up front instead
        # of leaving it to fail later inside urllib.
        _ = parts.port
    except ValueError as error:
        raise ValueError(f"HOOKYARD_URL is not a valid URL: {error}") from error
    if parts.scheme not in {"http", "https"}:
        raise ValueError("HOOKYARD_URL must use http:// or https://")
    if parts.username or parts.password:
        raise ValueError("HOOKYARD_URL must not contain credentials; use HOOKYARD_TOKEN")
    if parts.query or parts.fragment:
        raise ValueError("HOOKYARD_URL must not contain a query string or fragment")
    hostname = (parts.hostname or "").lower()
    if hostname not in LOOPBACK_HOSTS:
        raise ValueError("HOOKYARD_URL must point to loopback (127.0.0.1, localhost, or ::1)")
    return raw.rstrip("/")


def _token() -> str:
    return os.environ.get("HOOKYARD_TOKEN", "")


def _get(path: str) -> Any:
    return _request("GET", path)


def _post(path: str, payload: dict[str, Any], timeout: float = 10) -> Any:
    return _request("POST", path, payload, timeout=timeout)


def _open_url(request: Request, timeout: float = 10):
    return _OPENER.open(request, timeout=timeout)


def _read_bounded(stream) -> bytes:  # type: ignore[no-untyped-def]
    payload = stream.read(MAX_RESPONSE_BYTES + 1)
    if len(payload) > MAX_RESPONSE_BYTES:
        raise RuntimeError(
            f"hookyard API response exceeds {MAX_RESPONSE_BYTES} bytes; "
            "narrow the request (lower limit, include_body=false, or one request)"
        )
    return payload


def _request(
    method: str,
    path: str,
    payload: dict[str, Any] | None = None,
    timeout: float = 10,
) -> Any:
    url = f"{_base_url()}{path}"
    headers = {"Accept": "application/json"}
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    token = _token()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = Request(url, data=data, headers=headers, method=method)
    try:
        with _open_url(request, timeout=timeout) as response:
            body = _read_bounded(response).decode("utf-8", "replace")
    except HTTPError as error:
        try:
            detail = _read_bounded(error).decode("utf-8", "replace")[:500]
            retry_after = (
                error.headers.get("Retry-After") if error.code == 429 and error.headers else None
            )
        finally:
            error.close()
        if error.code == 429:
            hint = f"; retry after {retry_after}s" if retry_after else ""
            raise RuntimeError(
                f"hookyard API returned HTTP 429 (replay rate limited{hint}): {detail}"
            ) from error
        raise RuntimeError(f"hookyard API returned HTTP {error.code}: {detail}") from error
    except URLError as error:
        raise RuntimeError(
            f"cannot reach hookyard at {_base_url()} ({error.reason}). "
            "Start it with `hookyard --port 4242`."
        ) from error
    except (OSError, http.client.HTTPException, ValueError) as error:
        # A read timeout, a reset connection, or a malformed URL is not
        # wrapped in URLError by urllib; report it like any other failure.
        raise RuntimeError(f"cannot reach hookyard at {_base_url()} ({error})") from error
    try:
        return json.loads(body)
    except (ValueError, RecursionError) as error:
        # JSONDecodeError is a ValueError; an oversized integer and deep
        # nesting are the other two ways a body can fail to parse.
        raise RuntimeError("hookyard API returned invalid JSON") from error


def _replay_enabled() -> bool:
    return os.environ.get("HOOKYARD_MCP_ALLOW_REPLAY", "").strip().lower() in TRUTHY


def _archive_data_file(
    explicit: str | Path | None = None,
    *,
    purpose: str = "archive tools",
) -> str:
    value = explicit if explicit is not None else os.environ.get("HOOKYARD_DATA_FILE", "")
    path = str(value).strip()
    if not path:
        raise RuntimeError(
            f"{purpose} requires HOOKYARD_DATA_FILE; set it to the same "
            "data file the inspector uses with --data-file"
        )
    return path


def _summary(record: dict[str, Any]) -> dict[str, Any]:
    return {
        key: record.get(key)
        for key in (
            "id",
            "method",
            "path",
            "query",
            "content_type",
            "remote",
            "created_at",
            "size",
            "signatures",
        )
    }


def _redact_headers(headers: dict[str, str]) -> dict[str, str]:
    return {
        key: ("[redacted]" if key.lower() in SENSITIVE_HEADERS else value)
        for key, value in headers.items()
    }


def _truncate(text: str, limit: int) -> tuple[str, bool]:
    if len(text) <= limit:
        return text, False
    return text[:limit], True


def _quote(value: object, label: str) -> str:
    """Percent-encode one path or query value.

    A tool argument arrives as JSON text, which can carry a lone surrogate
    (``"\\ud800"``) that UTF-8 cannot encode; ``quote`` would raise
    ``UnicodeEncodeError``. Report it as a normal tool error instead, like
    ``hookyard tail`` does for its filters.
    """
    try:
        return quote(str(value), safe="")
    except UnicodeEncodeError as error:
        raise RuntimeError(f"{label} is not valid UTF-8 text") from error


def health() -> dict[str, Any]:
    """Return the local hookyard health response."""
    return _get("/health")


def list_bins() -> dict[str, Any]:
    """List bins that have captured at least one webhook."""
    return _get("/api/bins")


def list_requests(
    bin_id: str,
    limit: int = 50,
    q: str | None = None,
    method: str | None = None,
) -> dict[str, Any]:
    """List recent captured requests in a bin without payload bodies.

    Optional `q` matches path/query/body/headers and `method` filters the HTTP
    method, both case-insensitively. Use get_request with a request id for
    headers and body. The result is newest-first and capped at 500 records.
    """
    limit = max(1, min(int(limit), 500))
    path = f"/api/bins/{_quote(bin_id, 'bin id')}"
    filters: list[str] = [f"limit={limit}", "include_body=false"]
    if q:
        filters.append(f"q={_quote(q, 'q')}")
    if method:
        filters.append(f"method={_quote(method, 'method')}")
    path += "?" + "&".join(filters)
    payload = _get(path)
    requests = payload.get("requests", [])
    if not isinstance(requests, list):
        raise RuntimeError("hookyard API returned an unexpected requests payload")
    return {
        "bin": bin_id,
        "count": len(requests),
        "returned": min(len(requests), limit),
        "requests": [_summary(record) for record in requests[:limit]],
    }


def list_presets() -> dict[str, Any]:
    """List replay presets (name, target, signing provider) without secrets."""
    return _get("/api/presets")


def diff_requests(bin_id: str, left: str, right: str) -> dict[str, Any]:
    """Compare two captured requests in the same bin.

    Reports changed scalar fields, header additions/removals/changes, and a
    unified body diff. Read-only; never crosses bins.
    """
    path = (
        f"/api/bins/{_quote(bin_id, 'bin id')}/diff"
        f"?left={_quote(left, 'left request id')}&right={_quote(right, 'right request id')}"
    )
    return _get(path)


def list_replay_audit(limit: int = 20) -> dict[str, Any]:
    """List recent replay attempts: time, bin, target host, and status only.

    Entries never contain bodies, headers, query strings, or full URLs. The
    limit is clamped to the inspector's 200-entry buffer.
    """
    limit = max(1, min(int(limit), 200))
    return _get(f"/api/replay-audit?limit={limit}")


def pin_bin(bin_id: str, pinned: bool = True) -> dict[str, Any]:
    """Pin or unpin a bin so retention never removes it."""
    if not isinstance(pinned, bool):
        raise RuntimeError("pinned must be true or false")
    return _request(
        "PUT",
        f"/api/bins/{_quote(bin_id, 'bin id')}/pin",
        {"pinned": pinned},
    )


def purge_bin(bin_id: str) -> dict[str, Any]:
    """Remove a bin and its pin from the inspector.

    Unlike clearing a bin, which keeps it, this deletes the bin itself and
    every request in it. Other bins are untouched.
    """
    return _request("DELETE", f"/api/bins/{_quote(bin_id, 'bin id')}?purge=true")


def export_bin(
    bin_id: str,
    output: str | Path,
    data_file: str | Path | None = None,
) -> dict[str, Any]:
    """Export one bin to a portable, versioned JSON archive.

    Reads the inspector data file from HOOKYARD_DATA_FILE (or data_file) and
    writes the archive atomically to output. The archive contains captured
    headers and bodies, so treat it as sensitive.
    """
    path = _archive_data_file(data_file)
    if same_file(output, path):
        raise RuntimeError("output must not be the data file; choose another path")
    try:
        store = JsonFileStore(path)
    except (OSError, ValueError) as error:
        raise RuntimeError(str(error)) from error
    if bin_id not in store.bins():
        raise RuntimeError(f"bin {bin_id!r} not found in {path}")
    # One snapshot: a count read separately could drop the oldest request
    # from the archive when a capture lands in between.
    records = store.snapshot(bin_id)
    try:
        write_archive(output, bin_id, records)
    except ArchiveError as error:
        raise RuntimeError(str(error)) from error
    return {
        "ok": True,
        "bin": bin_id,
        "output": str(output),
        "requests": len(records),
        "version": ARCHIVE_VERSION,
    }


def import_bin(
    archive_path: str | Path,
    rename: bool | str | Path = False,
    *,
    data_file: str | Path | None = None,
) -> dict[str, Any]:
    """Import a portable JSON archive into HOOKYARD_DATA_FILE.

    The whole archive is validated before the data file is opened. An existing
    bin is refused unless rename is true, which selects the next free name
    such as demo-2. Use export_bin to create an archive.
    """
    if not isinstance(rename, bool):
        # Allow the data file as the second positional argument, mirroring
        # export_bin; rename remains available as a keyword.
        if data_file is not None:
            raise TypeError("data_file was provided twice")
        data_file = rename
        rename = False
    path = _archive_data_file(data_file)
    try:
        loaded = load_archive(archive_path)
    except ArchiveError as error:
        raise RuntimeError(str(error)) from error
    try:
        store = JsonFileStore(path)
        imported = import_archive(store, loaded, rename=rename)
    except (ArchiveError, OSError, ValueError) as error:
        raise RuntimeError(str(error)) from error
    return {
        "ok": True,
        "bin": imported,
        "archive_bin": loaded.bin_id,
        "renamed": imported != loaded.bin_id,
        "requests": len(loaded.records),
        "version": ARCHIVE_VERSION,
    }


def _json_safe(value: Any) -> Any:
    """Replace lone surrogates so a tool result can be serialized as JSON.

    A data file can hold a bin id with a lone surrogate (argv and environ
    decode invalid bytes with surrogateescape). The MCP SDK serializes tool
    results with pydantic-core, which refuses surrogates: the agent would get
    an UnexpectedToolError after the mutation was already persisted. The HTTP
    API already sanitizes the same way (SafeJSONResponse, errors="replace").
    """
    if isinstance(value, str):
        return value.encode("utf-8", errors="replace").decode("utf-8")
    if isinstance(value, dict):
        return {_json_safe(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]
    return value


def prune_bins(dry_run: bool = False) -> dict[str, Any]:
    """Apply HOOKYARD_MAX_BINS/HOOKYARD_MAX_AGE_DAYS to HOOKYARD_DATA_FILE.

    A dry run returns the bins that would be removed without writing. A real
    prune rewrites the data file atomically and reports the removed count.
    """
    if not isinstance(dry_run, bool):
        raise RuntimeError("dry_run must be true or false")
    path = _archive_data_file(purpose="prune_bins")
    try:
        max_bins, max_age_days = resolve_retention()
        result = prune_data_file(
            path,
            max_bins=max_bins,
            max_age_days=max_age_days,
            dry_run=dry_run,
        )
    except (OSError, ValueError) as error:
        raise RuntimeError(str(error)) from error
    # Bin ids come from the data file verbatim: a surrogate must not reach
    # the SDK serializer after the prune has already been persisted.
    return _json_safe(result)


def suggest_replay(bin_id: str, request_id: str) -> dict[str, Any]:
    """Match a captured request to the loaded OpenAPI spec and suggest a target.

    Example bodies from the spec are truncated to keep agent context bounded.
    """
    payload = _get(
        f"/api/bins/{_quote(bin_id, 'bin id')}/{_quote(request_id, 'request id')}/openapi"
    )
    operation = payload.get("operation")
    if isinstance(operation, dict):
        body = operation.get("body")
        if isinstance(body, str):
            operation["body"], truncated = _truncate(body, MAX_EXAMPLE_CHARS)
            if truncated:
                operation["body_truncated"] = True
    return payload


def export_curl(
    bin_id: str,
    request_id: str,
    target: str | None = None,
    include_sensitive_headers: bool = False,
) -> dict[str, Any]:
    """Return a ready-to-run curl command for one captured request.

    The command is built by the inspector. The target defaults to
    http://127.0.0.1:3000/webhook. Headers that carry credentials are redacted
    unless include_sensitive_headers is true.
    """
    filters: list[str] = []
    if target:
        filters.append(f"target={_quote(target, 'target')}")
    if not include_sensitive_headers:
        filters.append("redact=true")
    suffix = "?" + "&".join(filters) if filters else ""
    return _get(
        f"/api/bins/{_quote(bin_id, 'bin id')}/{_quote(request_id, 'request id')}/curl{suffix}"
    )


def replay_request(
    bin_id: str,
    request_id: str,
    target: str | None = None,
    preset: str | None = None,
    max_body_chars: int = 20_000,
) -> dict[str, Any]:
    """Replay a captured request to a target or a named preset.

    Disabled unless HOOKYARD_MCP_ALLOW_REPLAY is truthy. Send exactly one of
    target or preset. The inspector still enforces its SSRF, redirect, and
    replay rate-limit checks and audits the attempt. A 429 is surfaced as an
    error, never retried. Response bodies are truncated and sensitive headers
    redacted.
    """
    if not _replay_enabled():
        raise RuntimeError("MCP replay is disabled; set HOOKYARD_MCP_ALLOW_REPLAY=1 to enable it")
    if bool(target) == bool(preset):
        raise RuntimeError("send exactly one of target or preset")
    max_body_chars = max(1, min(int(max_body_chars), MAX_BODY_CHARS))
    request_payload = {"target": target} if target else {"preset": preset}
    result = _post(
        f"/api/bins/{_quote(bin_id, 'bin id')}/{_quote(request_id, 'request id')}/replay",
        request_payload,
        timeout=REPLAY_TIMEOUT,
    )
    body = result.get("body")
    if isinstance(body, str):
        result["body"], truncated = _truncate(body, max_body_chars)
        if truncated:
            result["body_truncated"] = True
    headers = result.get("headers")
    if isinstance(headers, dict):
        result["headers"] = _redact_headers(
            {str(key): str(value) for key, value in headers.items()}
        )
    return result


def get_request(
    bin_id: str,
    request_id: str,
    include_sensitive_headers: bool = False,
    max_body_chars: int = 20_000,
) -> dict[str, Any]:
    """Return one captured webhook, including headers, body, and signature results.

    Sensitive headers are redacted by default. Bodies are truncated to
    max_body_chars (1..200000) to keep agent context bounded.
    """
    max_body_chars = max(1, min(int(max_body_chars), MAX_BODY_CHARS))
    payload = _get(f"/api/bins/{_quote(bin_id, 'bin id')}/{_quote(request_id, 'request id')}")
    headers = payload.get("headers")
    if isinstance(headers, dict) and not include_sensitive_headers:
        payload["headers"] = _redact_headers({str(k): str(v) for k, v in headers.items()})
    for field in ("body", "pretty"):
        value = payload.get(field)
        if isinstance(value, str):
            payload[field], truncated = _truncate(value, max_body_chars)
            if truncated:
                payload[f"{field}_truncated"] = True
    return payload


def _mcp_help() -> str:
    return """
hookyard mcp — MCP server for a running hookyard inspector

Usage:
  hookyard mcp

Environment:
  HOOKYARD_URL                Loopback URL of a running inspector.
                              Default: http://127.0.0.1:4242
  HOOKYARD_TOKEN              Bearer token when the inspector uses --token.
  HOOKYARD_DATA_FILE          Data file shared with the inspector; required by
                              export_bin, import_bin, and prune_bins.
  HOOKYARD_MAX_BINS           Retention: keep at most N bins.
  HOOKYARD_MAX_AGE_DAYS       Retention: remove bins idle for N days.
  HOOKYARD_MCP_ALLOW_REPLAY   Set to 1/true/yes/on to register replay_request.
                              Off by default; replay stays opt-in.

Tools:
  health          Check the inspector.
  list_bins       List bins.
  list_requests   List captured requests; optional q and method filters.
  get_request     Read one request with headers, body, and signatures.
  suggest_replay  Suggest a target from the loaded OpenAPI spec.
  list_presets    List replay presets (never secrets).
  diff_requests   Compare two captured requests in one bin.
  export_curl     Build a curl command for one captured request.
  list_replay_audit  Recent replay attempts (time, bin, host, status).
  pin_bin         Pin or unpin a bin so retention keeps it.
  purge_bin       Remove a bin and its pin entirely (unlike clearing it).
  export_bin      Write one bin to a portable JSON archive.
  import_bin      Import an archive; rename=true avoids a name conflict.
  prune_bins      Apply HOOKYARD_MAX_BINS/HOOKYARD_MAX_AGE_DAYS; dry_run lists.
  replay_request  Replay a request (only with HOOKYARD_MCP_ALLOW_REPLAY).

The server is stdio-only and refuses non-loopback URLs. Replay is opt-in and
still goes through the inspector's SSRF and redirect checks. Replay is also
rate limited by the inspector (default 10/min; set HOOKYARD_REPLAY_RATE_LIMIT
there) and audited at GET /api/replay-audit. A 429 is reported to the agent,
never retried. import_bin and prune_bins write only to HOOKYARD_DATA_FILE;
pin_bin changes just the pinned marker through the inspector API. All of them
act only when explicitly called.
Install the optional dependency with: pip install "hookyard[mcp]"
""".strip()


def build_server():  # type: ignore[no-untyped-def]
    """Create the FastMCP server. Imported lazily so the base CLI stays small."""
    try:
        from mcp.server.mcpserver import MCPServer
    except ImportError as error:
        raise RuntimeError(
            'The MCP server needs the optional dependency: pip install "hookyard[mcp]"'
        ) from error

    from . import __version__

    server = MCPServer("hookyard", version=__version__)

    @server.tool(name="health")
    def health_tool() -> dict[str, Any]:
        """Check whether the local hookyard inspector is reachable."""
        return health()

    @server.tool(name="list_bins")
    def list_bins_tool() -> dict[str, Any]:
        """List bins that have captured webhooks."""
        return list_bins()

    @server.tool(name="list_requests")
    def list_requests_tool(
        bin_id: str,
        limit: int = 50,
        q: str | None = None,
        method: str | None = None,
    ) -> dict[str, Any]:
        """List recent captured requests in a bin without payload bodies.

        Optional q matches path/query/body/headers; method filters the HTTP method.
        Use get_request for headers and body. Results are newest-first.
        """
        return list_requests(bin_id, limit, q, method)

    @server.tool(name="get_request")
    def get_request_tool(
        bin_id: str,
        request_id: str,
        include_sensitive_headers: bool = False,
        max_body_chars: int = 20_000,
    ) -> dict[str, Any]:
        """Read one captured webhook with headers, body, and signature results.

        Authorization, cookie, and API-key headers are redacted unless
        include_sensitive_headers is true. Bodies are truncated to keep agent
        context bounded.
        """
        return get_request(bin_id, request_id, include_sensitive_headers, max_body_chars)

    @server.tool(name="suggest_replay")
    def suggest_replay_tool(bin_id: str, request_id: str) -> dict[str, Any]:
        """Suggest a replay target by matching the request to the OpenAPI spec.

        Returns matched=false when no spec is loaded or nothing matches.
        """
        return suggest_replay(bin_id, request_id)

    @server.tool(name="list_presets")
    def list_presets_tool() -> dict[str, Any]:
        """List replay presets: name, target, and signing provider."""
        return list_presets()

    @server.tool(name="diff_requests")
    def diff_requests_tool(bin_id: str, left: str, right: str) -> dict[str, Any]:
        """Compare two captured requests in the same bin.

        Returns changed scalar fields, header additions/removals/changes, and a
        unified body diff. Both request ids must belong to bin_id.
        """
        return diff_requests(bin_id, left, right)

    @server.tool(name="export_curl")
    def export_curl_tool(
        bin_id: str,
        request_id: str,
        target: str | None = None,
        include_sensitive_headers: bool = False,
    ) -> dict[str, Any]:
        """Return a curl command that repeats one captured request.

        The target defaults to http://127.0.0.1:3000/webhook. Credential
        headers are redacted unless include_sensitive_headers is true.
        """
        return export_curl(bin_id, request_id, target, include_sensitive_headers)

    @server.tool(name="list_replay_audit")
    def list_replay_audit_tool(limit: int = 20) -> dict[str, Any]:
        """List recent replay attempts (newest first): time, bin, host, status.

        Metadata only: no bodies, headers, query strings, or full URLs. The
        limit is clamped to the inspector's 200-entry buffer.
        """
        return list_replay_audit(limit)

    @server.tool(name="pin_bin")
    def pin_bin_tool(bin_id: str, pinned: bool = True) -> dict[str, Any]:
        """Pin or unpin a bin so retention never removes it.

        Pinned bins survive HOOKYARD_MAX_BINS and HOOKYARD_MAX_AGE_DAYS. They
        still count toward the bin cap. Pass pinned=false to make the bin
        eligible for retention again.
        """
        return pin_bin(bin_id, pinned)

    @server.tool(name="purge_bin")
    def purge_bin_tool(bin_id: str) -> dict[str, Any]:
        """Remove a bin and its pin entirely.

        Unlike clearing a bin (which keeps it), the bin and every captured
        request in it are deleted. Other bins are untouched.
        """
        return purge_bin(bin_id)

    @server.tool(name="export_bin")
    def export_bin_tool(bin_id: str, output: str) -> dict[str, Any]:
        """Export one bin to a portable, versioned JSON archive.

        Reads HOOKYARD_DATA_FILE, the same data file the inspector uses with
        --data-file, and writes atomically to output. The archive contains
        captured headers and bodies, which may include live secrets.
        """
        return export_bin(bin_id, output)

    @server.tool(name="import_bin")
    def import_bin_tool(archive_path: str, rename: bool = False) -> dict[str, Any]:
        """Import a portable JSON archive into HOOKYARD_DATA_FILE.

        Validates the whole archive before writing. Refuses to overwrite an
        existing bin unless rename is true, which picks the next free name such
        as demo-2. Use export_bin to create an archive.
        """
        return import_bin(archive_path, rename)

    @server.tool(name="prune_bins")
    def prune_bins_tool(dry_run: bool = False) -> dict[str, Any]:
        """Apply retention to HOOKYARD_DATA_FILE.

        Uses HOOKYARD_MAX_BINS and HOOKYARD_MAX_AGE_DAYS. With dry_run=true,
        returns the bins that would be removed without writing the file.
        """
        return prune_bins(dry_run)

    if _replay_enabled():

        @server.tool(name="replay_request")
        def replay_request_tool(
            bin_id: str,
            request_id: str,
            target: str | None = None,
            preset: str | None = None,
            max_body_chars: int = 20_000,
        ) -> dict[str, Any]:
            """Replay a captured request to a target or a named preset.

            Send exactly one of target or preset. The inspector still applies
            its SSRF checks and replay rate limit (HTTP 429 is surfaced, not
            retried) and audits every attempt. Response bodies are truncated
            and sensitive headers redacted.
            """
            return replay_request(bin_id, request_id, target, preset, max_body_chars)

    return server


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if any(arg in {"-h", "--help"} for arg in argv):
        print(_mcp_help())
        return 0
    if argv:
        print(f"hookyard mcp: unexpected argument(s): {' '.join(argv)}", file=sys.stderr)
        return 2
    try:
        _base_url()
        server = build_server()
    except (ValueError, RuntimeError) as error:
        from .tail import text_safe

        print(f"hookyard mcp: {text_safe(error)}", file=sys.stderr)
        return 1
    try:
        server.run(transport="stdio")
    except KeyboardInterrupt:
        # Ctrl+C is the normal way to stop a stdio server.
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
