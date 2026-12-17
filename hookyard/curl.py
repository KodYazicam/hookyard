"""Turn a captured request into a ready-to-run curl command.

The command is meant for POSIX shells: every argument is quoted with
``shlex.quote`` so bodies and headers containing quotes, newlines, ``$``, or
backticks survive a copy/paste unchanged.
"""

from __future__ import annotations

import shlex

from .store import RequestRecord

DEFAULT_TARGET = "http://127.0.0.1:3000/webhook"
REDACTED = "[redacted]"

# Headers that describe one connection instead of the request itself. curl
# recomputes them, and copying Host or Content-Length would break the target.
SKIP_HEADERS = {
    "connection",
    "content-length",
    "host",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "trailers",
    "transfer-encoding",
    "upgrade",
}

# Same intent as the MCP redaction list: never put credentials in an agent's
# context (or in a pasted snippet) unless the caller explicitly asks for them.
SENSITIVE_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
}


def _header_args(headers: dict[str, str], *, redact_sensitive: bool) -> list[str]:
    args: list[str] = []
    for key, value in headers.items():
        lowered = str(key).lower()
        if lowered in SKIP_HEADERS:
            continue
        if redact_sensitive and lowered in SENSITIVE_HEADERS:
            value = REDACTED
        args.extend(["-H", shlex.quote(f"{key}: {value}")])
    return args


def curl_command(
    record: RequestRecord,
    target: str = DEFAULT_TARGET,
    *,
    redact_sensitive: bool = False,
) -> str:
    """Build a curl command that repeats ``record`` against ``target``."""
    url = (target or "").strip()
    if not url:
        raise ValueError("target is required")
    parts = [
        "curl",
        # Keep {}, [] and friends literal; an OpenAPI target may still contain
        # an unfilled {param}.
        "--globoff",
        "--request",
        # A method from an imported archive or a hand-edited data file is not
        # guaranteed to be a bare HTTP token; quote it like every other value.
        shlex.quote(record.method),
        shlex.quote(url),
    ]
    parts.extend(_header_args(record.headers, redact_sensitive=redact_sensitive))
    if record.body:
        # --data-raw never treats a leading @ as a file name.
        parts.extend(["--data-raw", shlex.quote(record.body)])
    return " ".join(parts)
