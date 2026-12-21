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


def _header_text(value: object) -> str:
    """One line of a header field: HTTP cannot carry CR, LF, or NUL.

    Quoting keeps them inside one shell argument, but curl still splits the
    value into extra headers on a line break, so a value from an imported
    archive must not smuggle a second header into the command.
    """
    return str(value).translate({0: " ", ord("\r"): " ", ord("\n"): " "})


def _header_arg(key: object, value: object) -> str:
    """One curl ``-H`` argument.

    curl reads ``Name: `` (nothing after the colon) as "remove this header",
    so an empty value must use the ``Name;`` form to be sent as an empty
    header instead of being dropped.
    """
    name = _header_text(key)
    text = _header_text(value)
    return f"{name};" if not text.strip() else f"{name}: {text}"


def _header_args(headers: dict[str, str], *, redact_sensitive: bool) -> list[str]:
    args: list[str] = []
    for key, value in headers.items():
        lowered = str(key).lower()
        if lowered in SKIP_HEADERS:
            continue
        if redact_sensitive and lowered in SENSITIVE_HEADERS:
            value = REDACTED
        args.extend(["-H", shlex.quote(_header_arg(key, value))])
    return args


def _printf_format(data: bytes) -> str:
    """A printf format that writes ``data`` byte for byte.

    A shell cannot pass a NUL in an argument, so such a body is piped
    instead. Everything but printable ASCII is an octal escape: the command
    then reproduces the exact bytes whatever the terminal encoding is.
    """
    pieces: list[str] = []
    for index, byte in enumerate(data):
        char = chr(byte)
        if index == 0 and char == "-":
            # Some printfs parse a format starting with "-" as options
            # (dash: "Illegal option -a") and write nothing, so the leading
            # dash becomes its octal escape and the format starts with "\\".
            pieces.append(f"\\{byte:03o}")
        elif char == "'":
            pieces.append("'\\''")
        elif char == "\\":
            pieces.append("\\\\")
        elif char == "%":
            pieces.append("%%")
        elif 0x20 <= byte < 0x7F:
            pieces.append(char)
        else:
            pieces.append(f"\\{byte:03o}")
    return "".join(pieces)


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
    prefix = ""
    if record.body:
        if not any(str(key).lower() == "content-type" for key in record.headers):
            # curl adds a default Content-Type to every --data* request. The
            # capture sent none, so suppress it with the empty form instead of
            # letting the replayed request carry a header the original did not.
            parts.extend(["-H", shlex.quote("Content-Type:")])
        if "\x00" in record.body:
            # A shell cannot put NUL into an argument: pipe the exact bytes
            # into curl's stdin instead of sending a truncated body.
            data = record.body.encode("utf-8", errors="replace")
            prefix = f"printf '{_printf_format(data)}' | "
            parts.extend(["--data-binary", "@-"])
        else:
            # --data-raw never treats a leading @ as a file name.
            parts.extend(["--data-raw", shlex.quote(record.body)])
    return prefix + " ".join(parts)
