"""Redact secrets from the HTTP access log.

The UI accepts ``?token=...`` and uvicorn logs the full request path with its
query string. A token must never reach the terminal, a log file, or a
container log, so the access logger gets a filter that rewrites every
``token=`` value before the record is formatted.
"""

from __future__ import annotations

import logging
import re
from urllib.parse import unquote

REDACTED = "[redacted]"
# Loggers that print request lines: the HTTP access log and the WebSocket
# handshake ("WebSocket /ws?token=…" [accepted]), which uvicorn logs on its
# error logger instead.
DEFAULT_LOGGERS = ("uvicorn.access", "uvicorn.error")
# Match the query parameter, not a longer name like access_token or mytoken:
# the \b only fires between a non-word character (or the start) and "token".
TOKEN_QUERY_RE = re.compile(r"(?i)(\btoken=)[^&\s\"]*")
# A query pair in a logged request line: separator, name, value. The name is
# matched raw because the server decodes it before comparing it to "token".
QUERY_PAIR_RE = re.compile(r"(?i)([?&;])([^=&\s\"]+)=([^&\s\"]*)")


def _redact_pair(match: re.Match[str]) -> str:
    separator, name, _value = match.groups()
    if unquote(name).lower() != "token":
        return match.group(0)
    # Keep the original spelling of the name: only the value is a secret.
    return f"{separator}{name}={REDACTED}"


def redact_token(value: str) -> str:
    """Replace every ``token=...`` query value in a log string.

    The name may be percent-encoded (``%74oken``) or cased differently, since
    the server decodes it before authenticating. The literal fallback also
    covers a bare ``token=`` outside a query pair.
    """
    value = QUERY_PAIR_RE.sub(_redact_pair, value)
    return TOKEN_QUERY_RE.sub(rf"\1{REDACTED}", value)


class RedactTokenFilter(logging.Filter):
    """Strip token query values from access-log messages and arguments."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.args, tuple):
            record.args = tuple(
                redact_token(arg) if isinstance(arg, str) else arg for arg in record.args
            )
        elif isinstance(record.args, dict):
            record.args = {
                key: redact_token(value) if isinstance(value, str) else value
                for key, value in record.args.items()
            }
        if isinstance(record.msg, str):
            record.msg = redact_token(record.msg)
        return True


def install_access_log_redaction(logger: logging.Logger | None = None) -> None:
    """Attach the filter once to every logger that prints request lines.

    Without an explicit logger both uvicorn loggers are covered: the access
    logger for HTTP and the error logger for the WebSocket handshake, whose
    path carries the token the UI puts in the feed URL.
    """
    targets = (
        [logger] if logger is not None else [logging.getLogger(name) for name in DEFAULT_LOGGERS]
    )
    for target in targets:
        if not any(isinstance(item, RedactTokenFilter) for item in target.filters):
            target.addFilter(RedactTokenFilter())
