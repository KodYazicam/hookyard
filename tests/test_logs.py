from __future__ import annotations

import logging

import pytest

from hookyard.logs import (
    RedactTokenFilter,
    install_access_log_redaction,
    redact_token,
)


@pytest.mark.parametrize(
    "value, expected",
    [
        ("GET /?token=secret HTTP/1.1", "GET /?token=[redacted] HTTP/1.1"),
        ("/ws?token=a%20b&x=1", "/ws?token=[redacted]&x=1"),
        ("/?TOKEN=secret", "/?TOKEN=[redacted]"),
        ("/?token=one&token=two", "/?token=[redacted]&token=[redacted]"),
        # The server decodes the name before authenticating, so the log must
        # redact any percent-encoded spelling of "token" too.
        ("/?%74oken=secret", "/?%74oken=[redacted]"),
        ("/?%54%4F%4B%45%4E=secret", "/?%54%4F%4B%45%4E=[redacted]"),
        ("/?access_token=keep&token=secret", "/?access_token=keep&token=[redacted]"),
        ("/?foo=1;token=secret", "/?foo=1;token=[redacted]"),
        # Longer parameter names are not the token parameter.
        ("mytoken=keep access_token=keep", "mytoken=keep access_token=keep"),
        ("no query here", "no query here"),
    ],
)
def test_redact_token(value: str, expected: str) -> None:
    assert redact_token(value) == expected


def _record(msg: str, args: object, name: str = "uvicorn.access") -> logging.LogRecord:
    return logging.LogRecord(
        name,
        logging.INFO,
        __file__,
        1,
        msg,
        args,
        None,  # type: ignore[arg-type]
    )


def test_filter_redacts_http_access_log() -> None:
    record = _record(
        '%s - "%s %s HTTP/%s" %d',
        ("127.0.0.1:1", "GET", "/?token=secret", "1.1", 200),
    )
    assert RedactTokenFilter().filter(record)
    message = record.getMessage()
    assert "secret" not in message
    assert "token=[redacted]" in message


def test_filter_redacts_websocket_access_log() -> None:
    # uvicorn logs the WebSocket handshake on its error logger, not the
    # access logger.
    record = _record(
        '%s - "WebSocket %s" %d',
        ("127.0.0.1:1", "/ws?token=secret&x=1", 403),
        name="uvicorn.error",
    )
    assert RedactTokenFilter().filter(record)
    message = record.getMessage()
    assert "secret" not in message
    assert "token=[redacted]&x=1" in message


def test_filter_redacts_mapping_arguments_and_the_message() -> None:
    # LogRecord unwraps a one-item tuple holding the mapping.
    record = _record("%(path)s token=secret", ({"path": "/?token=secret"},))
    assert RedactTokenFilter().filter(record)
    message = record.getMessage()
    assert "secret" not in message
    assert message == "/?token=[redacted] token=[redacted]"


def test_install_is_idempotent() -> None:
    logger = logging.getLogger("hookyard.test.access")
    logger.filters.clear()
    try:
        install_access_log_redaction(logger)
        install_access_log_redaction(logger)
        assert len(logger.filters) == 1
        assert isinstance(logger.filters[0], RedactTokenFilter)
    finally:
        logger.filters.clear()


def test_install_covers_the_websocket_handshake_logger() -> None:
    # The HTTP access log and the WebSocket handshake (uvicorn.error) must
    # both be filtered: the feed URL carries the token in its query string.
    loggers = [
        logging.getLogger("uvicorn.access"),
        logging.getLogger("uvicorn.error"),
    ]
    for logger in loggers:
        logger.filters.clear()
    try:
        install_access_log_redaction()
        install_access_log_redaction()
        for logger in loggers:
            assert len(logger.filters) == 1
            assert isinstance(logger.filters[0], RedactTokenFilter)
    finally:
        for logger in loggers:
            logger.filters.clear()
