from __future__ import annotations

import shlex
import shutil
import subprocess

import pytest

from hookyard.curl import DEFAULT_TARGET, curl_command
from hookyard.store import RequestRecord, new_record


def _record(
    body: str = "",
    headers: dict[str, str] | None = None,
    method: str = "POST",
) -> RequestRecord:
    return new_record(
        "demo",
        method,
        "/hook",
        "a=1",
        headers or {},
        body,
        "127.0.0.1",
        size=len(body.encode("utf-8", errors="replace")),
    )


def test_curl_command_quotes_every_argument() -> None:
    body = "line one\nit's $HOME `id` \\ end"
    headers = {"x-note": "it's a header", "content-type": "application/json"}
    target = "http://127.0.0.1:3000/hook?left=1&right=it's"
    command = curl_command(_record(body, headers), target)

    parts = shlex.split(command)
    assert parts[0] == "curl"
    assert "--globoff" in parts
    assert parts[parts.index("--request") + 1] == "POST"
    assert target in parts
    assert "x-note: it's a header" in parts
    assert parts[parts.index("--data-raw") + 1] == body


def test_curl_command_quotes_a_hostile_method() -> None:
    # A record from an archive or a hand-edited data file can carry anything.
    record = _record()
    record.method = "POST; touch /tmp/pwned"
    parts = shlex.split(curl_command(record))
    assert parts[parts.index("--request") + 1] == "POST; touch /tmp/pwned"
    # The injected words stay inside that one argument instead of becoming
    # a command of their own.
    assert [part for part in parts if "touch" in part] == ["POST; touch /tmp/pwned"]


def test_curl_command_skips_hop_by_hop_headers() -> None:
    headers = {
        "Host": "example.test",
        "Content-Length": "3",
        "Connection": "keep-alive",
        "Transfer-Encoding": "chunked",
        "X-Keep": "yes",
    }
    parts = shlex.split(curl_command(_record("abc", headers)))
    header_values = [parts[index + 1] for index, part in enumerate(parts) if part == "-H"]
    # The command also suppresses curl's automatic Content-Type (the capture
    # has none); that is not one of the captured headers under test here.
    assert [value for value in header_values if value != "Content-Type:"] == ["X-Keep: yes"]


def test_curl_command_redacts_sensitive_headers_on_request() -> None:
    headers = {
        "Authorization": "Bearer secret",
        "Cookie": "session=secret",
        "X-API-Key": "key",
        "Content-Type": "text/plain",
    }
    plain = curl_command(_record("x", headers))
    assert "Bearer secret" in plain
    assert "session=secret" in plain

    redacted = curl_command(_record("x", headers), redact_sensitive=True)
    assert "Bearer secret" not in redacted
    assert "session=secret" not in redacted
    parts = shlex.split(redacted)
    assert "Authorization: [redacted]" in parts
    assert "Cookie: [redacted]" in parts
    assert "X-API-Key: [redacted]" in parts
    assert "Content-Type: text/plain" in parts


def test_curl_command_omits_empty_body_and_keeps_the_method() -> None:
    parts = shlex.split(curl_command(_record("", method="GET"), DEFAULT_TARGET))
    assert "--data-raw" not in parts
    assert parts[parts.index("--request") + 1] == "GET"


def test_curl_command_requires_a_target() -> None:
    with pytest.raises(ValueError, match="target"):
        curl_command(_record(), "  ")


def test_curl_command_pipes_a_nul_body() -> None:
    # No shell can pass NUL in an argument, so the body goes through stdin.
    command = curl_command(_record("a\x00b"), DEFAULT_TARGET)
    assert command.startswith("printf '")
    assert "\x00" not in command
    assert "--data-binary @-" in command
    assert "--data-raw" not in command


@pytest.mark.skipif(shutil.which("bash") is None, reason="needs a POSIX shell")
def test_curl_command_nul_body_reproduces_the_exact_bytes() -> None:
    body = "a\x00b é \\ 100% 'q'"
    prefix, separator, rest = curl_command(_record(body), DEFAULT_TARGET).partition(" | ")
    assert separator
    assert rest.startswith("curl ")
    out = subprocess.run(["bash", "-c", prefix], capture_output=True, check=True).stdout
    assert out == body.encode("utf-8")


def test_curl_command_keeps_a_header_on_one_line() -> None:
    # A value from an imported archive must not smuggle a second header into
    # the pasted command, and NUL can never be in an argument.
    headers = {"x-test": "1\r\nx-evil: injected", "x-nul": "a\x00b"}
    parts = shlex.split(curl_command(_record("", headers)))
    values = [parts[index + 1] for index, part in enumerate(parts) if part == "-H"]
    assert values == ["x-test: 1  x-evil: injected", "x-nul: a b"]


def test_curl_command_sends_a_header_with_an_empty_value() -> None:
    # curl reads "Name: " as "remove this header"; "Name;" sends it empty.
    headers = {"x-empty": "", "x-blank": "   ", "x-keep": "v"}
    parts = shlex.split(curl_command(_record("", headers)))
    values = [parts[index + 1] for index, part in enumerate(parts) if part == "-H"]
    assert values == ["x-empty;", "x-blank;", "x-keep: v"]


def test_curl_command_nul_body_never_starts_the_format_with_a_dash() -> None:
    # Some printfs parse a format starting with "-" as options (dash:
    # "Illegal option -a") and write nothing, which would pipe an empty body.
    command = curl_command(_record("-\x00b"), DEFAULT_TARGET)
    assert command.startswith("printf '\\055")


def test_curl_command_suppresses_the_content_type_curl_would_add() -> None:
    # curl adds application/x-www-form-urlencoded to every --data* request;
    # the capture carried no Content-Type, so the command must suppress it
    # ("Content-Type:" removes curl's automatic header) to stay faithful.
    parts = shlex.split(curl_command(_record("hello")))
    values = [parts[index + 1] for index, part in enumerate(parts) if part == "-H"]
    assert values == ["Content-Type:"]
    assert parts[parts.index("--data-raw") + 1] == "hello"


def test_curl_command_keeps_a_captured_content_type() -> None:
    # An explicit header - even an empty one - is the capture's, not curl's.
    headers = {"Content-Type": "text/plain"}
    parts = shlex.split(curl_command(_record("hello", headers)))
    values = [parts[index + 1] for index, part in enumerate(parts) if part == "-H"]
    assert values == ["Content-Type: text/plain"]

    empty = shlex.split(curl_command(_record("hello", {"content-type": ""})))
    values = [empty[index + 1] for index, part in enumerate(empty) if part == "-H"]
    assert values == ["content-type;"]


def test_curl_command_adds_no_content_type_without_a_body() -> None:
    parts = shlex.split(curl_command(_record(""), DEFAULT_TARGET))
    assert "-H" not in parts


@pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX shell")
def test_curl_command_dash_leading_nul_body_survives_posix_sh() -> None:
    body = "-abc\x00def"
    prefix, separator, rest = curl_command(_record(body), DEFAULT_TARGET).partition(" | ")
    assert separator
    assert rest.startswith("curl ")
    # /bin/sh is dash on Debian, whose printf rejects a leading "-" in the
    # format; the body must still arrive byte for byte.
    out = subprocess.run(["sh", "-c", prefix], capture_output=True, check=True).stdout
    assert out == body.encode("utf-8")
