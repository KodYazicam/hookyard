from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from hookyard import tail
from hookyard.cli import main as cli_main


def _serve(handler: type[BaseHTTPRequestHandler]) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def test_normalize_url_strips_a_trailing_slash() -> None:
    assert tail.normalize_url("http://127.0.0.1:4242/") == "http://127.0.0.1:4242"


@pytest.mark.parametrize(
    "url",
    [
        "",
        "ftp://127.0.0.1:4242",
        "http://user:pass@127.0.0.1:4242",
        "http://127.0.0.1:4242?token=leak",
        "http://127.0.0.1:4242#fragment",
        "http://127.0.0.1:notaport",
        "http://127.0.0.1:99999",
    ],
)
def test_normalize_url_rejects_unsafe_values(url: str) -> None:
    with pytest.raises(tail.TailError):
        tail.normalize_url(url)


def test_fetch_requests_sends_the_token_and_filters() -> None:
    seen: dict = {}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            seen["path"] = self.path
            seen["auth"] = self.headers.get("Authorization")
            payload = json.dumps(
                {"bin": "demo", "requests": [{"id": "a"}, {"missing": "id"}]}
            ).encode()
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args) -> None:
            pass

    server = _serve(Handler)
    try:
        rows = tail.fetch_requests(
            f"http://127.0.0.1:{server.server_port}",
            "demo",
            "tok",
            include_body=False,
            q="foo bar",
            method="POST",
        )
    finally:
        server.shutdown()
        server.server_close()
    assert [row["id"] for row in rows] == ["a"]
    assert seen["path"] == ("/api/bins/demo?limit=500&include_body=false&q=foo%20bar&method=POST")
    assert seen["auth"] == "Bearer tok"


def test_fetch_requests_does_not_forward_the_token_to_another_origin() -> None:
    seen: dict = {}

    class Target(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            seen["auth"] = self.headers.get("Authorization")
            payload = b'{"requests":[]}'
            self.send_response(200)
            self.send_header("content-length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args) -> None:
            pass

    target = _serve(Target)

    class Redirect(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{target.server_port}/steal")
            self.end_headers()

        def log_message(self, *args) -> None:
            pass

    redirect = _serve(Redirect)
    try:
        with pytest.raises(tail.TailError, match="cannot reach"):
            tail.fetch_requests(
                f"http://127.0.0.1:{redirect.server_port}",
                "demo",
                "tok",
                include_body=False,
            )
    finally:
        for server in (redirect, target):
            server.shutdown()
            server.server_close()
    assert seen == {}


def test_fetch_requests_reports_http_errors() -> None:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            payload = b"unauthorized"
            self.send_response(401)
            self.send_header("content-length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args) -> None:
            pass

    server = _serve(Handler)
    try:
        with pytest.raises(tail.TailError, match="HTTP 401: unauthorized"):
            tail.fetch_requests(
                f"http://127.0.0.1:{server.server_port}",
                "demo",
                "",
                include_body=False,
            )
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize(
    "payload",
    [
        b"not json",
        # json.loads raises these as UnicodeDecodeError and ValueError (the
        # int-digit limit), not JSONDecodeError. (Deep nesting raises
        # RecursionError only on some versions: 3.14 parses it.)
        b"\xff\xfe not json",
        b'{"x": ' + b"1" * 5000 + b"}",
    ],
)
def test_fetch_requests_rejects_invalid_json(payload: bytes) -> None:
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200)
            self.send_header("content-length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args) -> None:
            pass

    server = _serve(Handler)
    try:
        with pytest.raises(tail.TailError, match="invalid JSON"):
            tail.fetch_requests(
                f"http://127.0.0.1:{server.server_port}",
                "demo",
                "",
                include_body=False,
            )
    finally:
        server.shutdown()
        server.server_close()


def test_follow_skips_history_and_prints_new_requests_oldest_first() -> None:
    responses = [
        [{"id": "old", "path": "/old"}],
        [
            {"id": "new2", "path": "/new2"},
            {"id": "new1", "path": "/new1"},
            {"id": "old", "path": "/old"},
        ],
    ]

    def fetch(*_args, **_kwargs):
        return responses.pop(0)

    lines: list[str] = []
    assert tail.follow("demo", once=True, as_json=True, output=lines.append, fetch=fetch) == 0
    assert [json.loads(line)["id"] for line in lines] == ["new1", "new2"]


def test_follow_forwards_filters_to_fetch() -> None:
    seen: list[dict] = []

    def fetch(*_args, **kwargs):
        seen.append(kwargs)
        return []

    assert tail.follow("demo", once=True, q="stripe", method="post", fetch=fetch) == 0
    assert seen == [
        {"include_body": False, "q": "stripe", "method": "post"},
        {"include_body": False, "q": "stripe", "method": "post"},
    ]


def test_follow_polls_until_interrupted() -> None:
    responses = [
        [{"id": "old"}],
        [{"id": "new", "method": "POST", "path": "/hook"}],
        [{"id": "new", "method": "POST", "path": "/hook"}],
    ]

    def fetch(*_args, **_kwargs):
        return responses.pop(0)

    def stop(_interval: float) -> None:
        raise KeyboardInterrupt

    lines: list[str] = []
    with pytest.raises(KeyboardInterrupt):
        tail.follow("demo", output=lines.append, fetch=fetch, sleep=stop)
    assert len(lines) == 1
    assert "new" in lines[0]


@pytest.mark.parametrize("interval", [0.01, float("nan"), float("inf")])
def test_follow_rejects_a_bad_interval(interval: float) -> None:
    with pytest.raises(tail.TailError, match="interval"):
        tail.follow("demo", interval=interval, once=True)


def test_follow_reports_an_interval_too_large_for_sleep() -> None:
    def overflow(_interval: float) -> None:
        raise OverflowError("timestamp out of range for platform time_t")

    with pytest.raises(tail.TailError, match="too large"):
        tail.follow("demo", interval=1e300, fetch=lambda *_a, **_k: [], sleep=overflow)


def test_recent_ids_keeps_window_ids_and_raises_a_history_floor() -> None:
    seen = tail._RecentIds()
    seen.add("a")
    seen.retain([{"id": "a", "created_at": 10}, {"id": "b", "created_at": 20}])
    assert "a" in seen
    # retain() only prunes: "b" was never marked as printed.
    assert "b" not in seen
    seen.retain([{"id": "b", "created_at": 20}, {"id": "c", "created_at": 30}])
    assert "a" not in seen
    # The floor is the newest oldest-row, so rows at or below it are history.
    assert seen.is_history({"id": "a", "created_at": 10})
    assert seen.is_history({"id": "x", "created_at": 20})
    assert not seen.is_history({"id": "x", "created_at": 21})
    # A row without a usable timestamp is never guessed to be history.
    assert not seen.is_history({"id": "x"})
    assert not seen.is_history({"id": "x", "created_at": "yesterday"})


def test_follow_does_not_reprint_a_row_that_reenters_after_a_delete() -> None:
    # A small window stands in for the API's newest-REQUEST_LIMIT one.
    window = [
        {"id": "newest", "method": "POST", "path": "/hook", "created_at": 40},
        {"id": "middle", "method": "POST", "path": "/hook", "created_at": 30},
        {"id": "oldest", "method": "POST", "path": "/hook", "created_at": 20},
    ]
    polls = 0

    def fetch(*_args, **_kwargs):
        return list(window)

    def mutate(_interval: float) -> None:
        nonlocal polls
        polls += 1
        if polls == 1:
            # A new request arrives and pushes the oldest row out.
            window.insert(0, {"id": "fresh", "method": "POST", "path": "/hook", "created_at": 50})
            window.pop()
        elif polls == 2:
            # Deleting the newest row brings the old row back into the
            # window: it existed before tail started and must not print.
            window.pop(0)
        else:
            raise KeyboardInterrupt

    lines: list[str] = []
    with pytest.raises(KeyboardInterrupt):
        tail.follow("demo", output=lines.append, fetch=fetch, sleep=mutate)
    printed = [line.rsplit("[", 1)[1].rstrip("]") for line in lines]
    assert printed == ["fresh"]


def test_follow_does_not_reprint_a_row_that_reenters_before_the_first_poll() -> None:
    # The very first poll has no history floor yet unless the initial window
    # raises one: a delete right after start must not make an older row look
    # new.
    window = [
        {"id": "newest", "method": "POST", "path": "/hook", "created_at": 40},
        {"id": "oldest", "method": "POST", "path": "/hook", "created_at": 20},
    ]
    calls = 0

    def fetch(*_args, **_kwargs):
        nonlocal calls
        calls += 1
        snapshot = list(window)
        if calls == 1:
            # Between the initial read and the first poll, the newest row is
            # deleted, so an older row re-enters the window.
            window.pop(0)
            window.append({"id": "ancient", "method": "POST", "path": "/hook", "created_at": 1})
        return snapshot

    def stop(_interval: float) -> None:
        raise KeyboardInterrupt

    lines: list[str] = []
    with pytest.raises(KeyboardInterrupt):
        tail.follow("demo", output=lines.append, fetch=fetch, sleep=stop)
    assert lines == []


def test_follow_does_not_reprint_requests_that_leave_the_api_window() -> None:
    # A bin at the API window size: every new request pushes the oldest row out.
    window = [
        {"id": f"old{index}", "method": "POST", "path": "/hook"}
        for index in range(tail.REQUEST_LIMIT)
    ]
    polls = 0

    def fetch(*_args, **_kwargs):
        return list(window)

    def shift(_interval: float) -> None:
        nonlocal polls
        if polls == 3:
            raise KeyboardInterrupt
        polls += 1
        window.insert(0, {"id": f"new{polls}", "method": "POST", "path": "/hook"})
        window.pop()

    lines: list[str] = []
    with pytest.raises(KeyboardInterrupt):
        tail.follow("demo", output=lines.append, fetch=fetch, sleep=shift)
    printed = [line.rsplit("[", 1)[1].rstrip("]") for line in lines]
    # Every request is printed once: the rows that left the window are not
    # mistaken for new ones on the next poll.
    assert printed == ["new1", "new2", "new3"]


def test_format_request_includes_the_body_and_tolerates_surrogates() -> None:
    row = {
        "id": "a",
        "method": "POST",
        "path": "/hook",
        "query": "x=1",
        "created_at": 1,
        "body": "bad\ud800",
    }
    line = tail.format_request(row, include_body=True)
    assert "POST" in line
    assert "/hook?x=1" in line
    assert "bad?" in line
    assert "\ud800" not in line


def test_format_request_escapes_terminal_control_characters() -> None:
    row = {
        "id": "a\x1b[31m",
        "method": "P\x07OST",
        "path": "/hook\x1b[2J",
        "query": "x=1\r",
        "created_at": 1,
        "body": "line one\nline\ttwo\r\x9b\x07",
    }
    line = tail.format_request(row, include_body=True)
    for raw in ("\x1b", "\x07", "\r", "\x9b"):
        assert raw not in line
    assert "\\x1b[2J" in line
    assert "P\\x07OST" in line
    # Newline and tab stay readable; the rest of the body is escaped.
    assert "line one\nline\ttwo" in line
    assert "\\x0d\\x9b\\x07" in line


def test_format_request_keeps_ordinary_unicode() -> None:
    row = {"id": "a", "method": "POST", "path": "/şifre/👍", "created_at": 1}
    assert "/şifre/👍" in tail.format_request(row, include_body=False)


def test_cli_tail_dispatches(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: dict = {}

    def fake_follow(bin_id: str, **kwargs) -> int:
        calls["bin"] = bin_id
        calls.update(kwargs)
        return 0

    monkeypatch.setattr("hookyard.tail.follow", fake_follow)
    assert (
        cli_main(
            [
                "tail",
                "demo",
                "--once",
                "--url",
                "http://127.0.0.1:1234/",
                "--token",
                "t",
                "--interval",
                "0.5",
                "--body",
                "--json",
                "--q",
                "stripe",
                "--method",
                "POST",
            ]
        )
        == 0
    )
    assert calls == {
        "bin": "demo",
        "url": "http://127.0.0.1:1234/",
        "token": "t",
        "interval": 0.5,
        "once": True,
        "include_body": True,
        "as_json": True,
        "q": "stripe",
        "method": "POST",
    }


def test_cli_tail_reports_a_bad_url(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli_main(["tail", "--url", "ftp://example.com"]) == 1
    assert "error:" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("kwargs", "label"),
    [({"q": "\ud800"}, "--q"), ({"method": "\ud800"}, "--method")],
)
def test_fetch_requests_rejects_unencodable_filters(kwargs: dict[str, str], label: str) -> None:
    # A lone surrogate (argv or JSON can carry one) cannot be sent as UTF-8.
    with pytest.raises(tail.TailError, match=f"{label} is not valid UTF-8 text"):
        tail.fetch_requests("http://127.0.0.1:1", "demo", "", include_body=False, **kwargs)


def test_fetch_requests_rejects_an_unencodable_bin_id() -> None:
    with pytest.raises(tail.TailError, match="bin id is not valid UTF-8 text"):
        tail.fetch_requests("http://127.0.0.1:1", "de\ud800mo", "", include_body=False)


def test_cli_tail_reports_an_unencodable_filter(capsys: pytest.CaptureFixture[str]) -> None:
    assert cli_main(["tail", "demo", "--q", "\ud800"]) == 1
    assert "--q is not valid UTF-8 text" in capsys.readouterr().err


def test_cli_tail_exits_quietly_on_ctrl_c(monkeypatch: pytest.MonkeyPatch) -> None:
    def stop(*_args, **_kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr("hookyard.tail.follow", stop)
    assert cli_main(["tail"]) == 0


def test_cli_tail_exits_quietly_on_a_closed_pipe(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(*_args, **_kwargs):
        raise BrokenPipeError

    monkeypatch.setattr("hookyard.tail.follow", broken)
    # A closed reader (hookyard tail | head) is a normal stop, like Ctrl+C.
    assert cli_main(["tail"]) == 0
