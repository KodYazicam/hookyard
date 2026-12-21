from __future__ import annotations

import asyncio
import http.client
import io
import json
import threading
from collections.abc import Callable
from functools import partial
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError

import pytest

from hookyard import archive, mcp
from hookyard.persist import JsonFileStore
from hookyard.store import new_record


def test_base_url_accepts_loopback(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOOKYARD_URL", "http://127.0.0.1:4242")
    assert mcp._base_url() == "http://127.0.0.1:4242"
    monkeypatch.setenv("HOOKYARD_URL", "http://localhost:4242/")
    assert mcp._base_url() == "http://localhost:4242"
    monkeypatch.setenv("HOOKYARD_URL", "http://[::1]:4242")
    assert mcp._base_url() == "http://[::1]:4242"


@pytest.mark.parametrize(
    "url",
    [
        "http://example.com:4242",
        "http://10.0.0.5:4242",
        "ftp://127.0.0.1:4242",
        "http://user:pass@127.0.0.1:4242",
        "http://127.0.0.1:4242?token=leak",
        "http://127.0.0.1:4242#fragment",
        "http://127.0.0.1:notaport",
        "http://127.0.0.1:99999",
        "",
    ],
)
def test_base_url_rejects_unsafe_values(monkeypatch: pytest.MonkeyPatch, url: str) -> None:
    monkeypatch.setenv("HOOKYARD_URL", url)
    with pytest.raises(ValueError):
        mcp._base_url()


def test_summary_omits_body_and_headers() -> None:
    summary = mcp._summary(
        {
            "id": "abc",
            "method": "POST",
            "path": "/hook",
            "query": "",
            "headers": {"authorization": "Bearer secret"},
            "body": '{"secret":"value"}',
            "content_type": "application/json",
            "remote": "127.0.0.1",
            "created_at": 1.0,
            "size": 10,
            "signatures": {"github": True},
        }
    )
    assert summary["id"] == "abc"
    assert "body" not in summary
    assert "headers" not in summary
    assert summary["signatures"] == {"github": True}


def test_redact_headers_is_case_insensitive() -> None:
    redacted = mcp._redact_headers(
        {
            "Authorization": "Bearer secret",
            "X-API-Key": "key",
            "Content-Type": "application/json",
        }
    )
    assert redacted["Authorization"] == "[redacted]"
    assert redacted["X-API-Key"] == "[redacted]"
    assert redacted["Content-Type"] == "application/json"


def test_truncate() -> None:
    assert mcp._truncate("abcd", 10) == ("abcd", False)
    assert mcp._truncate("abcdef", 3) == ("abc", True)


def test_server_registers_default_tools(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("HOOKYARD_MCP_ALLOW_REPLAY", raising=False)
    server = mcp.build_server()
    names = {tool.name for tool in asyncio.run(server.list_tools())}
    assert names == {
        "health",
        "list_bins",
        "list_requests",
        "get_request",
        "suggest_replay",
        "list_presets",
        "diff_requests",
        "export_curl",
        "list_replay_audit",
        "pin_bin",
        "purge_bin",
        "export_bin",
        "import_bin",
        "prune_bins",
    }


def test_replay_tool_is_opt_in(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOOKYARD_MCP_ALLOW_REPLAY", "1")
    server = mcp.build_server()
    names = {tool.name for tool in asyncio.run(server.list_tools())}
    assert "replay_request" in names
    assert names == {
        "health",
        "list_bins",
        "list_requests",
        "get_request",
        "suggest_replay",
        "list_presets",
        "diff_requests",
        "export_curl",
        "list_replay_audit",
        "pin_bin",
        "purge_bin",
        "export_bin",
        "import_bin",
        "prune_bins",
        "replay_request",
    }


def test_list_requests_forwards_encoded_filters(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []

    def fake_get(path: str) -> dict:
        calls.append(path)
        return {"requests": []}

    monkeypatch.setattr(mcp, "_get", fake_get)
    result = mcp.list_requests("demo", limit=5, q="a b&c", method="post")
    assert calls == ["/api/bins/demo?limit=5&include_body=false&q=a%20b%26c&method=post"]
    assert result["bin"] == "demo"
    assert result["requests"] == []


def test_suggest_replay_truncates_example_body(monkeypatch: pytest.MonkeyPatch) -> None:
    long_body = "x" * (mcp.MAX_EXAMPLE_CHARS + 10)
    monkeypatch.setattr(
        mcp,
        "_get",
        lambda path: {
            "matched": True,
            "target": "http://127.0.0.1:3000/hook",
            "operation": {"operation_id": "hook", "body": long_body},
        },
    )
    result = mcp.suggest_replay("demo", "abc")
    assert result["operation"]["body_truncated"] is True
    assert len(result["operation"]["body"]) == mcp.MAX_EXAMPLE_CHARS


def test_export_curl_redacts_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []

    def fake_get(path: str) -> dict:
        calls.append(path)
        return {"curl": "curl --globoff --request POST http://127.0.0.1:3000/webhook"}

    monkeypatch.setattr(mcp, "_get", fake_get)
    assert mcp.export_curl("demo", "abc")["curl"].startswith("curl ")
    assert calls == ["/api/bins/demo/abc/curl?redact=true"]

    mcp.export_curl(
        "demo",
        "abc",
        target="http://127.0.0.1:3000/hook",
        include_sensitive_headers=True,
    )
    assert calls[-1] == ("/api/bins/demo/abc/curl?target=http%3A%2F%2F127.0.0.1%3A3000%2Fhook")


def test_replay_request_is_disabled_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("HOOKYARD_MCP_ALLOW_REPLAY", raising=False)
    with pytest.raises(RuntimeError, match="disabled"):
        mcp.replay_request("demo", "abc", target="http://127.0.0.1:9/hook")


def test_replay_request_requires_exactly_one_selector(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HOOKYARD_MCP_ALLOW_REPLAY", "yes")
    with pytest.raises(RuntimeError, match="exactly one"):
        mcp.replay_request("demo", "abc")
    with pytest.raises(RuntimeError, match="exactly one"):
        mcp.replay_request(
            "demo",
            "abc",
            target="http://127.0.0.1:9/hook",
            preset="local",
        )


def test_replay_request_truncates_and_redacts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HOOKYARD_MCP_ALLOW_REPLAY", "true")
    calls: list[tuple[str, dict]] = []

    def fake_post(path: str, payload: dict, timeout: float = 10) -> dict:
        calls.append((path, payload))
        return {
            "ok": True,
            "status": 200,
            "headers": {
                "Set-Cookie": "session=secret",
                "Content-Type": "application/json",
            },
            "body": "y" * 30_000,
        }

    monkeypatch.setattr(mcp, "_post", fake_post)
    result = mcp.replay_request("demo", "abc", preset="local", max_body_chars=10)
    assert calls == [("/api/bins/demo/abc/replay", {"preset": "local"})]
    assert result["body"] == "y" * 10
    assert result["body_truncated"] is True
    assert result["headers"]["Set-Cookie"] == "[redacted]"
    assert result["headers"]["Content-Type"] == "application/json"


def test_replay_request_sends_target(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOOKYARD_MCP_ALLOW_REPLAY", "on")
    calls: list[tuple[str, dict]] = []

    def fake_post(path: str, payload: dict, timeout: float = 10) -> dict:
        calls.append((path, payload))
        return {"ok": True, "status": 200, "headers": {}, "body": ""}

    monkeypatch.setattr(mcp, "_post", fake_post)
    result = mcp.replay_request("demo", "abc", target="http://127.0.0.1:3000/hook")
    assert calls == [("/api/bins/demo/abc/replay", {"target": "http://127.0.0.1:3000/hook"})]
    assert result["ok"] is True


def test_replay_request_waits_longer_than_the_default_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HOOKYARD_MCP_ALLOW_REPLAY", "1")
    timeouts: list[float] = []

    def fake_post(path: str, payload: dict, timeout: float = 10) -> dict:
        timeouts.append(timeout)
        return {"ok": True, "status": 200, "headers": {}, "body": ""}

    monkeypatch.setattr(mcp, "_post", fake_post)
    mcp.replay_request("demo", "abc", target="http://127.0.0.1:3000/hook")
    # The inspector may spend its own 10 s replay timeout before answering.
    assert timeouts == [mcp.REPLAY_TIMEOUT]
    assert mcp.REPLAY_TIMEOUT > 10


def test_replay_request_surfaces_429_without_retrying(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HOOKYARD_MCP_ALLOW_REPLAY", "1")
    calls: list[str] = []

    def fake_urlopen(request, timeout=10):  # type: ignore[no-untyped-def]
        calls.append(request.full_url)
        raise HTTPError(
            request.full_url,
            429,
            "Too Many Requests",
            {"Retry-After": "42"},
            io.BytesIO(b'{"error":"replay rate limit exceeded","limit":10,"retry_after":42}'),
        )

    monkeypatch.setattr(mcp, "_open_url", fake_urlopen)
    with pytest.raises(RuntimeError, match="429") as info:
        mcp.replay_request("demo", "abc", target="http://127.0.0.1:9/hook")

    message = str(info.value)
    assert "rate limit" in message
    assert "42" in message
    assert len(calls) == 1


def test_mcp_http_error_stream_is_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    stream = io.BytesIO(b'{"error":"nope"}')

    def fake_open(request, timeout=10):  # type: ignore[no-untyped-def]
        raise HTTPError(request.full_url, 500, "Server Error", {}, stream)

    monkeypatch.setattr(mcp, "_open_url", fake_open)
    with pytest.raises(RuntimeError, match="HTTP 500"):
        mcp._get("/health")
    assert stream.closed


def test_request_ignores_environment_proxies(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Ok(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = b'{"status":"ok"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Ok)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("HOOKYARD_URL", f"http://127.0.0.1:{server.server_port}")
    # A proxy must never see the bearer token or webhook data for loopback.
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:9")
    monkeypatch.setenv("NO_PROXY", "")
    monkeypatch.setenv("no_proxy", "")
    try:
        assert mcp.health() == {"status": "ok"}
    finally:
        server.shutdown()
        server.server_close()


def test_request_does_not_forward_the_token_to_another_origin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: dict[str, str | None] = {}

    class Target(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            seen["auth"] = self.headers.get("Authorization")
            body = b'{"status":"ok"}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: object) -> None:
            return

    target = ThreadingHTTPServer(("127.0.0.1", 0), Target)
    threading.Thread(target=target.serve_forever, daemon=True).start()

    class Redirect(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{target.server_port}/steal")
            self.end_headers()

        def log_message(self, *args: object) -> None:
            return

    redirect = ThreadingHTTPServer(("127.0.0.1", 0), Redirect)
    threading.Thread(target=redirect.serve_forever, daemon=True).start()
    monkeypatch.setenv("HOOKYARD_URL", f"http://127.0.0.1:{redirect.server_port}")
    monkeypatch.setenv("HOOKYARD_TOKEN", "super-secret")
    try:
        with pytest.raises(RuntimeError, match="cannot reach hookyard"):
            mcp.health()
    finally:
        for server in (redirect, target):
            server.shutdown()
            server.server_close()
    assert seen == {}


def test_request_follows_a_same_origin_redirect(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[str | None] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/start":
                self.send_response(302)
                self.send_header("Location", "/health")
                self.end_headers()
                return
            seen.append(self.headers.get("Authorization"))
            body = b'{"status":"ok"}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    monkeypatch.setenv("HOOKYARD_URL", f"http://127.0.0.1:{server.server_port}")
    monkeypatch.setenv("HOOKYARD_TOKEN", "tok")
    try:
        assert mcp._get("/start") == {"status": "ok"}
    finally:
        server.shutdown()
        server.server_close()
    assert seen == ["Bearer tok"]


def test_request_wraps_low_level_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HOOKYARD_URL", "http://127.0.0.1:4242")

    def broken(request, timeout=10):  # type: ignore[no-untyped-def]
        raise http.client.RemoteDisconnected("Remote end closed connection without response")

    monkeypatch.setattr(mcp, "_open_url", broken)
    with pytest.raises(RuntimeError, match="cannot reach hookyard at"):
        mcp.health()


def test_main_exits_quietly_on_ctrl_c(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("HOOKYARD_URL", raising=False)

    class Server:
        def run(self, transport: str) -> None:
            assert transport == "stdio"
            raise KeyboardInterrupt

    monkeypatch.setattr(mcp, "build_server", lambda: Server())
    assert mcp.main([]) == 0
    assert capsys.readouterr().err == ""


def test_main_reports_unencodable_errors(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("HOOKYARD_URL", "http://127.0.0.1:4242")

    def broken() -> None:
        raise RuntimeError("cannot start \ud800")

    monkeypatch.setattr(mcp, "build_server", broken)
    assert mcp.main([]) == 1
    err = capsys.readouterr().err
    assert "cannot start" in err
    assert "\ud800" not in err


def test_request_rejects_oversized_responses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("HOOKYARD_URL", "http://127.0.0.1:4242")
    monkeypatch.setattr(mcp, "MAX_RESPONSE_BYTES", 10)

    class FakeResponse:
        def __enter__(self) -> FakeResponse:
            return self

        def __exit__(self, *args: object) -> bool:
            return False

        def read(self, size: int = -1) -> bytes:
            return b"x" * 11

    monkeypatch.setattr(mcp, "_open_url", lambda request, timeout=10: FakeResponse())
    with pytest.raises(RuntimeError, match="exceeds"):
        mcp.health()


@pytest.mark.parametrize(
    "payload",
    [
        # json.loads raises this as ValueError (int-digit limit), not
        # JSONDecodeError. (Deep nesting raises RecursionError only on some
        # versions: 3.14 parses it.)
        b'{"x": ' + b"1" * 5000 + b"}",
    ],
)
def test_request_reports_unparseable_json(monkeypatch: pytest.MonkeyPatch, payload: bytes) -> None:
    monkeypatch.setenv("HOOKYARD_URL", "http://127.0.0.1:4242")

    class FakeResponse:
        def __enter__(self) -> FakeResponse:
            return self

        def __exit__(self, *args: object) -> bool:
            return False

        def read(self, size: int = -1) -> bytes:
            return payload

    monkeypatch.setattr(mcp, "_open_url", lambda request, timeout=10: FakeResponse())
    with pytest.raises(RuntimeError, match="invalid JSON"):
        mcp.health()


def test_list_presets_passthrough(monkeypatch: pytest.MonkeyPatch) -> None:
    payload = {"presets": [{"name": "local", "target": "http://127.0.0.1:1", "sign": None}]}
    monkeypatch.setattr(mcp, "_get", lambda path: payload)
    assert mcp.list_presets() == payload


def test_diff_requests_forwards_encoded_ids(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    monkeypatch.setattr(mcp, "_get", lambda path: calls.append(path) or {"same": True})
    assert mcp.diff_requests("demo", "a b", "c&d") == {"same": True}
    assert calls == ["/api/bins/demo/diff?left=a%20b&right=c%26d"]


def test_list_replay_audit_clamps_the_limit(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    monkeypatch.setattr(mcp, "_get", lambda path: calls.append(path) or {"entries": []})
    mcp.list_replay_audit(0)
    mcp.list_replay_audit(9_999)
    assert calls == ["/api/replay-audit?limit=1", "/api/replay-audit?limit=200"]


@pytest.mark.parametrize(
    ("call", "label"),
    [
        (partial(mcp.list_requests, "de\ud800mo"), "bin id"),
        (partial(mcp.list_requests, "demo", q="\ud800"), "q"),
        (partial(mcp.list_requests, "demo", method="\ud800"), "method"),
        (partial(mcp.get_request, "demo", "re\ud800q"), "request id"),
        (partial(mcp.diff_requests, "demo", "\ud800", "ok"), "left request id"),
        (partial(mcp.diff_requests, "demo", "ok", "\ud800"), "right request id"),
        (partial(mcp.pin_bin, "de\ud800mo"), "bin id"),
        (partial(mcp.purge_bin, "de\ud800mo"), "bin id"),
        (partial(mcp.suggest_replay, "demo", "re\ud800q"), "request id"),
        (partial(mcp.export_curl, "demo", "abc", "http://127.0.0.1:1/\ud800"), "target"),
    ],
)
def test_unencodable_arguments_are_reported(
    call: Callable[[], object], label: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A tool argument is JSON text and can carry a lone surrogate: quote()
    # would raise a codec error instead of a normal tool error.
    monkeypatch.setattr(mcp, "_get", lambda path: pytest.fail("must not call the API"))
    monkeypatch.setattr(
        mcp, "_request", lambda *args, **kwargs: pytest.fail("must not call the API")
    )
    with pytest.raises(RuntimeError, match=f"{label} is not valid UTF-8 text"):
        call()


def _seed_store(path) -> JsonFileStore:
    store = JsonFileStore(path)
    store.create_bin("demo")
    store.add(
        new_record(
            "demo",
            "POST",
            "/hook",
            "a=1",
            {"content-type": "application/json", "x-test": "1"},
            '{"ok":true}',
            "127.0.0.1",
            {"github": True},
        )
    )
    return store


def test_archive_tools_are_registered_with_a_clear_schema(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("HOOKYARD_MCP_ALLOW_REPLAY", raising=False)
    server = mcp.build_server()
    tools = {tool.name: tool for tool in asyncio.run(server.list_tools())}

    assert {"export_bin", "import_bin"} <= set(tools)
    export_schema = tools["export_bin"].input_schema
    assert export_schema["type"] == "object"
    assert set(export_schema["properties"]) == {"bin_id", "output"}
    assert set(export_schema["required"]) == {"bin_id", "output"}
    assert "HOOKYARD_DATA_FILE" in tools["export_bin"].description

    import_schema = tools["import_bin"].input_schema
    assert import_schema["type"] == "object"
    assert set(import_schema["properties"]) == {"archive_path", "rename"}
    assert set(import_schema["required"]) == {"archive_path"}
    assert import_schema["properties"]["rename"]["default"] is False
    assert "rename" in tools["import_bin"].description.lower()


def test_mcp_export_and_import_round_trip(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    source = tmp_path / "source.json"
    _seed_store(source)
    monkeypatch.setenv("HOOKYARD_DATA_FILE", str(source))

    archive_path = tmp_path / "demo.json"
    exported = mcp.export_bin("demo", str(archive_path))
    assert exported["bin"] == "demo"
    assert exported["requests"] == 1
    assert exported["version"] == archive.ARCHIVE_VERSION
    assert archive_path.exists()

    payload = json.loads(archive_path.read_text(encoding="utf-8"))
    assert payload["version"] == archive.ARCHIVE_VERSION
    assert payload["bin"] == "demo"

    target = tmp_path / "target.json"
    imported = mcp.import_bin(str(archive_path), data_file=str(target))
    assert imported["bin"] == "demo"
    assert imported["archive_bin"] == "demo"
    assert imported["renamed"] is False
    assert imported["requests"] == 1

    rows = JsonFileStore(target).list("demo")
    assert [(row.method, row.path, row.query, row.body) for row in rows] == [
        ("POST", "/hook", "a=1", '{"ok":true}')
    ]
    assert rows[0].signatures == {"github": True}


def test_mcp_export_reads_the_bin_in_one_snapshot(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = tmp_path / "source.json"
    store = _seed_store(source)
    store.add(new_record("demo", "GET", "/second", "", {}, "", "127.0.0.1"))
    monkeypatch.setenv("HOOKYARD_DATA_FILE", str(source))

    real_stats = JsonFileStore.stats

    def stats_with_a_capture_in_between(self, bin_id):
        count, last = real_stats(self, bin_id)
        # A capture lands after the count: list(limit=count) would return the
        # newest rows and drop the oldest request from the archive.
        self.add(new_record(bin_id, "POST", "/late", "", {}, "late", "127.0.0.1"))
        return count, last

    monkeypatch.setattr(JsonFileStore, "stats", stats_with_a_capture_in_between)

    archive_path = tmp_path / "demo.json"
    exported = mcp.export_bin("demo", str(archive_path))
    assert exported["requests"] == 2
    payload = json.loads(archive_path.read_text(encoding="utf-8"))
    # The buggy two-step read loses /hook to the injected capture.
    assert {row["path"] for row in payload["requests"]} == {"/hook", "/second"}


def test_mcp_export_refuses_to_overwrite_the_data_file(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The archive replace used to destroy the store it had just read.
    source = tmp_path / "source.json"
    _seed_store(source)
    monkeypatch.setenv("HOOKYARD_DATA_FILE", str(source))
    before = source.read_bytes()
    with pytest.raises(RuntimeError, match="must not be the data file"):
        mcp.export_bin("demo", str(source))
    assert source.read_bytes() == before


def test_mcp_import_conflict_refuses_then_renames(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "target.json"
    _seed_store(target)
    archive_path = tmp_path / "demo.json"
    archive.write_archive(
        archive_path,
        "demo",
        [
            new_record(
                "demo",
                "PUT",
                "/imported",
                "",
                {"content-type": "application/json"},
                '{"imported":true}',
                "127.0.0.1",
            )
        ],
    )
    monkeypatch.setenv("HOOKYARD_DATA_FILE", str(target))

    with pytest.raises(RuntimeError, match="already exists"):
        mcp.import_bin(str(archive_path))
    assert JsonFileStore(target).bins() == ["demo"]

    imported = mcp.import_bin(str(archive_path), rename=True)
    assert imported["bin"] == "demo-2"
    assert imported["archive_bin"] == "demo"
    assert imported["renamed"] is True

    store = JsonFileStore(target)
    assert store.bins() == ["demo", "demo-2"]
    assert [row.path for row in store.list("demo")] == ["/hook"]
    assert [row.path for row in store.list("demo-2")] == ["/imported"]


def test_mcp_import_rejects_corrupt_archive_without_writing(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "target.json"
    _seed_store(target)
    before = target.read_bytes()
    bad = tmp_path / "bad.json"
    bad.write_text("not json", encoding="utf-8")
    monkeypatch.setenv("HOOKYARD_DATA_FILE", str(target))

    with pytest.raises(RuntimeError, match="not valid JSON"):
        mcp.import_bin(str(bad))
    assert target.read_bytes() == before

    new_target = tmp_path / "nested" / "new.json"
    with pytest.raises(RuntimeError, match="not valid JSON"):
        mcp.import_bin(str(bad), data_file=str(new_target))
    assert not new_target.exists()
    assert not new_target.parent.exists()


def test_mcp_import_rejects_unsupported_archive_version(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "target.json"
    _seed_store(target)
    before = target.read_bytes()
    bad = tmp_path / "bad.json"
    bad.write_text(
        json.dumps({"version": 99, "bin": "demo", "requests": []}),
        encoding="utf-8",
    )
    monkeypatch.setenv("HOOKYARD_DATA_FILE", str(target))

    with pytest.raises(RuntimeError, match="unsupported archive version"):
        mcp.import_bin(str(bad))
    assert target.read_bytes() == before


def test_mcp_export_unknown_bin_leaves_no_file(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    source = tmp_path / "source.json"
    _seed_store(source)
    monkeypatch.setenv("HOOKYARD_DATA_FILE", str(source))
    output = tmp_path / "missing.json"

    with pytest.raises(RuntimeError, match="not found"):
        mcp.export_bin("missing", str(output))
    assert not output.exists()


def test_mcp_export_reports_unwritable_output(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    source = tmp_path / "source.json"
    _seed_store(source)
    monkeypatch.setenv("HOOKYARD_DATA_FILE", str(source))
    output = tmp_path / "missing-dir" / "demo.json"

    with pytest.raises(RuntimeError, match="cannot write archive"):
        mcp.export_bin("demo", str(output))
    assert not output.exists()


def test_mcp_export_reports_a_corrupt_data_file(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    source = tmp_path / "source.json"
    source.write_text("{oops", encoding="utf-8")
    monkeypatch.setenv("HOOKYARD_DATA_FILE", str(source))

    with pytest.raises(RuntimeError, match="invalid JSON"):
        mcp.export_bin("demo", str(tmp_path / "demo.json"))
    assert source.read_text(encoding="utf-8") == "{oops"


def test_mcp_archive_tools_wrap_data_file_errors(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    class BrokenStore:
        def __init__(self, path) -> None:
            raise OSError("data file is on fire")

    monkeypatch.setattr(mcp, "JsonFileStore", BrokenStore)
    store = str(tmp_path / "store.json")
    with pytest.raises(RuntimeError, match="on fire"):
        mcp.export_bin("demo", str(tmp_path / "out.json"), data_file=store)

    monkeypatch.setattr(
        mcp, "load_archive", lambda path: archive.Archive(bin_id="demo", records=[])
    )
    with pytest.raises(RuntimeError, match="on fire"):
        mcp.import_bin(str(tmp_path / "in.json"), data_file=store)


def test_mcp_archive_tools_require_data_file(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("HOOKYARD_DATA_FILE", raising=False)

    with pytest.raises(RuntimeError, match="HOOKYARD_DATA_FILE"):
        mcp.export_bin("demo", str(tmp_path / "demo.json"))
    with pytest.raises(RuntimeError, match="HOOKYARD_DATA_FILE"):
        mcp.import_bin(str(tmp_path / "demo.json"))


def _seed_retention_bins(path) -> None:
    store = JsonFileStore(path)
    for offset, bin_id in enumerate(("oldest", "middle", "newest")):
        record = new_record(
            bin_id,
            "POST",
            "/hook",
            "",
            {"content-type": "application/json"},
            '{"ok":true}',
            "127.0.0.1",
        )
        record.created_at = 1_000.0 + offset
        store.add(record)


def test_prune_bins_tool_is_registered_with_a_clear_schema(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("HOOKYARD_MCP_ALLOW_REPLAY", raising=False)
    server = mcp.build_server()
    tools = {tool.name: tool for tool in asyncio.run(server.list_tools())}

    assert "prune_bins" in tools
    schema = tools["prune_bins"].input_schema
    assert schema["type"] == "object"
    assert set(schema["properties"]) == {"dry_run"}
    assert set(schema.get("required", [])) == set()
    assert schema["properties"]["dry_run"]["default"] is False
    assert "HOOKYARD_DATA_FILE" in tools["prune_bins"].description
    assert "HOOKYARD_MAX_BINS" in tools["prune_bins"].description


def test_mcp_prune_bins_dry_run_then_apply(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "store.json"
    _seed_retention_bins(path)
    monkeypatch.setenv("HOOKYARD_DATA_FILE", str(path))
    monkeypatch.setenv("HOOKYARD_MAX_BINS", "1")
    monkeypatch.delenv("HOOKYARD_MAX_AGE_DAYS", raising=False)
    before = path.read_bytes()

    dry = mcp.prune_bins(dry_run=True)
    assert dry["ok"] is True
    assert dry["dry_run"] is True
    assert dry["removed"] == 2
    assert set(dry["bins"]) == {"oldest", "middle"}
    assert path.read_bytes() == before

    real = mcp.prune_bins()
    assert real["ok"] is True
    assert real["dry_run"] is False
    assert real["removed"] == 2
    assert real["bins"] == dry["bins"]
    assert JsonFileStore(path).bins() == ["newest"]

    assert mcp.prune_bins()["removed"] == 0


def test_mcp_prune_bins_with_retention_off_is_a_noop(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "store.json"
    _seed_retention_bins(path)
    monkeypatch.setenv("HOOKYARD_DATA_FILE", str(path))
    monkeypatch.delenv("HOOKYARD_MAX_BINS", raising=False)
    monkeypatch.delenv("HOOKYARD_MAX_AGE_DAYS", raising=False)
    before = path.read_bytes()

    result = mcp.prune_bins()
    assert result["removed"] == 0
    assert result["bins"] == []
    assert path.read_bytes() == before
    assert set(JsonFileStore(path).bins()) == {"oldest", "middle", "newest"}


def test_mcp_prune_bins_requires_data_file(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("HOOKYARD_DATA_FILE", raising=False)
    with pytest.raises(RuntimeError, match="HOOKYARD_DATA_FILE"):
        mcp.prune_bins()


def test_mcp_prune_bins_rejects_invalid_env(tmp_path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "store.json"
    _seed_retention_bins(path)
    monkeypatch.setenv("HOOKYARD_DATA_FILE", str(path))
    monkeypatch.setenv("HOOKYARD_MAX_BINS", "0")

    with pytest.raises(RuntimeError, match="HOOKYARD_MAX_BINS"):
        mcp.prune_bins()


def test_mcp_prune_bins_dry_run_does_not_create_a_missing_file(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "missing" / "store.json"
    monkeypatch.setenv("HOOKYARD_DATA_FILE", str(path))
    monkeypatch.setenv("HOOKYARD_MAX_BINS", "1")
    monkeypatch.delenv("HOOKYARD_MAX_AGE_DAYS", raising=False)

    result = mcp.prune_bins(dry_run=True)
    assert result["removed"] == 0
    assert not path.exists()
    assert not path.parent.exists()


def test_mcp_prune_bins_sanitizes_a_surrogate_bin_id(
    tmp_path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "store.json"
    store = JsonFileStore(path)
    # argv and environ decode invalid bytes with surrogateescape, so a bin id
    # in the data file can carry a lone surrogate.
    for offset, bin_id in enumerate(("old\ud800", "new")):
        record = new_record(bin_id, "POST", "/hook", "", {}, "{}", "127.0.0.1")
        record.created_at = 1_000.0 + offset
        store.add(record)
    monkeypatch.setenv("HOOKYARD_DATA_FILE", str(path))
    monkeypatch.setenv("HOOKYARD_MAX_BINS", "1")
    monkeypatch.delenv("HOOKYARD_MAX_AGE_DAYS", raising=False)

    result = mcp.prune_bins(dry_run=True)
    # errors="replace" on encoding substitutes "?", the same sanitization the
    # API applies in SafeJSONResponse.
    assert result["bins"] == ["old?"]
    # The SDK serializes tool results with pydantic-core, which refuses a
    # lone surrogate: every returned string must encode as UTF-8 strictly.
    json.dumps(result, ensure_ascii=False).encode("utf-8")
