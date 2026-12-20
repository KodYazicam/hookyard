from __future__ import annotations

import json
import logging
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from fastapi.testclient import TestClient

from hookyard import audit, cli
from hookyard.app import create_app


class _Clock:
    def __init__(self, now: float = 0.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def test_rate_limit_default_and_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(audit.REPLAY_RATE_LIMIT_ENV, raising=False)
    assert audit.resolve_replay_rate_limit() == audit.DEFAULT_REPLAY_RATE_LIMIT == 10
    monkeypatch.setenv(audit.REPLAY_RATE_LIMIT_ENV, "3")
    assert audit.resolve_replay_rate_limit() == 3
    monkeypatch.setenv(audit.REPLAY_RATE_LIMIT_ENV, "  ")
    assert audit.resolve_replay_rate_limit() == 10


@pytest.mark.parametrize("raw", ["0", "-1", "abc", "1.5", "true"])
def test_rate_limit_rejects_invalid_env(monkeypatch: pytest.MonkeyPatch, raw: str) -> None:
    monkeypatch.setenv(audit.REPLAY_RATE_LIMIT_ENV, raw)
    with pytest.raises(ValueError, match=r"HOOKYARD_REPLAY_RATE_LIMIT|positive integer"):
        audit.resolve_replay_rate_limit()


@pytest.mark.parametrize("value", [0, -2, True])
def test_rate_limit_rejects_invalid_explicit_value(value: int) -> None:
    with pytest.raises(ValueError, match="positive integer"):
        audit.resolve_replay_rate_limit(value)


def test_cli_parses_and_resolves_replay_rate_limit() -> None:
    args = cli.build_parser().parse_args(["--replay-rate-limit", "7"])
    assert args.replay_rate_limit == 7
    assert audit.resolve_replay_rate_limit(args.replay_rate_limit) == 7
    assert cli.build_parser().parse_args([]).replay_rate_limit is None


def test_cli_rejects_non_numeric_replay_rate_limit() -> None:
    with pytest.raises(SystemExit):
        cli.build_parser().parse_args(["--replay-rate-limit", "nope"])


@pytest.mark.parametrize(
    ("argv", "env"),
    [
        (["--replay-rate-limit", "0"], None),
        (["--replay-rate-limit", "-3"], None),
        ([], "0"),
        ([], "abc"),
    ],
)
def test_cli_main_rejects_invalid_rate_limit(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    argv: list[str],
    env: str | None,
) -> None:
    monkeypatch.delenv(audit.REPLAY_RATE_LIMIT_ENV, raising=False)
    if env is not None:
        monkeypatch.setenv(audit.REPLAY_RATE_LIMIT_ENV, env)
    assert cli.main(argv) == 2
    assert "positive integer" in capsys.readouterr().err


def test_create_app_rejects_invalid_rate_limit_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(audit.REPLAY_RATE_LIMIT_ENV, "0")
    with pytest.raises(ValueError, match="positive integer"):
        create_app()


def test_limiter_sliding_window_boundary_and_reset() -> None:
    clock = _Clock()
    limiter = audit.ReplayLimiter(limit=2, window=60, clock=clock)
    assert limiter.acquire() == (True, 0)
    assert limiter.acquire() == (True, 0)
    allowed, retry = limiter.acquire()
    assert allowed is False
    assert retry == 60
    clock.advance(30)
    allowed, retry = limiter.acquire()
    assert allowed is False
    assert retry == 30
    clock.advance(30)  # exactly one window after the first attempt
    assert limiter.acquire() == (True, 0)
    assert limiter.acquire() == (True, 0)
    assert limiter.acquire()[0] is False


def test_limiter_is_shared_safely_across_threads() -> None:
    limiter = audit.ReplayLimiter(limit=5)
    results: list[bool] = []
    results_lock = threading.Lock()

    def worker() -> None:
        allowed, _ = limiter.acquire()
        with results_lock:
            results.append(allowed)

    threads = [threading.Thread(target=worker) for _ in range(20)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sum(results) == 5


def test_limiter_and_audit_reject_invalid_settings() -> None:
    with pytest.raises(ValueError, match="positive integer"):
        audit.ReplayLimiter(limit=0)
    with pytest.raises(ValueError, match="window"):
        audit.ReplayLimiter(window=0)
    with pytest.raises(ValueError, match="capacity"):
        audit.ReplayAudit(capacity=0)
    assert audit._target_host("http://[::1") == ""


def test_audit_host_is_capped_to_a_dns_name() -> None:
    trail = audit.ReplayAudit()
    entry = trail.record("demo", "http://" + "a" * 1_000_000 + "/", 0)
    assert len(entry["host"]) == 253


def test_audit_entry_is_metadata_only(caplog: pytest.LogCaptureFixture) -> None:
    trail = audit.ReplayAudit()
    target = "http://user:pass@127.0.0.1:3000/hook/secret?token=abc"
    with caplog.at_level(logging.INFO, logger="hookyard.audit"):
        entry = trail.record("demo", target, 200)

    assert set(entry) == {"time", "bin", "host", "status"}
    assert entry["host"] == "127.0.0.1"
    assert entry["bin"] == "demo"
    assert entry["status"] == 200
    assert isinstance(entry["time"], float)

    serialized = json.dumps(entry)
    for forbidden in ("user", "pass", "secret", "token", "abc", "/hook", "3000"):
        assert forbidden not in serialized
    assert caplog.records[-1].name == "hookyard.audit"


def test_audit_ring_buffer_is_bounded_and_newest_first() -> None:
    trail = audit.ReplayAudit(capacity=2)
    trail.record("one", "http://127.0.0.1:1", 200)
    trail.record("two", "http://127.0.0.1:2", 429)
    trail.record("three", "http://127.0.0.1:3", 0)

    rows = trail.recent(10)
    assert [row["bin"] for row in rows] == ["three", "two"]
    assert len(trail) == 2
    assert trail.recent(0) == []

    rows[0]["bin"] = "mutated"
    assert trail.recent(1)[0]["bin"] == "three"


@pytest.fixture
def target_server():
    class Handler(BaseHTTPRequestHandler):
        hits = 0

        def do_POST(self) -> None:
            type(self).hits += 1
            length = int(self.headers.get("content-length", 0))
            self.rfile.read(length)
            self.send_response(204)
            self.end_headers()

        def log_message(self, *args: object) -> None:
            return

    Handler.hits = 0
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server, Handler
    finally:
        server.shutdown()
        server.server_close()


def test_replay_rate_limit_returns_429_without_calling_target(
    target_server,
) -> None:
    server, handler = target_server
    client = TestClient(create_app(replay_rate_limit=2))
    record_id = client.post("/b/demo", content=b'{"x":1}').json()["id"]
    target = f"http://127.0.0.1:{server.server_port}/hook"

    for _ in range(2):
        res = client.post(f"/api/bins/demo/{record_id}/replay", json={"target": target})
        assert res.status_code == 200
        assert res.json()["status"] == 204
    assert handler.hits == 2

    res = client.post(f"/api/bins/demo/{record_id}/replay", json={"target": target})
    assert res.status_code == 429
    retry_after = int(res.headers["Retry-After"])
    assert 1 <= retry_after <= 60
    body = res.json()
    assert body["limit"] == 2
    assert body["retry_after"] == retry_after
    assert "rate limit" in body["error"]
    assert handler.hits == 2

    entries = client.get("/api/replay-audit").json()["entries"]
    assert [entry["status"] for entry in entries] == [429, 204, 204]
    assert all(entry["host"] == "127.0.0.1" for entry in entries)
    assert all(entry["bin"] == "demo" for entry in entries)
    assert all(set(entry) == {"time", "bin", "host", "status"} for entry in entries)


def test_replay_exception_is_audited_as_status_zero(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def boom(record, target, **kwargs):  # type: ignore[no-untyped-def]
        raise RuntimeError("boom")

    monkeypatch.setattr("hookyard.app.replay", boom)
    client = TestClient(create_app(), raise_server_exceptions=False)
    record_id = client.post("/b/demo", content=b"{}").json()["id"]
    res = client.post(
        f"/api/bins/demo/{record_id}/replay",
        json={"target": "http://127.0.0.1:9/hook"},
    )
    assert res.status_code == 500
    entries = client.get("/api/replay-audit").json()["entries"]
    assert entries[0]["status"] == 0
    assert entries[0]["host"] == "127.0.0.1"


def test_replay_window_resets_after_sixty_seconds(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    clock = _Clock()
    calls: list[str] = []

    def fake_replay(record, target, **kwargs):  # type: ignore[no-untyped-def]
        calls.append(target)
        return {"ok": True, "status": 200, "headers": {}, "body": ""}

    monkeypatch.setattr("hookyard.app.replay", fake_replay)
    app = create_app(replay_rate_limit=1)
    app.state.replay_limiter = audit.ReplayLimiter(limit=1, clock=clock)
    client = TestClient(app)
    record_id = client.post("/b/demo", content=b"{}").json()["id"]
    url = f"/api/bins/demo/{record_id}/replay"
    target = "http://127.0.0.1:9/hook"

    assert client.post(url, json={"target": target}).status_code == 200
    assert client.post(url, json={"target": target}).status_code == 429
    assert len(calls) == 1

    clock.advance(59)
    assert client.post(url, json={"target": target}).status_code == 429
    clock.advance(1)
    assert client.post(url, json={"target": target}).status_code == 200
    assert len(calls) == 2


def test_audit_endpoint_limit_validation() -> None:
    client = TestClient(create_app())
    assert client.get("/api/replay-audit").json() == {"entries": []}
    assert client.get("/api/replay-audit", params={"limit": "x"}).status_code == 400
    assert client.get("/api/replay-audit", params={"limit": 0}).status_code == 400
    assert client.get("/api/replay-audit", params={"limit": 1}).status_code == 200


def test_audit_endpoint_is_token_protected() -> None:
    client = TestClient(create_app(token="s3cret"))
    assert client.get("/api/replay-audit").status_code == 401
    assert (
        client.get("/api/replay-audit", headers={"Authorization": "Bearer s3cret"}).status_code
        == 200
    )
