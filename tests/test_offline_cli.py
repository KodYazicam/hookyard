from __future__ import annotations

import json
import threading
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from hookyard.cli import main as cli_main
from hookyard.persist import JsonFileStore
from hookyard.store import MemoryStore, RequestRecord, new_record


def _record(
    bin_id: str = "demo",
    *,
    path: str = "/hook",
    query: str = "",
    body: str = '{"ok":true}',
    headers: dict[str, str] | None = None,
) -> RequestRecord:
    return new_record(
        bin_id,
        "POST",
        path,
        query,
        {"content-type": "application/json"} if headers is None else headers,
        body,
        "127.0.0.1",
    )


def _serve(captured: list[dict[str, object]]) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("content-length") or 0)
            captured.append(
                {
                    "method": self.command,
                    "path": self.path,
                    "body": self.rfile.read(length).decode("utf-8"),
                    "authorization": self.headers.get("authorization"),
                    "x-signature": self.headers.get("x-signature"),
                }
            )
            self.send_response(201)
            self.send_header("content-type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"received": true}')

        def log_message(self, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


# --- store -----------------------------------------------------------------


def test_store_stats_reports_count_and_newest() -> None:
    store = MemoryStore()
    assert store.stats("demo") == (0, None)

    store.add(replace(_record(), created_at=10.0))
    store.add(replace(_record(), created_at=20.0))

    assert store.stats("demo") == (2, 20.0)
    assert store.stats("other") == (0, None)


# --- hookyard list ---------------------------------------------------------


def test_cli_list_requires_a_data_file(monkeypatch, capsys) -> None:
    monkeypatch.delenv("HOOKYARD_DATA_FILE", raising=False)
    assert cli_main(["list"]) == 2
    assert "data file is required" in capsys.readouterr().err


def test_cli_list_shows_bins_with_count_pin_and_last(tmp_path, capsys) -> None:
    path = tmp_path / "store.json"
    store = JsonFileStore(path)
    store.add(replace(_record("demo"), created_at=20.0))
    store.add(replace(_record("demo"), created_at=10.0))
    store.add(replace(_record("other"), created_at=5.0))
    store.pin("demo")

    assert cli_main(["list", "--data-file", str(path)]) == 0

    out = capsys.readouterr().out
    lines = out.splitlines()
    assert len(lines) == 2
    demo = next(line for line in lines if line.startswith("demo"))
    other = next(line for line in lines if line.startswith("other"))
    assert "2 requests" in demo
    assert "pinned" in demo
    assert "last 1970-01-01" in demo  # created_at 20.0 is epoch seconds
    assert "1 request" in other
    assert "pinned" not in other


def test_cli_list_bins_as_json(tmp_path, capsys) -> None:
    path = tmp_path / "store.json"
    store = JsonFileStore(path)
    store.add(replace(_record("demo"), created_at=20.0))
    store.pin("demo")

    assert cli_main(["list", "--data-file", str(path), "--json"]) == 0

    data = json.loads(capsys.readouterr().out)
    assert data == {"bins": [{"id": "demo", "requests": 1, "pinned": True, "last_request": 20.0}]}


def test_cli_list_shows_the_newest_requests_of_one_bin(tmp_path, capsys) -> None:
    path = tmp_path / "store.json"
    store = JsonFileStore(path)
    older = _record(body="older body")
    newer = _record(path="/newer", body="newer body")
    store.add(older)
    store.add(newer)

    assert cli_main(["list", "demo", "--data-file", str(path), "--limit", "1"]) == 0

    out = capsys.readouterr().out
    assert newer.id in out
    assert older.id not in out
    assert "/newer" in out
    # Bodies travel only when asked for.
    assert "newer body" not in out


def test_cli_reads_a_bin_past_the_capture_limit(tmp_path, capsys) -> None:
    path = tmp_path / "store.json"
    records = []
    for index in range(600):
        record = replace(_record(path=f"/r{index}", body=str(index)), created_at=float(index))
        records.append(record.to_dict())
    # A data file may hold more records than the 500-record capture cap; a
    # read must not silently shorten the bin to the cap.
    path.write_text(json.dumps({"bins": {"demo": records}}), encoding="utf-8")

    output = tmp_path / "demo.json"
    assert cli_main(["export", "demo", "--data-file", str(path), "-o", str(output)]) == 0
    exported = json.loads(output.read_text(encoding="utf-8"))
    assert len(exported["requests"]) == 600
    capsys.readouterr()

    assert cli_main(["list", "demo", "--data-file", str(path), "--limit", "1000", "--json"]) == 0
    assert len(json.loads(capsys.readouterr().out)["requests"]) == 600


def _stats_with_a_capture_in_between(monkeypatch) -> None:
    """Make stats() grow the bin after it counted it.

    ``export``, ``share``, and ``latest``/``oldest`` read a bin as
    ``stats()`` then ``list(limit=count)``: a capture in between makes the
    newest ``count`` rows drop the oldest request. A one-snapshot read never
    calls stats(), so the injected capture simply stays in the bin.
    """
    real_stats = JsonFileStore.stats

    def stats(self, bin_id):
        count, last = real_stats(self, bin_id)
        self.add(_record(path="/late", body="late"))
        return count, last

    monkeypatch.setattr(JsonFileStore, "stats", stats)


def test_cli_export_reads_the_bin_in_one_snapshot(tmp_path, monkeypatch, capsys) -> None:
    path = tmp_path / "store.json"
    store = JsonFileStore(path)
    store.add(_record(path="/oldest", body="old"))
    store.add(_record(path="/newest", body="new"))
    _stats_with_a_capture_in_between(monkeypatch)

    output = tmp_path / "demo.json"
    assert cli_main(["export", "demo", "--data-file", str(path), "-o", str(output)]) == 0
    exported = json.loads(output.read_text(encoding="utf-8"))
    # The buggy two-step read loses /oldest to the injected capture.
    assert {row["path"] for row in exported["requests"]} == {"/oldest", "/newest"}
    capsys.readouterr()


def test_cli_share_reads_the_bin_in_one_snapshot(tmp_path, monkeypatch, capsys) -> None:
    path = tmp_path / "store.json"
    store = JsonFileStore(path)
    store.add(_record(path="/oldest", body="old"))
    store.add(_record(path="/newest", body="new"))
    _stats_with_a_capture_in_between(monkeypatch)

    output = tmp_path / "demo.html"
    assert cli_main(["share", "demo", "--data-file", str(path), "-o", str(output)]) == 0
    page = output.read_text(encoding="utf-8")
    # The buggy two-step read loses /oldest to the injected capture.
    assert "/oldest" in page
    assert "/newest" in page
    capsys.readouterr()


def test_resolve_request_reads_the_bin_in_one_snapshot(tmp_path, monkeypatch) -> None:
    from hookyard.cli import _resolve_request

    path = tmp_path / "store.json"
    store = JsonFileStore(path)
    oldest = replace(_record(path="/oldest"), created_at=1.0)
    newest = replace(_record(path="/newest"), created_at=2.0)
    store.add(oldest)
    store.add(newest)
    _stats_with_a_capture_in_between(monkeypatch)

    resolved = _resolve_request(store, "demo", "oldest")
    assert resolved is not None
    assert resolved.id == oldest.id


def test_cli_list_filters_by_text_and_method(tmp_path, capsys) -> None:
    path = tmp_path / "store.json"
    store = JsonFileStore(path)
    stripe = _record(path="/stripe", body='{"event":"charge"}')
    github = _record(path="/github", body='{"action":"opened"}')
    health = new_record("demo", "GET", "/stripe/health", "", {}, "", "127.0.0.1")
    for record in (stripe, github, health):
        store.add(record)

    assert cli_main(["list", "demo", "--data-file", str(path), "--q", "STRIPE"]) == 0
    out = capsys.readouterr().out
    assert stripe.id in out
    assert health.id in out
    assert github.id not in out

    assert cli_main(["list", "demo", "--data-file", str(path), "--method", "get"]) == 0
    out = capsys.readouterr().out
    assert health.id in out
    assert stripe.id not in out
    assert github.id not in out

    # --json carries exactly the same filtered set.
    assert cli_main(["list", "demo", "--data-file", str(path), "--q", "github", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert [row["id"] for row in payload["requests"]] == [github.id]


def test_cli_list_body_and_json_options(tmp_path, capsys) -> None:
    path = tmp_path / "store.json"
    record = _record(body="payload here")
    JsonFileStore(path).add(record)

    assert cli_main(["list", "demo", "--data-file", str(path), "--body"]) == 0
    assert "payload here" in capsys.readouterr().out

    assert cli_main(["list", "demo", "--data-file", str(path), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["bin"] == "demo"
    assert data["requests"][0]["id"] == record.id
    assert "body" not in data["requests"][0]

    assert cli_main(["list", "demo", "--data-file", str(path), "--json", "--body"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["requests"][0]["body"] == "payload here"


def test_cli_list_escapes_terminal_control_characters(tmp_path, capsys) -> None:
    path = tmp_path / "store.json"
    record = _record(path="/a\x1b[31mb", query="x\ny")
    JsonFileStore(path).add(record)

    assert cli_main(["list", "demo", "--data-file", str(path)]) == 0

    out = capsys.readouterr().out
    assert "\x1b" not in out
    assert "\\x1b[31m" in out
    assert "x\\ny" in out
    assert len(out.splitlines()) == 1


def test_cli_list_errors(tmp_path, capsys) -> None:
    path = tmp_path / "store.json"
    JsonFileStore(path).add(_record())

    assert cli_main(["list", "missing", "--data-file", str(path)]) == 1
    assert "not found" in capsys.readouterr().err

    assert cli_main(["list", "demo", "--data-file", str(path), "--limit", "0"]) == 2
    assert "--limit" in capsys.readouterr().err

    broken = tmp_path / "broken.json"
    broken.write_text("{oops", encoding="utf-8")
    assert cli_main(["list", "--data-file", str(broken)]) == 2
    assert "invalid JSON" in capsys.readouterr().err


class _BrokenStdout:
    """stdout whose reader has gone away, like ``hookyard list | head``."""

    def write(self, *_args: object) -> int:
        raise BrokenPipeError

    def flush(self) -> None:
        return

    def fileno(self) -> int:
        raise OSError("closed")


def test_cli_list_exits_quietly_on_a_closed_pipe(tmp_path, monkeypatch) -> None:
    path = tmp_path / "store.json"
    JsonFileStore(path).add(_record())
    monkeypatch.setattr("sys.stdout", _BrokenStdout())

    # A closed reader is a normal stop, not a traceback.
    assert cli_main(["list", "--data-file", str(path)]) == 0


# --- hookyard replay -------------------------------------------------------


def _replay_args(path, *extra: str) -> list[str]:
    return [
        "replay",
        "demo",
        "latest",
        "--to",
        "http://127.0.0.1:1/",
        "--data-file",
        str(path),
        *extra,
    ]


def test_cli_replay_requires_a_data_file(monkeypatch, capsys) -> None:
    monkeypatch.delenv("HOOKYARD_DATA_FILE", raising=False)
    assert cli_main(["replay", "demo", "latest", "--to", "http://127.0.0.1:1/"]) == 2
    assert "data file is required" in capsys.readouterr().err


def test_cli_replay_sends_the_stored_request(tmp_path, capsys) -> None:
    captured: list[dict[str, object]] = []
    server = _serve(captured)
    try:
        path = tmp_path / "store.json"
        record = _record(
            path="/incoming/webhook",
            headers={"content-type": "application/json", "x-signature": "abc"},
            body='{"hello":"world"}',
        )
        JsonFileStore(path).add(record)
        target = f"http://127.0.0.1:{server.server_port}/receive"

        assert (
            cli_main(["replay", "demo", record.id, "--to", target, "--data-file", str(path)]) == 0
        )

        out = capsys.readouterr().out
        assert "201" in out
        assert '{"received": true}' in out
        assert captured == [
            {
                "method": "POST",
                "path": "/receive",
                "body": '{"hello":"world"}',
                "authorization": None,
                "x-signature": "abc",
            }
        ]
    finally:
        server.shutdown()
        server.server_close()


def test_cli_replay_latest_and_oldest_pick_by_time(tmp_path, capsys) -> None:
    captured: list[dict[str, object]] = []
    server = _serve(captured)
    try:
        path = tmp_path / "store.json"
        store = JsonFileStore(path)
        # Inserted newest first: a file order assumption would pick the wrong one.
        store.add(replace(_record(body="newest"), created_at=30.0))
        store.add(replace(_record(body="oldest"), created_at=10.0))
        target = f"http://127.0.0.1:{server.server_port}/"

        assert cli_main(["replay", "demo", "latest", "--to", target, "--data-file", str(path)]) == 0
        assert cli_main(["replay", "demo", "oldest", "--to", target, "--data-file", str(path)]) == 0

        assert [entry["body"] for entry in captured] == ["newest", "oldest"]
    finally:
        server.shutdown()
        server.server_close()


def test_cli_replay_latest_reads_past_the_capture_limit(tmp_path, capsys) -> None:
    captured: list[dict[str, object]] = []
    server = _serve(captured)
    try:
        path = tmp_path / "store.json"
        records = []
        for index in range(600):
            record = replace(_record(body=str(index)), created_at=float(index))
            records.append(record.to_dict())
        # The newest record is last in file order, past the capture cap.
        path.write_text(json.dumps({"bins": {"demo": records}}), encoding="utf-8")
        target = f"http://127.0.0.1:{server.server_port}/"

        assert cli_main(["replay", "demo", "latest", "--to", target, "--data-file", str(path)]) == 0

        assert captured[0]["body"] == "599"
    finally:
        server.shutdown()
        server.server_close()


def test_cli_replay_an_exact_id_wins_over_a_keyword(tmp_path, capsys) -> None:
    captured: list[dict[str, object]] = []
    server = _serve(captured)
    try:
        path = tmp_path / "store.json"
        store = JsonFileStore(path)
        store.add(replace(_record(body="keyword would send this"), created_at=20.0))
        store.add(replace(_record(body="exact id wins"), created_at=10.0, id="latest"))
        target = f"http://127.0.0.1:{server.server_port}/"

        assert cli_main(["replay", "demo", "latest", "--to", target, "--data-file", str(path)]) == 0

        assert captured[0]["body"] == "exact id wins"
    finally:
        server.shutdown()
        server.server_close()


def test_cli_replay_json_output(tmp_path, capsys) -> None:
    captured: list[dict[str, object]] = []
    server = _serve(captured)
    try:
        path = tmp_path / "store.json"
        JsonFileStore(path).add(_record())
        target = f"http://127.0.0.1:{server.server_port}/"

        assert (
            cli_main(
                ["replay", "demo", "latest", "--to", target, "--data-file", str(path), "--json"]
            )
            == 0
        )

        data = json.loads(capsys.readouterr().out)
        assert data["ok"] is True
        assert data["status"] == 201
        assert data["body"] == '{"received": true}'
        headers = {key.lower(): value for key, value in data["headers"].items()}
        assert headers["content-type"] == "application/json"
    finally:
        server.shutdown()
        server.server_close()


def test_cli_replay_blocks_metadata_and_reports_failures(tmp_path, capsys) -> None:
    path = tmp_path / "store.json"
    JsonFileStore(path).add(_record())

    assert (
        cli_main(
            [
                "replay",
                "demo",
                "latest",
                "--to",
                "http://169.254.169.254/",
                "--data-file",
                str(path),
            ]
        )
        == 1
    )
    out = capsys.readouterr().out
    assert "0  http://169.254.169.254/" in out
    assert "169.254.169.254" in out

    # Nothing listens on port 1: a failed replay is exit 1, not a traceback.
    assert cli_main(_replay_args(path)) == 1
    assert "0  http://127.0.0.1:1/" in capsys.readouterr().out


def test_cli_replay_unknown_bin_and_request(tmp_path, capsys) -> None:
    path = tmp_path / "store.json"
    JsonFileStore(path).add(_record())

    assert (
        cli_main(
            ["replay", "other", "latest", "--to", "http://127.0.0.1:1/", "--data-file", str(path)]
        )
        == 1
    )
    assert "bin 'other' not found" in capsys.readouterr().err

    assert (
        cli_main(
            ["replay", "demo", "nope", "--to", "http://127.0.0.1:1/", "--data-file", str(path)]
        )
        == 1
    )
    assert "request 'nope' not found" in capsys.readouterr().err


def test_cli_replay_exits_quietly_on_a_closed_pipe(tmp_path, monkeypatch) -> None:
    captured: list[dict[str, object]] = []
    server = _serve(captured)
    try:
        path = tmp_path / "store.json"
        JsonFileStore(path).add(_record())
        target = f"http://127.0.0.1:{server.server_port}/"
        monkeypatch.setattr("sys.stdout", _BrokenStdout())

        assert cli_main(["replay", "demo", "latest", "--to", target, "--data-file", str(path)]) == 0
        assert captured  # the replay itself completed
    finally:
        server.shutdown()
        server.server_close()


def test_cli_replay_rejects_bad_targets_and_timeouts(tmp_path, capsys) -> None:
    path = tmp_path / "store.json"
    JsonFileStore(path).add(_record())

    for target in (
        "not-a-url",
        "ftp://127.0.0.1/x",
        "http://h:99999/x",
        "http://user:pass@127.0.0.1/x",
    ):
        assert cli_main(["replay", "demo", "latest", "--to", target, "--data-file", str(path)]) == 2
        assert "--to" in capsys.readouterr().err

    for timeout in ("0", "-1", "nan", "inf"):
        assert cli_main(_replay_args(path, "--timeout", timeout)) == 2
        assert "--timeout" in capsys.readouterr().err

    # A huge but finite timeout is a failed replay with a reason, not a
    # traceback from socket.settimeout().
    assert cli_main(_replay_args(path, "--timeout", "1e300")) == 1
    assert "timeout is too large" in capsys.readouterr().out


# --- terminal-safe output --------------------------------------------------


def test_cli_prune_prints_unencodable_bin_ids(tmp_path, capsys) -> None:
    path = tmp_path / "store.json"
    path.write_text(
        json.dumps(
            {
                "bins": {
                    "\ud800bad": [
                        {
                            "id": "a1",
                            "method": "POST",
                            "path": "/",
                            "headers": {},
                            "body": "x",
                            "created_at": 1,
                            "size": 1,
                        }
                    ],
                    "keep": [],
                    "\ud800pin": [],
                },
                "pinned": ["\ud800pin"],
            }
        ),
        encoding="utf-8",
    )

    # The bin is pruned and the file rewritten before the report is printed:
    # an unencodable id must not turn that into a traceback.
    assert cli_main(["prune", "--data-file", str(path), "--max-age-days", "1"]) == 0

    out = capsys.readouterr().out
    assert "removed 1 bin:" in out
    assert "pinned (never pruned):" in out
    assert "\ud800" not in out
    assert json.loads(path.read_text(encoding="utf-8"))["bins"] == {
        "keep": [],
        "\ud800pin": [],
    }


def test_cli_pin_prints_an_unencodable_bin_id(tmp_path, capsys) -> None:
    path = tmp_path / "store.json"
    JsonFileStore(path).create_bin("\ud800bin")

    assert cli_main(["pin", "\ud800bin", "--data-file", str(path)]) == 0

    out = capsys.readouterr().out
    assert "pinned" in out
    assert "\ud800" not in out
    assert JsonFileStore(path).is_pinned("\ud800bin")


# --- hookyard diff ---------------------------------------------------------


def _diff_file(tmp_path):
    path = tmp_path / "store.json"
    store = JsonFileStore(path)
    left = replace(
        _record(
            path="/old",
            body='{"a": 1}',
            headers={"content-type": "application/json", "x-old": "1"},
        ),
        created_at=10.0,
    )
    right = replace(
        _record(
            path="/new",
            body='{"a": 2}',
            headers={"content-type": "application/json", "x-new": "2"},
        ),
        created_at=20.0,
    )
    store.add(left)
    store.add(right)
    return path, left, right


def test_cli_diff_prints_a_readable_report(tmp_path, capsys) -> None:
    path, left, right = _diff_file(tmp_path)

    assert cli_main(["diff", "demo", left.id, right.id, "--data-file", str(path)]) == 0

    out = capsys.readouterr().out
    assert f"left  POST /old  [{left.id}]" in out
    assert f"right POST /new  [{right.id}]" in out
    assert "path: '/old' -> '/new'" in out
    assert "header added: x-new: 2" in out
    assert "header removed: x-old: 1" in out
    assert "body (json -> json)" in out
    assert "--- left (json)" in out
    assert "+++ right (json)" in out


def test_cli_diff_json_matches_the_api_document(tmp_path, capsys) -> None:
    path, left, right = _diff_file(tmp_path)

    assert cli_main(["diff", "demo", left.id, right.id, "--data-file", str(path), "--json"]) == 0

    data = json.loads(capsys.readouterr().out)
    assert data["same"] is False
    assert data["changes"]["path"] == {"left": "/old", "right": "/new"}
    assert data["changes"]["headers"]["added"] == {"x-new": "2"}
    assert data["changes"]["headers"]["removed"] == {"x-old": "1"}


def test_cli_diff_resolves_latest_and_oldest_by_time(tmp_path, capsys) -> None:
    path, left, right = _diff_file(tmp_path)

    assert cli_main(["diff", "demo", "oldest", "latest", "--data-file", str(path), "--json"]) == 0

    data = json.loads(capsys.readouterr().out)
    assert data["left"]["id"] == left.id
    assert data["right"]["id"] == right.id


def test_cli_diff_errors(tmp_path, monkeypatch, capsys) -> None:
    path, left, _right = _diff_file(tmp_path)

    assert cli_main(["diff", "demo", "nope", "latest", "--data-file", str(path)]) == 1
    assert "request 'nope' not found" in capsys.readouterr().err

    assert cli_main(["diff", "other", "latest", "latest", "--data-file", str(path)]) == 1
    assert "bin 'other' not found" in capsys.readouterr().err

    monkeypatch.delenv("HOOKYARD_DATA_FILE", raising=False)
    assert cli_main(["diff", "demo", left.id, left.id]) == 2
    assert "data file is required" in capsys.readouterr().err


def test_cli_diff_output_tolerates_surrogates(tmp_path, capsys) -> None:
    path = tmp_path / "store.json"
    store = JsonFileStore(path)
    left = replace(
        _record(path="/a", headers={"content-type": "text/plain", "x-bad": "v\ud800"}),
        created_at=10.0,
    )
    right = replace(
        _record(path="/b\ud800", body="bad\ud800", headers={"content-type": "text/plain"}),
        created_at=20.0,
    )
    store.add(left)
    store.add(right)

    assert cli_main(["diff", "demo", left.id, right.id, "--data-file", str(path)]) == 0

    out = capsys.readouterr().out
    assert "header removed: x-bad" in out
    assert "\ud800" not in out
