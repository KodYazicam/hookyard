from __future__ import annotations

from fastapi.testclient import TestClient

from hookyard import mcp
from hookyard.app import create_app
from hookyard.cli import main as cli_main
from hookyard.persist import JsonFileStore
from hookyard.store import MemoryStore, new_record


def _record(bin_id: str):
    return new_record(
        bin_id,
        "POST",
        "/hook",
        "",
        {"content-type": "application/json"},
        '{"ok":true}',
        "127.0.0.1",
    )


# --- store -----------------------------------------------------------------


def test_remove_bin_drops_the_bin_and_its_pin() -> None:
    store = MemoryStore()
    store.add(_record("demo"))
    store.add(_record("other"))
    store.pin("demo")

    assert store.remove_bin("demo") is True
    assert store.bins() == ["other"]
    assert store.pinned_bins() == []

    assert store.remove_bin("demo") is False
    assert store.remove_bin("missing") is False
    assert store.bins() == ["other"]


def test_remove_bin_persists_to_the_data_file(tmp_path) -> None:
    path = tmp_path / "store.json"
    store = JsonFileStore(path)
    store.add(_record("demo"))
    store.add(_record("other"))
    store.pin("demo")

    assert store.remove_bin("demo") is True

    reloaded = JsonFileStore(path)
    assert reloaded.bins() == ["other"]
    assert reloaded.pinned_bins() == []
    assert store.remove_bin("demo") is False


# --- HTTP API --------------------------------------------------------------


def test_api_purge_removes_the_bin_but_clear_keeps_it() -> None:
    client = TestClient(create_app())
    client.post("/b/demo", content=b'{"ok":true}')

    # The documented clear behaviour is unchanged: the bin and its pin stay.
    assert client.delete("/api/bins/demo").json() == {"cleared": 1}
    assert client.get("/api/bins").json()["bins"] == ["demo"]
    assert client.put("/api/bins/demo/pin", json={"pinned": True}).status_code == 200

    assert client.delete("/api/bins/demo", params={"purge": "true"}).json() == {
        "removed": True,
        "bin": "demo",
    }
    assert client.get("/api/bins").json() == {"bins": [], "pinned": []}
    assert client.get("/api/bins/demo").json()["requests"] == []


def test_api_purge_unknown_bin_is_404() -> None:
    client = TestClient(create_app())
    res = client.delete("/api/bins/missing", params={"purge": "true"})
    assert res.status_code == 404
    assert res.json() == {"error": "not found"}


def test_api_purge_is_token_protected() -> None:
    client = TestClient(create_app(token="s3cret"))
    assert client.delete("/api/bins/demo", params={"purge": "true"}).status_code == 401


# --- CLI -------------------------------------------------------------------


def test_cli_purges_a_bin(tmp_path, capsys) -> None:
    path = tmp_path / "store.json"
    store = JsonFileStore(path)
    store.add(_record("demo"))
    store.pin("demo")

    assert cli_main(["purge", "demo", "--data-file", str(path)]) == 0
    assert "purged demo" in capsys.readouterr().out

    reloaded = JsonFileStore(path)
    assert reloaded.bins() == []
    assert reloaded.pinned_bins() == []


def test_cli_purge_unknown_bin(tmp_path, capsys) -> None:
    path = tmp_path / "store.json"
    JsonFileStore(path).add(_record("demo"))

    assert cli_main(["purge", "other", "--data-file", str(path)]) == 1
    assert "not found" in capsys.readouterr().err
    assert JsonFileStore(path).bins() == ["demo"]


def test_cli_purge_requires_a_data_file(monkeypatch, capsys) -> None:
    monkeypatch.delenv("HOOKYARD_DATA_FILE", raising=False)
    assert cli_main(["purge", "demo"]) == 2
    assert "data file is required" in capsys.readouterr().err


def test_cli_purge_reports_a_corrupt_data_file(tmp_path, capsys) -> None:
    path = tmp_path / "store.json"
    path.write_text("{oops", encoding="utf-8")

    assert cli_main(["purge", "demo", "--data-file", str(path)]) == 2
    assert "invalid JSON" in capsys.readouterr().err
    assert path.read_text(encoding="utf-8") == "{oops"


# --- MCP -------------------------------------------------------------------


def test_mcp_purge_bin_calls_the_inspector_api(monkeypatch) -> None:
    calls: list[tuple[str, str, dict | None]] = []

    def fake_request(method: str, path: str, payload: dict | None = None):
        calls.append((method, path, payload))
        return {"removed": True, "bin": "demo"}

    monkeypatch.setattr(mcp, "_request", fake_request)

    assert mcp.purge_bin("demo") == {"removed": True, "bin": "demo"}
    assert calls == [("DELETE", "/api/bins/demo?purge=true", None)]
