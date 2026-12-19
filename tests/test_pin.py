from __future__ import annotations

import json
import time

import pytest
from fastapi.testclient import TestClient

from hookyard import mcp
from hookyard.app import create_app
from hookyard.cli import main as cli_main
from hookyard.persist import DataFileConflictError, JsonFileStore
from hookyard.store import MemoryStore, new_record

DAY = 86_400.0


def _record(bin_id: str, created_at: float | None = None):
    record = new_record(
        bin_id,
        "POST",
        "/hook",
        "",
        {"content-type": "application/json"},
        '{"ok":true}',
        "127.0.0.1",
    )
    if created_at is not None:
        record.created_at = created_at
    return record


def _seed(path, bin_ids: list[str]) -> None:
    store = JsonFileStore(path)
    for bin_id in bin_ids:
        store.add(_record(bin_id))


# --- store -----------------------------------------------------------------


def test_pin_requires_an_existing_bin() -> None:
    store = MemoryStore()
    with pytest.raises(KeyError):
        store.pin("missing")
    assert store.pinned_bins() == []


def test_pin_and_unpin_are_idempotent() -> None:
    store = MemoryStore()
    store.create_bin("demo")

    assert store.pin("demo") is True
    assert store.pin("demo") is False
    assert store.is_pinned("demo")
    assert store.pinned_bins() == ["demo"]

    assert store.unpin("demo") is True
    assert store.unpin("demo") is False
    assert not store.is_pinned("demo")
    assert store.pinned_bins() == []


def test_pinned_bin_survives_max_bins() -> None:
    now = time.time()
    store = MemoryStore(max_bins=2)
    store.add(_record("pinned", now))
    store.pin("pinned")
    store.add(_record("middle", now + 1))
    store.add(_record("newest", now + 2))

    assert set(store.bins()) == {"pinned", "newest"}


def test_pinned_bin_survives_max_age() -> None:
    now = time.time()
    store = MemoryStore(max_age_days=1)
    store.create_bin("pinned")
    store.pin("pinned")
    store.add(_record("pinned", now - 10 * DAY))
    store.add(_record("fresh", now))

    assert set(store.bins()) == {"pinned", "fresh"}


def test_all_pinned_bins_may_exceed_max_bins() -> None:
    now = time.time()
    store = MemoryStore(max_bins=1)
    for offset, bin_id in enumerate(("a", "b")):
        store.create_bin(bin_id)
        store.pin(bin_id)
        store.add(_record(bin_id, now + offset))

    assert set(store.bins()) == {"a", "b"}


def test_unpinning_makes_a_bin_eligible_again() -> None:
    now = time.time()
    store = MemoryStore(max_bins=1)
    store.add(_record("pinned", now))
    store.pin("pinned")
    # The pin fills the cap, but a capture is never pruned by its own add:
    # the caller was told the record exists, so it must stay readable.
    store.add(_record("other", now + 1))
    assert store.bins() == ["other", "pinned"]

    store.unpin("pinned")
    store.add(_record("other", now + 2))
    assert store.bins() == ["other"]


def test_preview_prune_respects_pins_without_mutating() -> None:
    now = time.time()
    store = MemoryStore()
    store.add(_record("pinned", now))
    store.add(_record("other", now + 1))
    store.pin("pinned")
    store.configure_retention(max_bins=1)

    assert store.preview_prune(now=now + 2) == ["other"]
    assert set(store.bins()) == {"pinned", "other"}
    assert store.pinned_bins() == ["pinned"]


# --- persistence -----------------------------------------------------------


def test_pins_round_trip_through_the_data_file(tmp_path) -> None:
    path = tmp_path / "store.json"
    store = JsonFileStore(path)
    store.add(_record("demo"))

    assert store.pin("demo") is True
    raw = json.loads(path.read_text(encoding="utf-8"))
    assert raw["pinned"] == ["demo"]

    reloaded = JsonFileStore(path)
    assert reloaded.pinned_bins() == ["demo"]
    assert reloaded.is_pinned("demo")

    assert reloaded.unpin("demo") is True
    assert json.loads(path.read_text(encoding="utf-8"))["pinned"] == []


def test_data_file_without_pins_is_backward_compatible(tmp_path) -> None:
    path = tmp_path / "store.json"
    path.write_text(json.dumps({"bins": {"demo": []}}), encoding="utf-8")

    store = JsonFileStore(path)

    assert store.bins() == ["demo"]
    assert store.pinned_bins() == []


@pytest.mark.parametrize("pinned", ["demo", {"demo": True}, 3, ["demo", 1]])
def test_invalid_pinned_value_fails_loudly(tmp_path, pinned) -> None:
    path = tmp_path / "store.json"
    path.write_text(json.dumps({"bins": {"demo": []}, "pinned": pinned}), encoding="utf-8")
    before = path.read_bytes()

    with pytest.raises(ValueError, match="'pinned'"):
        JsonFileStore(path)

    assert path.read_bytes() == before


def test_stale_pin_for_a_missing_bin_is_dropped(tmp_path) -> None:
    path = tmp_path / "store.json"
    path.write_text(
        json.dumps({"bins": {"demo": []}, "pinned": ["gone", "demo"]}),
        encoding="utf-8",
    )

    store = JsonFileStore(path)

    assert store.pinned_bins() == ["demo"]


def test_pin_survives_clearing_requests(tmp_path) -> None:
    path = tmp_path / "store.json"
    store = JsonFileStore(path)
    store.add(_record("demo"))
    store.pin("demo")

    store.clear("demo")

    assert JsonFileStore(path).pinned_bins() == ["demo"]


# --- HTTP API --------------------------------------------------------------


def test_api_lists_and_toggles_pins() -> None:
    client = TestClient(create_app())
    client.post("/api/bins", json={"id": "demo"})

    assert client.get("/api/bins").json() == {"bins": ["demo"], "pinned": []}

    res = client.put("/api/bins/demo/pin", json={"pinned": True})
    assert res.status_code == 200
    assert res.json() == {"bin": "demo", "pinned": True}
    assert client.get("/api/bins").json()["pinned"] == ["demo"]

    # An empty body defaults to pinning.
    assert client.put("/api/bins/demo/pin").json() == {"bin": "demo", "pinned": True}

    res = client.put("/api/bins/demo/pin", json={"pinned": False})
    assert res.json() == {"bin": "demo", "pinned": False}
    assert client.get("/api/bins").json()["pinned"] == []


def test_api_pin_unknown_bin_is_404() -> None:
    client = TestClient(create_app())
    res = client.put("/api/bins/missing/pin", json={"pinned": True})
    assert res.status_code == 404
    assert res.json() == {"error": "not found"}


def test_api_pin_rejects_non_boolean() -> None:
    client = TestClient(create_app())
    client.post("/api/bins", json={"id": "demo"})
    res = client.put("/api/bins/demo/pin", json={"pinned": "yes"})
    assert res.status_code == 400
    assert "boolean" in res.json()["error"]


def test_api_pin_is_token_protected() -> None:
    client = TestClient(create_app(token="s3cret"))
    res = client.put("/api/bins/demo/pin", json={"pinned": True})
    assert res.status_code == 401


def test_api_pin_route_does_not_shadow_request_details() -> None:
    client = TestClient(create_app())
    client.post("/b/demo", content=b'{"ok":true}', headers={"content-type": "application/json"})
    request_id = client.get("/api/bins/demo").json()["requests"][0]["id"]

    res = client.get(f"/api/bins/demo/{request_id}")
    assert res.status_code == 200
    assert res.json()["id"] == request_id


# --- CLI -------------------------------------------------------------------


def test_cli_pins_and_unpins(tmp_path, capsys) -> None:
    path = tmp_path / "store.json"
    _seed(path, ["demo"])

    assert cli_main(["pin", "demo", "--data-file", str(path)]) == 0
    assert "pinned demo" in capsys.readouterr().out
    assert JsonFileStore(path).pinned_bins() == ["demo"]

    assert cli_main(["pin", "demo", "--unpin", "--data-file", str(path)]) == 0
    assert "unpinned demo" in capsys.readouterr().out
    assert JsonFileStore(path).pinned_bins() == []

    assert cli_main(["pin", "demo", "--unpin", "--data-file", str(path)]) == 0
    assert "was not pinned" in capsys.readouterr().out
    assert cli_main(["pin", "demo", "--data-file", str(path)]) == 0
    assert "pinned demo" in capsys.readouterr().out
    assert cli_main(["pin", "demo", "--data-file", str(path)]) == 0
    assert "already pinned" in capsys.readouterr().out


def test_cli_pin_requires_a_data_file(monkeypatch, capsys) -> None:
    monkeypatch.delenv("HOOKYARD_DATA_FILE", raising=False)
    assert cli_main(["pin", "demo"]) == 2
    assert "data file is required" in capsys.readouterr().err


def test_cli_pin_unknown_bin(tmp_path, capsys) -> None:
    path = tmp_path / "store.json"
    _seed(path, ["demo"])

    assert cli_main(["pin", "other", "--data-file", str(path)]) == 1
    assert "not found" in capsys.readouterr().err
    assert JsonFileStore(path).pinned_bins() == []


def test_cli_pin_reports_a_corrupt_data_file(tmp_path, capsys) -> None:
    path = tmp_path / "store.json"
    path.write_text("{oops", encoding="utf-8")

    assert cli_main(["pin", "demo", "--data-file", str(path)]) == 2
    assert "invalid JSON" in capsys.readouterr().err
    assert path.read_text(encoding="utf-8") == "{oops"


def test_cli_pin_reports_a_data_file_error(tmp_path, capsys) -> None:
    # A directory is readable as a path but fails like any other I/O error.
    assert cli_main(["pin", "demo", "--data-file", str(tmp_path)]) == 2
    assert "error:" in capsys.readouterr().err


def test_cli_pin_reports_a_data_file_conflict(tmp_path, capsys, monkeypatch) -> None:
    path = tmp_path / "store.json"
    _seed(path, ["demo"])

    def conflict(self, bin_id):
        raise DataFileConflictError("data file changed on disk; refusing to overwrite it")

    monkeypatch.setattr(JsonFileStore, "pin", conflict)

    assert cli_main(["pin", "demo", "--data-file", str(path)]) == 2
    assert "changed on disk" in capsys.readouterr().err


def test_prune_keeps_and_reports_pinned_bins(tmp_path, capsys) -> None:
    now = time.time()
    path = tmp_path / "store.json"
    store = JsonFileStore(path)
    store.add(_record("old", now))
    store.add(_record("new", now + 1))
    store.pin("old")

    assert cli_main(["prune", "--data-file", str(path), "--max-bins", "1"]) == 0

    out = capsys.readouterr().out
    assert "removed 1 bin" in out
    assert "new" in out
    assert "pinned (never pruned): old" in out
    assert JsonFileStore(path).bins() == ["old"]


def test_prune_dry_run_reports_pins_without_writing(tmp_path, capsys) -> None:
    now = time.time()
    path = tmp_path / "store.json"
    store = JsonFileStore(path)
    store.add(_record("old", now))
    store.add(_record("new", now + 1))
    store.pin("old")
    before = path.read_bytes()

    assert cli_main(["prune", "--dry-run", "--data-file", str(path), "--max-bins", "1"]) == 0

    out = capsys.readouterr().out
    assert "would remove 1 bin" in out
    assert "pinned (never pruned): old" in out
    assert path.read_bytes() == before


# --- MCP -------------------------------------------------------------------


def test_mcp_pin_bin_calls_the_inspector_api(monkeypatch) -> None:
    calls: list[tuple[str, str, dict | None]] = []

    def fake_request(method: str, path: str, payload: dict | None = None):
        calls.append((method, path, payload))
        return {"bin": "demo", "pinned": bool((payload or {}).get("pinned"))}

    monkeypatch.setattr(mcp, "_request", fake_request)

    assert mcp.pin_bin("demo") == {"bin": "demo", "pinned": True}
    assert mcp.pin_bin("demo", pinned=False) == {"bin": "demo", "pinned": False}
    assert calls == [
        ("PUT", "/api/bins/demo/pin", {"pinned": True}),
        ("PUT", "/api/bins/demo/pin", {"pinned": False}),
    ]


def test_mcp_pin_bin_rejects_non_boolean() -> None:
    with pytest.raises(RuntimeError, match="true or false"):
        mcp.pin_bin("demo", pinned="yes")  # type: ignore[arg-type]
