from __future__ import annotations

import json
import time

import pytest
from fastapi.testclient import TestClient

from hookyard import archive
from hookyard.app import create_app
from hookyard.cli import main as cli_main
from hookyard.persist import JsonFileStore
from hookyard.store import MemoryStore, new_record


def _record(
    bin_id: str,
    path: str = "/hook",
    body: str = '{"ok":true}',
    *,
    method: str = "POST",
    query: str = "",
    headers: dict[str, str] | None = None,
    signatures: dict[str, bool] | None = None,
):
    return new_record(
        bin_id,
        method,
        path,
        query,
        headers or {"content-type": "application/json", "x-test": "1"},
        body,
        "127.0.0.1",
        signatures or {"github": True},
    )


def _seed(path) -> JsonFileStore:
    store = JsonFileStore(path)
    store.create_bin("demo")
    store.add(_record("demo", "/first", '{"n":1}', query="a=1"))
    store.add(
        _record(
            "demo",
            "/second",
            '{"n":2}',
            method="PUT",
            headers={"content-type": "text/plain"},
            signatures={"hmac": False},
        )
    )
    return store


def _dicts(store: JsonFileStore, bin_id: str) -> list[dict]:
    return [record.to_dict() for record in store.list(bin_id, limit=store.limit)]


def test_export_payload_has_version_and_records() -> None:
    records = [_record("demo")]
    payload = archive.export_payload("demo", records, exported_at="2026-01-01T00:00:00Z")
    assert payload["format"] == "hookyard-bin"
    assert payload["version"] == archive.ARCHIVE_VERSION == 1
    assert payload["bin"] == "demo"
    assert payload["exported_at"] == "2026-01-01T00:00:00Z"
    assert payload["requests"] == [records[0].to_dict()]


def test_export_payload_rejects_a_dot_segment_bin() -> None:
    # The archive could never be imported again: clients normalize the path.
    with pytest.raises(archive.ArchiveError, match="dot segment"):
        archive.export_payload("..", [])


def test_export_payload_refuses_a_record_the_importer_rejects() -> None:
    # A data file is loaded non-strictly, so a bin can hold a record that
    # strict import refuses: the archive must fail loudly, not write a file
    # hookyard itself cannot read back.
    record = _record("demo")
    record.id = "diff"  # reserved by the API
    with pytest.raises(archive.ArchiveError, match="reserved by the API"):
        archive.export_payload("demo", [record])


def test_export_payload_refuses_duplicate_request_ids() -> None:
    first = _record("demo")
    second = _record("demo")
    second.id = first.id
    with pytest.raises(archive.ArchiveError, match="duplicate request id"):
        archive.export_payload("demo", [first, second])


def test_export_import_round_trip(tmp_path) -> None:
    source_path = tmp_path / "source.json"
    source = _seed(source_path)
    expected = _dicts(source, "demo")
    target_archive = tmp_path / "demo.json"
    archive.write_archive(target_archive, "demo", source.list("demo", limit=source.limit))
    loaded = archive.load_archive(target_archive)
    assert loaded.bin_id == "demo"
    assert [record.to_dict() for record in loaded.records] == expected

    target_path = tmp_path / "target.json"
    target = JsonFileStore(target_path)
    imported = archive.import_archive(target, loaded)
    assert imported == "demo"
    reloaded = JsonFileStore(target_path)
    assert _dicts(reloaded, "demo") == expected


def test_export_writes_atomically(tmp_path) -> None:
    path = tmp_path / "demo.json"
    archive.write_archive(path, "demo", [_record("demo")])
    assert path.exists()
    assert json.loads(path.read_text(encoding="utf-8"))["version"] == 1
    assert not path.with_suffix(".json.tmp").exists()


def test_write_archive_reports_unwritable_path(tmp_path) -> None:
    missing_parent = tmp_path / "missing" / "demo.json"
    with pytest.raises(archive.ArchiveError, match="cannot write archive"):
        archive.write_archive(missing_parent, "demo", [])
    assert not missing_parent.exists()


@pytest.mark.parametrize(
    "payload, message",
    [
        ([], "not a JSON object"),
        ({}, "missing 'version'"),
        ({"version": "1"}, "'version' must be an integer"),
        ({"version": True}, "'version' must be an integer"),
        ({"version": 2}, "unsupported archive version 2"),
        ({"version": 1, "format": "other"}, "'format' must be"),
        ({"version": 1}, "missing 'bin'"),
        ({"version": 1, "bin": "bad name"}, "invalid 'bin'"),
        ({"version": 1, "bin": "demo"}, "missing 'requests'"),
        ({"version": 1, "bin": "demo", "requests": {}}, "'requests' must be a list"),
        ({"version": 1, "bin": "demo", "requests": [1]}, "request #1 must be an object"),
        (
            {"version": 1, "bin": "demo", "requests": [{}]},
            "request #1: missing 'id'",
        ),
        (
            {
                "version": 1,
                "bin": "demo",
                "requests": [{"id": "a", "method": "POST"}],
            },
            "request #1: missing 'path'",
        ),
        (
            {
                "version": 1,
                "bin": "demo",
                "requests": [dict(_record("demo").to_dict(), method="POST; touch /tmp/pwned")],
            },
            "method.*HTTP method token",
        ),
        (
            {
                "version": 1,
                "bin": "demo",
                "requests": [dict(_record("demo").to_dict(), id="a/b")],
            },
            "URL-safe token",
        ),
        (
            {
                "version": 1,
                "bin": "demo",
                "requests": [dict(_record("demo").to_dict(), id="export")],
            },
            "reserved by the API",
        ),
        (
            {
                "version": 1,
                "bin": "demo",
                "requests": [dict(_record("demo").to_dict(), id="..")],
            },
            "dot segment",
        ),
        (
            {
                "version": 1,
                "bin": "demo",
                "requests": [dict(_record("demo").to_dict(), id=".")],
            },
            "dot segment",
        ),
        ({"version": 1, "bin": "..", "requests": []}, "dot segment"),
        (
            {
                "version": 1,
                "bin": "demo",
                "requests": [
                    dict(_record("demo").to_dict(), id="same"),
                    dict(_record("demo").to_dict(), id="same"),
                ],
            },
            "duplicate request id",
        ),
    ],
)
def test_parse_archive_rejects_bad_schema(payload, message: str) -> None:
    with pytest.raises(archive.ArchiveError, match=message):
        archive.parse_archive(payload)


def test_load_archive_rejects_invalid_json(tmp_path) -> None:
    path = tmp_path / "bad.json"
    path.write_text("not json", encoding="utf-8")
    with pytest.raises(archive.ArchiveError, match="not valid JSON"):
        archive.load_archive(path)


def test_load_archive_rejects_json_the_parser_cannot_analyze(tmp_path) -> None:
    path = tmp_path / "big.json"
    path.write_text(
        '{"version":1,"bin":"demo","requests":[],"x":' + "1" * 5000 + "}",
        encoding="utf-8",
    )
    with pytest.raises(archive.ArchiveError, match="not valid JSON"):
        archive.load_archive(path)


def test_load_archive_rejects_invalid_utf8(tmp_path) -> None:
    path = tmp_path / "bad.json"
    path.write_bytes(b"\xff\xfe")
    with pytest.raises(archive.ArchiveError, match="not valid UTF-8"):
        archive.load_archive(path)


def test_load_archive_rejects_missing_file(tmp_path) -> None:
    with pytest.raises(archive.ArchiveError, match="cannot read archive"):
        archive.load_archive(tmp_path / "missing.json")


def test_export_rejects_invalid_bin() -> None:
    with pytest.raises(archive.ArchiveError, match="invalid 'bin'"):
        archive.export_payload("bad name", [])


def test_invalid_archive_writes_nothing(tmp_path) -> None:
    data_path = tmp_path / "store.json"
    _seed(data_path)
    before = data_path.read_bytes()

    bad = tmp_path / "bad.json"
    bad.write_text(
        json.dumps({"version": 1, "bin": "demo", "requests": [{"id": "x"}]}),
        encoding="utf-8",
    )
    assert cli_main(["import", str(bad), "--data-file", str(data_path)]) == 2
    assert data_path.read_bytes() == before


def test_invalid_archive_does_not_create_data_file(tmp_path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("not json", encoding="utf-8")
    data_path = tmp_path / "nested" / "store.json"
    assert cli_main(["import", str(bad), "--data-file", str(data_path)]) == 2
    assert not data_path.exists()
    assert not data_path.parent.exists()


def test_import_reports_an_unreadable_data_file_like_every_other_command(tmp_path, capsys) -> None:
    archive_path = tmp_path / "demo.json"
    archive.write_archive(archive_path, "demo", [_record("demo")])
    data_path = tmp_path / "store.json"
    data_path.write_text("{oops", encoding="utf-8")

    assert cli_main(["import", str(archive_path), "--data-file", str(data_path)]) == 2

    assert "error:" in capsys.readouterr().err
    # The unreadable data file is preserved, not overwritten.
    assert data_path.read_text(encoding="utf-8") == "{oops"


def test_conflicting_bin_is_refused_then_renamed(tmp_path) -> None:
    data_path = tmp_path / "store.json"
    store = _seed(data_path)
    original = _dicts(store, "demo")

    records = [_record("demo", "/imported", '{"imported":true}')]
    archive_path = tmp_path / "demo.json"
    archive.write_archive(archive_path, "demo", records)

    assert cli_main(["import", str(archive_path), "--data-file", str(data_path)]) == 1
    assert _dicts(JsonFileStore(data_path), "demo") == original

    assert (
        cli_main(
            [
                "import",
                str(archive_path),
                "--data-file",
                str(data_path),
                "--rename",
            ]
        )
        == 0
    )
    reloaded = JsonFileStore(data_path)
    assert reloaded.bins() == ["demo", "demo-2"]
    assert _dicts(reloaded, "demo") == original
    expected_import = [dict(record.to_dict(), bin_id="demo-2") for record in records]
    assert _dicts(reloaded, "demo-2") == expected_import


def test_export_unknown_bin_leaves_no_file(tmp_path) -> None:
    data_path = tmp_path / "store.json"
    _seed(data_path)
    output = tmp_path / "missing.json"
    assert (
        cli_main(
            [
                "export",
                "missing",
                "-o",
                str(output),
                "--data-file",
                str(data_path),
            ]
        )
        == 1
    )
    assert not output.exists()


def test_cli_round_trip(tmp_path) -> None:
    source_path = tmp_path / "source.json"
    source = _seed(source_path)
    expected = _dicts(source, "demo")

    archive_path = tmp_path / "demo.json"
    assert (
        cli_main(
            [
                "export",
                "demo",
                "-o",
                str(archive_path),
                "--data-file",
                str(source_path),
            ]
        )
        == 0
    )
    assert archive_path.exists()

    target_path = tmp_path / "target.json"
    assert cli_main(["import", str(archive_path), "--data-file", str(target_path)]) == 0
    assert _dicts(JsonFileStore(target_path), "demo") == expected


def test_archive_commands_require_data_file(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("HOOKYARD_DATA_FILE", raising=False)
    archive_path = tmp_path / "demo.json"
    archive.write_archive(archive_path, "demo", [])
    assert cli_main(["export", "demo", "-o", str(archive_path)]) == 2
    assert cli_main(["import", str(archive_path)]) == 2


def test_archive_commands_report_data_file_errors(tmp_path, capsys) -> None:
    archive_path = tmp_path / "demo.json"
    archive.write_archive(archive_path, "demo", [])
    output = tmp_path / "out.json"
    # A directory is readable as a path but fails like any other I/O error.
    assert cli_main(["export", "demo", "-o", str(output), "--data-file", str(tmp_path)]) == 2
    assert "error:" in capsys.readouterr().err
    assert cli_main(["import", str(archive_path), "--data-file", str(tmp_path)]) == 2
    assert "error:" in capsys.readouterr().err
    assert not output.exists()


def test_import_refuses_an_archive_larger_than_the_store_limit() -> None:
    store = MemoryStore(limit=2)
    records = [_record("big", body=str(index)) for index in range(3)]
    with pytest.raises(archive.ArchiveError, match="more than the store keeps"):
        archive.import_archive(store, archive.Archive(bin_id="big", records=records))
    assert store.bins() == []


def test_unique_bin_id_keeps_names_short() -> None:
    base = "a" * 64
    existing = {base, base[:62] + "-2"}
    assert archive.unique_bin_id(existing, base) == base[:62] + "-3"


def test_import_rename_retries_a_name_taken_meanwhile(monkeypatch) -> None:
    store = MemoryStore()
    store.create_bin("demo")
    real = archive.unique_bin_id
    calls: list[str] = []

    def racing(existing, base):  # type: ignore[no-untyped-def]
        calls.append(base)
        if len(calls) == 1:
            # Another importer takes the name we are about to choose.
            store.create_bin("demo-2")
            return "demo-2"
        return real(existing, base)

    monkeypatch.setattr(archive, "unique_bin_id", racing)
    destination = archive.import_archive(
        store, archive.Archive(bin_id="demo", records=[]), rename=True
    )
    assert destination == "demo-3"
    assert "demo-3" in store.bins()


def test_import_without_rename_reports_a_name_taken_meanwhile(monkeypatch) -> None:
    store = MemoryStore()
    store.create_bin("demo")
    real_bins = store.bins
    calls: list[int] = []

    def stale_first_listing():  # type: ignore[no-untyped-def]
        calls.append(1)
        # The first listing is stale: 'demo' appears free, but it is taken.
        return [] if len(calls) == 1 else real_bins()

    monkeypatch.setattr(store, "bins", stale_first_listing)
    with pytest.raises(archive.ArchiveError, match="already exists"):
        archive.import_archive(store, archive.Archive(bin_id="demo", records=[]))


def test_export_reports_a_corrupt_data_file(tmp_path, capsys) -> None:
    path = tmp_path / "store.json"
    path.write_text("{oops", encoding="utf-8")
    output = tmp_path / "out.json"
    assert cli_main(["export", "demo", "-o", str(output), "--data-file", str(path)]) == 2
    assert "invalid JSON" in capsys.readouterr().err
    assert not output.exists()


@pytest.mark.parametrize("through", ["path", "symlink"])
def test_export_refuses_to_overwrite_the_data_file(tmp_path, capsys, through: str) -> None:
    # -o naming the data file used to replace the store with the archive:
    # every other bin and all pins were silently gone, exit code 0.
    path = tmp_path / "store.json"
    _seed(path)
    before = path.read_bytes()
    output = path if through == "path" else tmp_path / "alias.json"
    if through == "symlink":
        output.symlink_to(path)
    assert cli_main(["export", "demo", "-o", str(output), "--data-file", str(path)]) == 2
    assert "must not be the data file" in capsys.readouterr().err
    assert path.read_bytes() == before


def test_archive_with_an_overflowing_created_at_fails_cleanly(tmp_path) -> None:
    path = tmp_path / "archive.json"
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "bin": "demo",
                "requests": [
                    {
                        "id": "abc",
                        "method": "POST",
                        "path": "/hook",
                        "headers": {},
                        "body": "",
                        "created_at": 10**400,
                        "size": 0,
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(archive.ArchiveError, match="created_at"):
        archive.load_archive(path)


def test_deeply_nested_archive_fails_cleanly(tmp_path) -> None:
    path = tmp_path / "archive.json"
    path.write_text("[" * 100000 + "]" * 100000, encoding="utf-8")
    # CPython 3.14's JSON parser no longer recurses, so the document is parsed
    # and then rejected as a non-object; older ones hit RecursionError first.
    # Either way the loader must answer with its own error, never a raw one.
    with pytest.raises(archive.ArchiveError):
        archive.load_archive(path)


# --- HTTP API --------------------------------------------------------------


def test_api_export_and_import_round_trip() -> None:
    client = TestClient(create_app())
    client.post(
        "/b/demo/hook",
        content=b'{"ok":true}',
        headers={"content-type": "application/json"},
    )

    exported = client.get("/api/bins/demo/export")
    assert exported.status_code == 200
    payload = exported.json()
    assert payload["format"] == archive.ARCHIVE_FORMAT
    assert payload["version"] == archive.ARCHIVE_VERSION
    assert payload["bin"] == "demo"
    assert [request["path"] for request in payload["requests"]] == ["/hook"]

    other = TestClient(create_app())
    imported = other.post("/api/bins/import", json=payload)
    assert imported.status_code == 200
    assert imported.json() == {
        "ok": True,
        "bin": "demo",
        "archive_bin": "demo",
        "renamed": False,
        "requests": 1,
        "version": archive.ARCHIVE_VERSION,
    }
    restored = other.get("/api/bins/demo").json()["requests"]
    assert [row["body"] for row in restored] == ['{"ok":true}']


def test_api_export_reads_a_bin_past_the_capture_limit(tmp_path) -> None:
    path = tmp_path / "store.json"
    records = []
    for index in range(600):
        record = _record("demo", f"/r{index}", str(index))
        record.created_at = float(index)
        records.append(record.to_dict())
    # A data file may hold more records than the 500-record capture cap; the
    # API export must not silently shorten the bin to the cap.
    path.write_text(json.dumps({"bins": {"demo": records}}), encoding="utf-8")
    client = TestClient(create_app(store=JsonFileStore(path)))

    response = client.get("/api/bins/demo/export")
    assert response.status_code == 200
    assert len(response.json()["requests"]) == 600


def test_api_export_unknown_bin_is_404() -> None:
    client = TestClient(create_app())
    assert client.get("/api/bins/missing/export").status_code == 404


def test_api_export_rejects_a_bin_id_archives_cannot_carry() -> None:
    # Only reachable through the library or a hand-edited data file: the HTTP
    # capture and create-bin routes enforce [A-Za-z0-9._-]{1,64}.
    store = MemoryStore()
    store.create_bin("weird name")
    client = TestClient(create_app(store=store))

    response = client.get("/api/bins/weird%20name/export")
    assert response.status_code == 400
    assert "invalid 'bin'" in response.json()["error"]

    store.create_bin("demo")
    assert client.get("/api/bins/demo/export").json()["bin"] == "demo"


def test_api_import_validates_and_renames() -> None:
    client = TestClient(create_app())
    document = {"format": archive.ARCHIVE_FORMAT, "version": 1, "bin": "demo", "requests": []}

    assert client.post("/api/bins/import", json=document).status_code == 200

    conflict = client.post("/api/bins/import", json=document)
    assert conflict.status_code == 400
    assert "already exists" in conflict.json()["error"]

    renamed = client.post("/api/bins/import?rename=true", json=document)
    assert renamed.status_code == 200
    assert renamed.json()["bin"] == "demo-2"
    assert renamed.json()["renamed"] is True

    malformed = client.post("/api/bins/import", json={"version": 99})
    assert malformed.status_code == 400
    assert "unsupported archive version" in malformed.json()["error"]

    not_an_object = client.post("/api/bins/import", json=[])
    assert not_an_object.status_code == 400
    assert "not a JSON object" in not_an_object.json()["error"]

    missing_body = client.post("/api/bins/import")
    assert missing_body.status_code == 400
    assert "not a JSON object" in missing_body.json()["error"]


def test_api_import_persists_to_the_data_file(tmp_path) -> None:
    path = tmp_path / "store.json"
    client = TestClient(create_app(store=JsonFileStore(path)))

    document = {"version": 1, "bin": "demo", "requests": []}
    assert client.post("/api/bins/import", json=document).status_code == 200

    assert JsonFileStore(path).bins() == ["demo"]


def test_api_import_does_not_prune_under_retention() -> None:
    store = MemoryStore(max_bins=1)
    store.add(_record("existing"))
    client = TestClient(create_app(store=store))

    document = {"version": 1, "bin": "demo", "requests": []}
    assert client.post("/api/bins/import", json=document).status_code == 200
    # An import must not silently drop the imported bin or an existing one.
    assert store.bins() == ["demo", "existing"]


def test_api_archive_routes_are_token_protected() -> None:
    client = TestClient(create_app(token="s3cret"))
    assert client.get("/api/bins/demo/export").status_code == 401
    assert client.post("/api/bins/import", json={}).status_code == 401


def test_load_archive_reads_a_share_snapshot(tmp_path) -> None:
    from hookyard import share

    snapshot = tmp_path / "demo.html"
    snapshot.write_text(
        share.render_share("demo", [_record("demo", body="roundtrip")]),
        encoding="utf-8",
    )
    loaded = archive.load_archive(snapshot)
    assert loaded.bin_id == "demo"
    assert [record.body for record in loaded.records] == ["roundtrip"]


def test_load_archive_reports_html_without_an_embedded_archive(tmp_path) -> None:
    snapshot = tmp_path / "page.html"
    snapshot.write_text("<!doctype html><p>not a snapshot</p>", encoding="utf-8")
    with pytest.raises(archive.ArchiveError, match="no embedded hookyard archive"):
        archive.load_archive(snapshot)


def test_parse_archive_extracts_an_embedded_document_from_text() -> None:
    from hookyard import share

    loaded = archive.parse_archive(share.render_share("demo", [_record("demo")]))
    assert loaded.bin_id == "demo"
    assert len(loaded.records) == 1


def test_parse_archive_rejects_a_broken_embedded_document() -> None:
    broken = '<script type="application/json" id="hookyard-archive">{not json}</script>'
    with pytest.raises(archive.ArchiveError, match="embedded archive is not valid JSON"):
        archive.parse_archive(broken)


def test_parse_archive_scans_an_unterminated_embed_block_once() -> None:
    # The lazy marker regex rescanned to the end of the input at every
    # marker: this input took seconds and grew quadratically with its length.
    marker = '<script type="application/json" id="hookyard-archive">'
    started = time.perf_counter()
    with pytest.raises(archive.ArchiveError, match="no closing </script>"):
        archive.parse_archive(marker * 4000)
    assert time.perf_counter() - started < 2.0


def test_parse_archive_reads_the_first_embedded_document() -> None:
    marker = '<script type="application/json" id="hookyard-archive">'
    text = f'{marker}{{"version": 1, "bin": "one", "requests": []}}</script>'
    text += f'{marker}{{"version": 1, "bin": "two", "requests": []}}</script>'
    assert archive.parse_archive(text).bin_id == "one"
