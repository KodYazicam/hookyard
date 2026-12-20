from __future__ import annotations

import html
import json
import os

from fastapi.testclient import TestClient

from hookyard import share
from hookyard.app import create_app
from hookyard.archive import extract_embedded_archive, parse_archive
from hookyard.cli import main as cli_main
from hookyard.persist import JsonFileStore
from hookyard.store import MemoryStore, new_record


def _record(**overrides):  # type: ignore[no-untyped-def]
    fields = {
        "bin_id": "demo",
        "method": "POST",
        "path": "/webhook",
        "query": "",
        "headers": {
            "content-type": "application/json",
            "authorization": "Bearer topsecret",
        },
        "body": '{"hello": "world"}',
        "remote": "127.0.0.1",
        "signatures": {"github": True},
    }
    fields.update(overrides)
    return new_record(**fields)


def test_render_share_escapes_captured_content() -> None:
    document = share.render_share(
        '"><script>alert("bin")</script>',
        [
            _record(
                path='/<img src=x onerror="alert(1)">',
                query="a=<script>",
                headers={"x-test": '"><script>alert(1)</script>'},
                body='<script>alert("body")</script>',
            )
        ],
        generated_at="2026-01-01T00:00:00Z",
    )
    assert "<script>" not in document
    assert "<img" not in document
    assert "&lt;script&gt;" in document
    assert "2026-01-01T00:00:00Z" in document


def test_render_share_redacts_sensitive_headers_by_default() -> None:
    document = share.render_share(
        "demo",
        [
            _record(
                headers={
                    "Authorization": "Bearer topsecret",
                    "Cookie": "session=1",
                    "Content-Type": "application/json",
                }
            )
        ],
    )
    assert "topsecret" not in document
    assert "session=1" not in document
    assert share.REDACTED in document
    assert "application/json" in document
    assert "Credential headers are redacted" in document


def test_render_share_keeps_the_raw_body_when_it_pretty_prints() -> None:
    body = '{"b": 2, "a": 1}'
    document = share.render_share("demo", [_record(body=body)])
    assert "JSON, pretty-printed for reading." in document
    assert "Raw body" in document
    # The exact captured bytes stay available: signatures are checked over them.
    assert html.escape(body, quote=True) in document


def test_render_share_can_include_sensitive_headers() -> None:
    document = share.render_share(
        "demo",
        [_record(headers={"Authorization": "Bearer topsecret"})],
        redact=False,
    )
    assert "Bearer topsecret" in document
    assert "Sensitive headers are included" in document


def test_render_share_lists_every_request_with_metadata() -> None:
    document = share.render_share(
        "demo",
        [
            _record(body="first payload", size=13),
            _record(
                method="GET",
                path="/other",
                signatures={"stripe": False},
                remote="",
                body="",
            ),
        ],
    )
    assert document.count('class="request"') == 2
    assert "first payload" in document
    assert "GET" in document
    assert "/other" in document
    assert "github: valid" in document
    assert "stripe: invalid" in document
    assert "13 bytes" in document
    assert "unknown remote" in document
    assert "2 requests" in document


def test_render_share_tolerates_unpaired_surrogates(tmp_path) -> None:
    document = share.render_share(
        "demo",
        [_record(body="bad\ud800", headers={"x-test": "\ud800"})],
    )
    assert "bad?" in document
    path = tmp_path / "share.html"
    share.write_share(path, "demo", [_record(body="bad\ud800")])
    assert path.read_text(encoding="utf-8")


def test_write_share_is_private(tmp_path) -> None:
    path = tmp_path / "demo.html"
    previous = os.umask(0o022)
    try:
        share.write_share(path, "demo", [_record()])
    finally:
        os.umask(previous)
    assert path.stat().st_mode & 0o777 == 0o600
    assert path.read_text(encoding="utf-8").startswith("<!doctype html>")


def test_cli_share_requires_a_data_file(tmp_path, monkeypatch, capsys) -> None:
    monkeypatch.delenv("HOOKYARD_DATA_FILE", raising=False)
    output = tmp_path / "demo.html"
    assert cli_main(["share", "demo", "-o", str(output)]) == 2
    assert "data file is required" in capsys.readouterr().err


def test_cli_share_writes_a_snapshot(tmp_path, capsys) -> None:
    data_file = tmp_path / "store.json"
    store = JsonFileStore(data_file)
    store.add(_record())
    output = tmp_path / "demo.html"

    assert cli_main(["share", "demo", "-o", str(output), "--data-file", str(data_file)]) == 0
    document = output.read_text(encoding="utf-8")
    assert "topsecret" not in document
    assert "shared demo (1 request)" in capsys.readouterr().out

    assert (
        cli_main(
            [
                "share",
                "demo",
                "-o",
                str(output),
                "--data-file",
                str(data_file),
                "--include-sensitive",
            ]
        )
        == 0
    )
    assert "topsecret" in output.read_text(encoding="utf-8")


def test_cli_share_rejects_unknown_bin_and_bad_limit(tmp_path, capsys) -> None:
    data_file = tmp_path / "store.json"
    store = JsonFileStore(data_file)
    store.add(_record())
    output = tmp_path / "demo.html"

    assert cli_main(["share", "nope", "-o", str(output), "--data-file", str(data_file)]) == 1
    assert (
        cli_main(
            ["share", "demo", "-o", str(output), "--data-file", str(data_file), "--limit", "0"]
        )
        == 2
    )
    assert not output.exists()
    assert "not found" in capsys.readouterr().err


def test_cli_share_refuses_to_overwrite_the_data_file(tmp_path, capsys) -> None:
    # -o naming the data file used to replace the store with the HTML page.
    data_file = tmp_path / "store.json"
    store = JsonFileStore(data_file)
    store.add(_record())
    before = data_file.read_bytes()
    assert cli_main(["share", "demo", "-o", str(data_file), "--data-file", str(data_file)]) == 2
    assert "must not be the data file" in capsys.readouterr().err
    assert data_file.read_bytes() == before


def test_share_endpoint_downloads_html() -> None:
    store = MemoryStore()
    store.add(_record())
    client = TestClient(create_app(store=store))

    response = client.get("/api/bins/demo/share")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert response.headers["content-disposition"] == 'attachment; filename="demo.html"'
    assert response.headers["x-content-type-options"] == "nosniff"
    assert "topsecret" not in response.text

    included = client.get("/api/bins/demo/share?redact=false")
    assert "topsecret" in included.text


def test_share_endpoint_limit_and_errors() -> None:
    store = MemoryStore()
    store.add(_record(body="older"))
    store.add(_record(body="newer"))
    client = TestClient(create_app(store=store))

    limited = client.get("/api/bins/demo/share?limit=1")
    assert limited.status_code == 200
    assert limited.text.count('class="request"') == 1
    assert "newer" in limited.text
    assert "older" not in limited.text

    assert client.get("/api/bins/missing/share").status_code == 404
    assert client.get("/api/bins/demo/share?limit=nope").status_code == 400
    assert client.get("/api/bins/demo/share?limit=0").status_code == 400


def test_share_endpoint_reads_a_bin_past_the_capture_limit(tmp_path) -> None:
    path = tmp_path / "store.json"
    records = []
    for index in range(600):
        record = _record(path=f"/r{index}", body=str(index))
        record.created_at = float(index)
        records.append(record.to_dict())
    # A data file may hold more records than the 500-record capture cap; the
    # share snapshot must not silently shorten the bin to the cap.
    path.write_text(json.dumps({"bins": {"demo": records}}), encoding="utf-8")
    client = TestClient(create_app(store=JsonFileStore(path)))

    default = client.get("/api/bins/demo/share")
    assert default.status_code == 200
    assert default.text.count('class="request"') == 600

    explicit = client.get("/api/bins/demo/share?limit=1000")
    assert explicit.status_code == 200
    assert explicit.text.count('class="request"') == 600


def test_share_endpoint_is_token_protected_and_sanitizes_the_filename() -> None:
    store = MemoryStore()
    store.ensure_bin('a"b')
    store.add(_record(bin_id='a"b'))
    client = TestClient(create_app(store=store, token="s3cret"))

    assert client.get("/api/bins/a%22b/share").status_code == 401
    response = client.get(
        "/api/bins/a%22b/share",
        headers={"Authorization": "Bearer s3cret"},
    )
    assert response.status_code == 200
    assert response.headers["content-disposition"] == 'attachment; filename="a_b.html"'


def test_share_snapshot_round_trips_through_import(tmp_path) -> None:
    data_file = tmp_path / "store.json"
    store = JsonFileStore(data_file)
    store.add(_record(body="roundtrip body"))
    snapshot = tmp_path / "demo.html"
    assert cli_main(["share", "demo", "-o", str(snapshot), "--data-file", str(data_file)]) == 0

    imported_file = tmp_path / "imported.json"
    assert cli_main(["import", str(snapshot), "--data-file", str(imported_file)]) == 0
    restored = JsonFileStore(imported_file)
    assert [record.body for record in restored.list("demo")] == ["roundtrip body"]


def test_share_embedded_archive_matches_the_page_redaction() -> None:
    document = share.render_share(
        "demo",
        [_record(headers={"Authorization": "Bearer topsecret", "content-type": "text/plain"})],
    )
    assert "topsecret" not in document
    embedded = extract_embedded_archive(document)
    assert embedded["requests"][0]["headers"]["Authorization"] == share.REDACTED
    assert embedded["requests"][0]["headers"]["content-type"] == "text/plain"


def test_share_embedded_archive_keeps_sensitive_headers_when_asked() -> None:
    document = share.render_share(
        "demo",
        [_record(headers={"Authorization": "Bearer topsecret"})],
        redact=False,
    )
    embedded = extract_embedded_archive(document)
    assert embedded["requests"][0]["headers"]["Authorization"] == "Bearer topsecret"


def test_share_embedded_archive_cannot_be_ended_by_a_captured_body() -> None:
    body = '</script><script>alert("x")</script>'
    document = share.render_share("demo", [_record(body=body)])
    assert "</script><script>" not in document
    assert parse_archive(document).records[0].body == body


def test_share_without_an_addressable_bin_id_has_no_archive() -> None:
    document = share.render_share('bad"id', [_record()])
    assert extract_embedded_archive(document) is None
    assert "carries its archive" not in document


def test_share_with_an_unimportable_record_has_no_archive() -> None:
    record = _record()
    record.id = "diff"  # reserved by the API
    document = share.render_share("demo", [record])
    assert extract_embedded_archive(document) is None
    assert "carries its archive" not in document


def test_import_endpoint_accepts_a_share_snapshot_as_text() -> None:
    document = share.render_share("demo", [_record()])
    client = TestClient(create_app(store=MemoryStore()))

    response = client.post("/api/bins/import", json=document)
    assert response.status_code == 200
    assert response.json()["bin"] == "demo"

    plain_html = client.post("/api/bins/import", json="<html>no archive</html>")
    assert plain_html.status_code == 400
    assert "no embedded hookyard archive" in plain_html.json()["error"]
