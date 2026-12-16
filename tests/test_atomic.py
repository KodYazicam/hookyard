from __future__ import annotations

import os

import pytest

from hookyard import archive
from hookyard.atomic import write_text_atomic
from hookyard.persist import JsonFileStore
from hookyard.store import new_record


def _mode(path) -> int:  # type: ignore[no-untyped-def]
    return path.stat().st_mode & 0o777


def test_write_text_atomic_is_private_under_a_permissive_umask(tmp_path) -> None:
    path = tmp_path / "document.json"
    previous = os.umask(0o022)
    try:
        write_text_atomic(path, '{"ok": true}')
    finally:
        os.umask(previous)
    assert path.read_text(encoding="utf-8") == '{"ok": true}'
    assert _mode(path) == 0o600


def test_write_text_atomic_replaces_an_existing_file(tmp_path) -> None:
    path = tmp_path / "document.json"
    path.write_text("old", encoding="utf-8")
    write_text_atomic(path, "new")
    assert path.read_text(encoding="utf-8") == "new"


def test_write_text_atomic_does_not_follow_a_predictable_tmp_symlink(tmp_path) -> None:
    victim = tmp_path / "victim.txt"
    victim.write_text("keep me", encoding="utf-8")
    # The old implementation wrote to "<target>.tmp"; a symlink there must not
    # be able to redirect the write outside the target file.
    (tmp_path / "document.json.tmp").symlink_to(victim)
    write_text_atomic(tmp_path / "document.json", "new")
    assert victim.read_text(encoding="utf-8") == "keep me"


def test_write_text_atomic_cleans_up_when_the_replace_fails(tmp_path, monkeypatch) -> None:
    path = tmp_path / "document.json"
    path.write_text("old", encoding="utf-8")

    def fail(*_args, **_kwargs):  # type: ignore[no-untyped-def]
        raise OSError("disk full")

    monkeypatch.setattr("hookyard.atomic.os.replace", fail)
    with pytest.raises(OSError):
        write_text_atomic(path, "new")
    assert path.read_text(encoding="utf-8") == "old"
    assert sorted(item.name for item in tmp_path.iterdir()) == ["document.json"]


def test_data_file_is_private(tmp_path) -> None:
    path = tmp_path / "hookyard.json"
    previous = os.umask(0o022)
    try:
        store = JsonFileStore(path)
        store.add(new_record("demo", "POST", "/", "", {}, "{}", "127.0.0.1"))
    finally:
        os.umask(previous)
    assert _mode(path) == 0o600


def test_archive_is_private(tmp_path) -> None:
    path = tmp_path / "demo.json"
    previous = os.umask(0o022)
    try:
        archive.write_archive(path, "demo", [])
    finally:
        os.umask(previous)
    assert _mode(path) == 0o600
