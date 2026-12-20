"""Portable, versioned archives for a single bin.

Archives are plain JSON so they can travel with a bug report, a chat message,
or a git repository. They contain captured payloads (and therefore possibly
secrets), so treat them like the data file itself.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .atomic import write_text_atomic
from .store import (
    DOT_SEGMENT_IDS,
    BinExistsError,
    MemoryStore,
    RequestRecord,
    record_from_dict,
)

ARCHIVE_VERSION = 1
ARCHIVE_FORMAT = "hookyard-bin"
MAX_BIN_ID = 64
# How often an import retries when a concurrent importer takes the chosen
# bin name between the listing and the insert.
IMPORT_ATTEMPTS = 100
BIN_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
# A share snapshot embeds its archive as an inert JSON block, so the same HTML
# that reads in a browser can be imported again (hookyard import demo.html).
# The id is the contract between share.py (writer) and this module (reader).
EMBED_SCRIPT_ID = "hookyard-archive"
# A plain find() pair instead of a lazy regex: the regex rescanned to the end
# of the input at every unterminated marker, so a crafted archive froze the
# inspector (quadratic in the input length).
_EMBED_START = f'<script type="application/json" id="{EMBED_SCRIPT_ID}">'
_EMBED_END = "</script>"


class ArchiveError(ValueError):
    """A malformed, unsupported, or unwritable archive."""


def same_file(left: str | Path, right: str | Path) -> bool:
    """Whether two paths name the same file, also when it does not exist yet.

    Archiving and sharing read a data file and then replace an output path:
    when both name the same file, the replace destroys the store. ``resolve``
    catches the not-yet-created case, ``samefile`` a symlink or hardlink that
    only exists on disk.
    """
    try:
        return os.path.samefile(left, right)
    except OSError:
        return Path(left).resolve() == Path(right).resolve()


def extract_embedded_archive(text: Any) -> Any | None:
    """Return the archive document embedded in an HTML share snapshot, if any.

    A snapshot writes the archive as inert JSON in a data block, so the HTML
    can be imported again. Returns None when the text holds no such block; a
    block that is not valid JSON is an error (the snapshot was edited).
    """
    if not isinstance(text, str):
        return None
    start = text.find(_EMBED_START)
    if start < 0:
        return None
    start += len(_EMBED_START)
    end = text.find(_EMBED_END, start)
    if end < 0:
        raise ArchiveError("embedded archive has no closing </script>")
    try:
        return json.loads(text[start:end])
    except json.JSONDecodeError as error:
        raise ArchiveError(
            f"embedded archive is not valid JSON ({error.msg} at line {error.lineno})"
        ) from error
    except RecursionError:
        raise ArchiveError("embedded archive is nested too deeply to parse") from None
    except ValueError as error:
        # An integer past the int-digit limit is a plain ValueError.
        raise ArchiveError(f"embedded archive is not valid JSON: {error}") from error


@dataclass(frozen=True)
class Archive:
    bin_id: str
    records: list[RequestRecord]
    exported_at: str | None = None


def export_payload(
    bin_id: str,
    records: Iterable[RequestRecord],
    *,
    exported_at: str | None = None,
) -> dict[str, Any]:
    """Build the JSON payload for one bin without touching the filesystem."""
    if not isinstance(bin_id, str) or not BIN_ID_RE.fullmatch(bin_id):
        raise ArchiveError(f"invalid 'bin' {bin_id!r}; must match [A-Za-z0-9._-]{{1,64}}")
    if bin_id in DOT_SEGMENT_IDS:
        raise ArchiveError(f"invalid 'bin' {bin_id!r}; a dot segment is not addressable")
    payload = {
        "format": ARCHIVE_FORMAT,
        "version": ARCHIVE_VERSION,
        "bin": bin_id,
        "exported_at": exported_at or datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "requests": [record.to_dict() for record in records],
    }
    # Validate with the importer's own rules. A data file is loaded
    # non-strictly, so a bin can hold a record (a reserved id, a duplicate id)
    # that strict import refuses: writing it would produce an archive that
    # hookyard itself cannot read back.
    try:
        parse_archive(payload)
    except ArchiveError as error:
        raise ArchiveError(f"cannot export bin {bin_id!r}: {error}") from error
    return payload


def write_archive(path: str | Path, bin_id: str, records: Iterable[RequestRecord]) -> None:
    """Write an archive privately and atomically (owner-only, then replace)."""
    target = Path(path)
    payload = export_payload(bin_id, records)
    try:
        write_text_atomic(
            target,
            json.dumps(payload, indent=2) + "\n",
            create_parents=False,
        )
    except OSError as error:
        raise ArchiveError(f"cannot write archive {target}: {error.strerror or error}") from error


def load_archive(path: str | Path) -> Archive:
    file = Path(path)
    try:
        text = file.read_text(encoding="utf-8")
    except UnicodeDecodeError as error:
        raise ArchiveError(f"{file} is not valid UTF-8: {error}") from error
    except OSError as error:
        raise ArchiveError(f"cannot read archive {file}: {error.strerror or error}") from error
    try:
        raw = json.loads(text)
    except json.JSONDecodeError as error:
        # A share snapshot is HTML: import the archive embedded in it.
        raw = extract_embedded_archive(text)
        if raw is None:
            if text.lstrip()[:1] == "<":
                raise ArchiveError(f"{file}: this HTML has no embedded hookyard archive") from error
            raise ArchiveError(
                f"{file} is not valid JSON: {error.msg} (line {error.lineno})"
            ) from error
    except RecursionError:
        raise ArchiveError(f"{file} is nested too deeply to parse") from None
    except ValueError as error:
        # json.loads raises a plain ValueError for an integer past the
        # int-digit limit, which is not a JSONDecodeError.
        raise ArchiveError(f"{file} is not valid JSON: {error}") from error
    return parse_archive(raw, source=str(file))


def parse_archive(raw: Any, *, source: str | None = None) -> Archive:
    """Validate an archive document and turn it into records."""

    def fail(message: str) -> None:
        prefix = f"{source}: " if source else ""
        raise ArchiveError(prefix + message)

    if isinstance(raw, str):
        # The API receives a JSON document, but the UI forwards a file it
        # cannot parse as JSON as text: an HTML share snapshot carries its
        # archive in an embedded block.
        extracted = extract_embedded_archive(raw)
        if extracted is not None:
            raw = extracted
        elif raw.lstrip()[:1] == "<":
            fail("this HTML has no embedded hookyard archive")

    if not isinstance(raw, dict):
        fail("archive is not a JSON object")

    version = raw.get("version")
    if version is None:
        fail("missing 'version'")
    if isinstance(version, bool) or not isinstance(version, int):
        fail("'version' must be an integer")
    if version != ARCHIVE_VERSION:
        fail(f"unsupported archive version {version}; supported: {ARCHIVE_VERSION}")

    archive_format = raw.get("format")
    if archive_format is not None and archive_format != ARCHIVE_FORMAT:
        fail(f"'format' must be {ARCHIVE_FORMAT!r}")

    if "bin" not in raw:
        fail("missing 'bin'")
    bin_id = raw["bin"]
    if not isinstance(bin_id, str) or not BIN_ID_RE.fullmatch(bin_id):
        fail(f"invalid 'bin' {bin_id!r}; must match [A-Za-z0-9._-]{{1,64}}")
    if bin_id in DOT_SEGMENT_IDS:
        fail(f"invalid 'bin' {bin_id!r}; a dot segment is not addressable")

    if "requests" not in raw:
        fail("missing 'requests'")
    requests = raw["requests"]
    if not isinstance(requests, list):
        fail("'requests' must be a list")

    exported_at = raw.get("exported_at")
    if exported_at is not None and not isinstance(exported_at, str):
        fail("'exported_at' must be a string")

    records: list[RequestRecord] = []
    seen_ids: set[str] = set()
    for index, item in enumerate(requests, start=1):
        if not isinstance(item, dict):
            fail(f"request #{index} must be an object")
        try:
            record = record_from_dict(bin_id, item, strict=True)
        except (TypeError, ValueError) as error:
            fail(f"request #{index}: {error}")
        if record.id in seen_ids:
            fail(f"request #{index}: duplicate request id {record.id!r}")
        seen_ids.add(record.id)
        records.append(record)

    return Archive(bin_id=bin_id, records=records, exported_at=exported_at)


def unique_bin_id(existing: Iterable[str], base: str) -> str:
    """Return ``base`` or the first free ``base-N`` suffix that still fits."""
    taken = set(existing)
    if base not in taken:
        return base
    for number in range(2, 10_000):
        suffix = f"-{number}"
        candidate = base[: max(1, MAX_BIN_ID - len(suffix))] + suffix
        if candidate not in taken:
            return candidate
    raise ArchiveError(f"cannot find a free bin name for {base!r}")


def import_archive(store: MemoryStore, archive: Archive, *, rename: bool = False) -> str:
    """Import all records from an archive and return the destination bin id."""
    if len(archive.records) > store.limit:
        raise ArchiveError(
            f"archive has {len(archive.records)} requests, more than the "
            f"store keeps per bin ({store.limit})"
        )
    destination = archive.bin_id
    for _attempt in range(IMPORT_ATTEMPTS):
        if destination in store.bins():
            if not rename:
                raise ArchiveError(
                    f"bin {archive.bin_id!r} already exists; "
                    "pass rename=True (CLI: --rename; API: ?rename=true) "
                    "to import under a new name"
                )
            destination = unique_bin_id(store.bins(), archive.bin_id)
        try:
            store.import_bin(destination, archive.records)
        except BinExistsError:
            # Another importer took the name between the listing and the
            # insert; the next listing sees it and chooses again.
            continue
        return destination
    raise ArchiveError(f"cannot find a free bin name for {archive.bin_id!r}")
