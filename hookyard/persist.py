from __future__ import annotations

import json
import os
import threading
from pathlib import Path

from .atomic import write_text_atomic
from .store import MemoryStore, RequestRecord, record_from_dict

DiskSignature = tuple[int, int, int]
# How often a load retries when another writer replaces the file mid-read.
LOAD_ATTEMPTS = 5


class DataFileConflictError(ValueError):
    """The data file changed on disk since this store read or wrote it.

    Another process saved it - a second inspector, an offline command such as
    ``hookyard pin``, or an MCP archive tool - so writing this store's
    in-memory snapshot would erase that change. It subclasses ValueError so
    every caller that already reports a bad data file reports this one too.
    """


class JsonFileStore(MemoryStore):
    """MemoryStore that snapshots bins to a JSON file after every mutation."""

    def __init__(
        self,
        path: str | Path,
        limit: int = 500,
        *,
        max_bins: int | None = None,
        max_age_days: float | None = None,
    ) -> None:
        super().__init__(limit=limit, max_bins=max_bins, max_age_days=max_age_days)
        self.path = Path(path)
        # Serializes whole-file writes without holding the store lock across
        # the I/O: readers only wait for the short in-memory snapshot.
        self._write_lock = threading.Lock()
        # Identity of the file this store last read or wrote. A save refuses
        # to run when it no longer matches: another process changed the file
        # and this snapshot would silently erase its changes.
        self._disk_signature: DiskSignature | None = None
        # Entries of the data file that record_from_dict rejected. They are
        # skipped for use, but kept and written back on save: rewriting the
        # file without them would silently delete payloads hookyard only
        # failed to parse. Cleared or removed with their bin.
        self._unparsed: dict[str, list[object]] = {}
        self._load()
        self.prune()

    def _disk_signature_now(self) -> DiskSignature | None:
        """Identify the data file on disk, or None when it does not exist."""
        try:
            info = self.path.stat()
        except FileNotFoundError:
            return None
        return (info.st_ino, info.st_mtime_ns, info.st_size)

    def _ensure_disk_unchanged(self) -> None:
        """Refuse to replace a data file another writer changed.

        Runs right before the rename (from ``write_text_atomic``), so the
        window between the check and the replace is one syscall instead of
        the whole serialized write.
        """
        if self._disk_signature_now() == self._disk_signature:
            return
        # Another process wrote the file after this store read it. Its
        # changes are on disk and this snapshot does not have them: fail
        # loudly instead of silently erasing them.
        raise DataFileConflictError(
            f"data file {self.path} changed on disk since it was loaded; "
            "refusing to overwrite it. Restart the inspector to reload "
            "the file, or re-run the command."
        )

    def _read_data_file(self) -> tuple[str, DiskSignature | None]:
        """Read the data file together with the identity of what was read.

        Reading through one descriptor and fstat()-ing it keeps the text and
        its signature from the same file even when another writer replaces
        the path mid-read. The descriptor is fstat()-ed before and after the
        read: an in-place writer (``cp``, a shell redirect, many editors)
        keeps the inode, so only the changed mtime/size tells that the text
        may be old while the path already holds the new content. If either
        the descriptor or the path changed, the text is stale: retry instead
        of recording the newer file's identity, which would let the next save
        erase that writer's change. A file that vanished before it could be
        opened loads as an empty store, like one that never existed.
        """
        for _attempt in range(LOAD_ATTEMPTS):
            try:
                with self.path.open("rb") as handle:
                    before = os.fstat(handle.fileno())
                    raw = handle.read()
                    after = os.fstat(handle.fileno())
            except FileNotFoundError:
                if self._disk_signature_now() is None:
                    return "", None
                continue
            signature = (before.st_ino, before.st_mtime_ns, before.st_size)
            after_signature = (after.st_ino, after.st_mtime_ns, after.st_size)
            if after_signature == signature and self._disk_signature_now() == signature:
                return raw.decode("utf-8"), signature
        raise ValueError(
            f"cannot load data file {self.path}: it keeps changing; "
            "retry when no other writer is active"
        )

    def _load(self) -> None:
        text, self._disk_signature = self._read_data_file()
        if not text.strip():
            return
        try:
            raw = json.loads(text)
        except json.JSONDecodeError as error:
            raise ValueError(
                f"cannot load data file {self.path}: invalid JSON "
                f"({error.msg} at line {error.lineno})"
            ) from error
        except RecursionError:
            raise ValueError(
                f"cannot load data file {self.path}: JSON is nested too deeply"
            ) from None
        except ValueError as error:
            # json.loads raises a plain ValueError for an integer past the
            # int-digit limit, which is not a JSONDecodeError.
            raise ValueError(
                f"cannot load data file {self.path}: invalid JSON ({error})"
            ) from error
        bins = raw.get("bins") if isinstance(raw, dict) else None
        if not isinstance(bins, dict):
            raise ValueError(
                f"cannot load data file {self.path}: expected an object with a 'bins' object"
            )
        pinned = raw.get("pinned", [])
        if not isinstance(pinned, list):
            raise ValueError(f"cannot load data file {self.path}: 'pinned' must be a list")
        for item in pinned:
            if not isinstance(item, str):
                raise ValueError(
                    f"cannot load data file {self.path}: 'pinned' entries must be strings"
                )
        with self._lock:
            loaded: dict[str, list[RequestRecord]] = {}
            unparsed: dict[str, list[object]] = {}
            for bin_id, records in bins.items():
                bucket: list[RequestRecord] = []
                if not isinstance(records, list):
                    # Refusing beats loading the bin as empty and then
                    # erasing it from the file on the next save.
                    raise ValueError(
                        f"cannot load data file {self.path}: "
                        f"bin {bin_id!r} must be a list of requests"
                    )
                skipped: list[object] = []
                for item in records:
                    try:
                        bucket.append(record_from_dict(str(bin_id), item))
                    except (KeyError, TypeError, ValueError):
                        skipped.append(item)
                # Never truncate here: a helper that opens the file with the
                # default limit must not silently drop records the file still
                # holds. The cap is applied when a capture is added.
                loaded[str(bin_id)] = bucket
                if skipped:
                    unparsed[str(bin_id)] = skipped
            self._bins = loaded
            self._unparsed = unparsed
            # A pin for a bin that no longer exists protects nothing; drop it
            # instead of resurrecting it if the same name is created later.
            self._pinned = {item for item in pinned if item in loaded}

    def _save(self) -> None:
        # Serialize snapshot + write so concurrent writers cannot replace the
        # file out of order and lose the newer snapshot. The store lock is held
        # only while copying the record references: serializing large bodies
        # and the fsync'd write must not block reads or captures.
        with self._write_lock:
            with self._lock:
                bins = {bin_id: list(records) for bin_id, records in self._bins.items()}
                # Entries this store could not parse are written back after
                # the records: a save must not delete what it only skipped.
                unparsed = {
                    bin_id: list(items)
                    for bin_id, items in self._unparsed.items()
                    if bin_id in bins
                }
                pinned = sorted(self._pinned)
            payload = {
                "bins": {
                    bin_id: [record.to_dict() for record in records] + unparsed.get(bin_id, [])
                    for bin_id, records in bins.items()
                },
                "pinned": pinned,
            }
            # Serialize before checking the file: another process must be
            # detected for the whole time this snapshot is being prepared, not
            # just after the last stat.
            text = json.dumps(payload)
            # The helper creates the parent only when there is something to
            # write, keeping read-only commands (export, dry-run) side-effect
            # free, and replaces the file atomically with a private mode. The
            # identity check runs through before_replace: the temporary copy
            # is already written and fsynced, so a competing save is caught in
            # the one syscall before the rename instead of across the whole
            # write. It returns the identity of exactly what it installed:
            # stat-ing the path afterwards could record a writer that replaced
            # the file in between as ours, and the next save would erase it.
            self._disk_signature = write_text_atomic(
                self.path, text, before_replace=self._ensure_disk_unchanged
            )

    def _prune_locked(self, now: float | None = None, *, keep: str | None = None) -> list[str]:
        # Retention removes the bin itself, so its unparseable leftovers must
        # go with it: kept, they would be written into the next bin that
        # reuses the name. This runs under the store lock, like every other
        # access to _unparsed.
        removed = super()._prune_locked(now, keep=keep)
        for bin_id in removed:
            self._unparsed.pop(bin_id, None)
        return removed

    def prune(self, now: float | None = None) -> list[str]:
        removed = super().prune(now)
        if removed:
            self._save()
        return removed

    def ensure_bin(self, bin_id: str | None = None) -> tuple[str, bool]:
        # The one mutator MemoryStore offers besides the overridden ones:
        # persisting here keeps the file in step however the bin is created.
        ident, created = super().ensure_bin(bin_id)
        if created:
            self._save()
        return ident, created

    def create_bin(self, bin_id: str | None = None) -> str:
        return self.ensure_bin(bin_id)[0]

    def add(self, record: RequestRecord) -> RequestRecord:
        result = super().add(record)
        self._save()
        return result

    def pin(self, bin_id: str) -> bool:
        changed = super().pin(bin_id)
        if changed:
            self._save()
        return changed

    def unpin(self, bin_id: str) -> bool:
        changed = super().unpin(bin_id)
        if changed:
            self._save()
        return changed

    def clear(self, bin_id: str) -> int:
        # Clearing a bin is explicit: its unparseable leftovers go too.
        with self._lock:
            had_unparsed = self._unparsed.pop(bin_id, None) is not None
        n = super().clear(bin_id)
        if n or had_unparsed:
            self._save()
        return n

    def remove_bin(self, bin_id: str) -> bool:
        with self._lock:
            self._unparsed.pop(bin_id, None)
        removed = super().remove_bin(bin_id)
        if removed:
            self._save()
        return removed

    def delete(self, bin_id: str, request_id: str) -> bool:
        deleted = super().delete(bin_id, request_id)
        if deleted:
            self._save()
        return deleted

    def import_bin(self, bin_id: str, records: list[RequestRecord]) -> None:
        super().import_bin(bin_id, records)
        self._save()
