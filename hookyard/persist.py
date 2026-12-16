from __future__ import annotations

import contextlib
import json
from pathlib import Path

from .store import MemoryStore, RequestRecord, record_from_dict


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
        self._load()
        self.prune()

    def _load(self) -> None:
        if not self.path.exists():
            return
        text = self.path.read_text(encoding="utf-8")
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
            for bin_id, records in bins.items():
                bucket: list[RequestRecord] = []
                if not isinstance(records, list):
                    continue
                for item in records:
                    try:
                        bucket.append(record_from_dict(str(bin_id), item))
                    except (KeyError, TypeError, ValueError):
                        continue
                loaded[str(bin_id)] = bucket[: self.limit]
            self._bins = loaded
            # A pin for a bin that no longer exists protects nothing; drop it
            # instead of resurrecting it if the same name is created later.
            self._pinned = {item for item in pinned if item in loaded}

    def _save(self) -> None:
        # Hold the store lock across snapshot + write so concurrent writers
        # cannot replace the file out of order and lose the newer snapshot.
        with self._lock:
            payload = {
                "bins": {
                    bin_id: [record.to_dict() for record in records]
                    for bin_id, records in self._bins.items()
                },
                "pinned": sorted(self._pinned),
            }
            tmp = self.path.with_suffix(self.path.suffix + ".tmp")
            try:
                # Creating the parent only when there is something to write
                # keeps read-only commands (export, dry-run) side-effect free.
                self.path.parent.mkdir(parents=True, exist_ok=True)
                tmp.write_text(json.dumps(payload), encoding="utf-8")
                tmp.replace(self.path)
            except OSError:
                with contextlib.suppress(OSError):
                    tmp.unlink()
                raise

    def prune(self, now: float | None = None) -> list[str]:
        removed = super().prune(now)
        if removed:
            self._save()
        return removed

    def create_bin(self, bin_id: str | None = None) -> str:
        ident, created = self.ensure_bin(bin_id)
        if created:
            self._save()
        return ident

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
        n = super().clear(bin_id)
        if n:
            self._save()
        return n

    def delete(self, bin_id: str, request_id: str) -> bool:
        deleted = super().delete(bin_id, request_id)
        if deleted:
            self._save()
        return deleted

    def import_bin(self, bin_id: str, records: list[RequestRecord]) -> None:
        super().import_bin(bin_id, records)
        self._save()
