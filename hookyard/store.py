from __future__ import annotations

import math
import re
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, field, replace
from typing import Any


@dataclass
class RequestRecord:
    id: str
    bin_id: str
    method: str
    path: str
    query: str
    headers: dict[str, str]
    body: str
    content_type: str
    remote: str
    created_at: float
    size: int
    signatures: dict[str, bool] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["created_at"] = self.created_at
        return data


Listener = Callable[[RequestRecord], None]


class BinExistsError(ValueError):
    """A bin with that id already exists (raised by an import)."""


# RFC 9110 method: an HTTP token. Archives are validated against it because
# their method is later embedded in shell commands and log lines.
METHOD_TOKEN_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
# A record id is one URL path segment in /api/bins/{bin}/{request_id}, so an
# archive id must be URL-safe. The static routes under that prefix are
# reserved: otherwise a record could never be fetched by its id.
REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._~-]{1,128}$")
RESERVED_REQUEST_IDS = frozenset({"diff", "export", "pin", "share"})
# RFC 3986 dot segments are removed from a URL by every client before the
# request is sent, so an id (or bin) spelled "." or ".." could never be
# fetched at its own path again.
DOT_SEGMENT_IDS = frozenset({".", ".."})


def _validate_max_bins(value: int | None) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError("max_bins must be a positive integer")
    return value


def _as_finite_float(value: int | float) -> float | None:
    """Convert to a finite float, or None when the value cannot be represented."""
    if isinstance(value, bool):
        return None
    try:
        number = float(value)
    except OverflowError:
        return None
    return number if math.isfinite(number) else None


def _validate_max_age_days(value: float | None) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError("max_age_days must be a positive number")
    number = _as_finite_float(value)
    if number is None or number <= 0:
        raise ValueError("max_age_days must be a positive number")
    return number


def _last_activity(records: list[RequestRecord]) -> float | None:
    if not records:
        return None
    return max(record.created_at for record in records)


class MemoryStore:
    def __init__(
        self,
        limit: int = 500,
        *,
        max_bins: int | None = None,
        max_age_days: float | None = None,
    ) -> None:
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise ValueError("limit must be a positive integer")
        self.limit = limit
        self.configure_retention(max_bins=max_bins, max_age_days=max_age_days)
        self._lock = threading.Lock()
        self._bins: dict[str, list[RequestRecord]] = {}
        self._pinned: set[str] = set()
        self._listeners: list[Listener] = []

    def configure_retention(
        self,
        *,
        max_bins: int | None = None,
        max_age_days: float | None = None,
    ) -> None:
        # Validate both before assigning: a rejected value must not leave the
        # store half-configured.
        checked_bins = _validate_max_bins(max_bins)
        checked_age = _validate_max_age_days(max_age_days)
        self.max_bins = checked_bins
        self.max_age_days = checked_age

    def create_bin(self, bin_id: str | None = None) -> str:
        return self.ensure_bin(bin_id)[0]

    def ensure_bin(self, bin_id: str | None = None) -> tuple[str, bool]:
        """Create a bin if it is missing and report whether it was created."""
        ident = bin_id or secrets.token_urlsafe(8)
        with self._lock:
            created = ident not in self._bins
            self._bins.setdefault(ident, [])
        return ident, created

    def bins(self) -> list[str]:
        with self._lock:
            return sorted(self._bins)

    def pin(self, bin_id: str) -> bool:
        """Protect a bin from retention. Returns True when newly pinned."""
        with self._lock:
            if bin_id not in self._bins:
                raise KeyError(bin_id)
            if bin_id in self._pinned:
                return False
            self._pinned.add(bin_id)
            return True

    def unpin(self, bin_id: str) -> bool:
        """Drop a pin. Returns True when the bin was pinned."""
        with self._lock:
            if bin_id not in self._pinned:
                return False
            self._pinned.remove(bin_id)
            return True

    def remove_bin(self, bin_id: str) -> bool:
        """Delete a bin and its pin. Returns True when the bin existed."""
        with self._lock:
            if bin_id not in self._bins:
                return False
            del self._bins[bin_id]
            self._pinned.discard(bin_id)
            return True

    def is_pinned(self, bin_id: str) -> bool:
        with self._lock:
            return bin_id in self._pinned

    def pinned_bins(self) -> list[str]:
        with self._lock:
            return sorted(self._pinned)

    def add(self, record: RequestRecord) -> RequestRecord:
        with self._lock:
            bucket = self._bins.setdefault(record.bin_id, [])
            bucket.insert(0, record)
            del bucket[self.limit :]
            # Never prune the bin this capture just landed in: with every slot
            # taken by pinned bins, count-based retention would drop the very
            # record the caller is being acknowledged for. The cap is enforced
            # again on the next capture, prune, or restart.
            self._prune_locked(keep=record.bin_id)
        for listener in list(self._listeners):
            listener(record)
        return record

    def list(
        self,
        bin_id: str,
        limit: int = 100,
        q: str | None = None,
        method: str | None = None,
    ) -> list[RequestRecord]:
        """Return up to ``limit`` matching records, newest first.

        The bin is snapshotted under the store lock and filtered outside it,
        so a concurrent capture or delete may or may not appear in the result.
        A non-positive ``limit`` returns nothing.
        """
        if limit <= 0:
            return []
        needle = q.casefold() if q else ""
        method_filter = method.upper() if method else ""
        with self._lock:
            # Snapshot under the lock, then scan outside it: searching a bin
            # full of large bodies must not block captures on the same store.
            items = list(self._bins.get(bin_id, []))
        if not needle and not method_filter:
            return items[:limit]
        found: list[RequestRecord] = []
        for item in items:
            if method_filter and item.method.upper() != method_filter:
                continue
            if needle and not _matches(item, needle):
                continue
            found.append(item)
            if len(found) >= limit:
                break
        return found

    def get(self, bin_id: str, request_id: str) -> RequestRecord | None:
        """Return one record by id from a snapshot of the bin."""
        with self._lock:
            items = list(self._bins.get(bin_id, []))
        for item in items:
            if item.id == request_id:
                return item
        return None

    def stats(self, bin_id: str) -> tuple[int, float | None]:
        """Return the request count and newest capture time of one bin."""
        with self._lock:
            records = self._bins.get(bin_id, [])
            if not records:
                return 0, None
            return len(records), max(record.created_at for record in records)

    def snapshot(self, bin_id: str) -> list[RequestRecord]:
        """Return a copy of the whole bin, taken under one lock.

        A caller that needs every record must not combine ``stats()`` with
        ``list()``: a capture between the two makes the list shorter than the
        bin, silently dropping its oldest record.
        """
        with self._lock:
            return list(self._bins.get(bin_id, []))

    def clear(self, bin_id: str) -> int:
        with self._lock:
            if bin_id not in self._bins:
                return 0
            n = len(self._bins[bin_id])
            self._bins[bin_id] = []
            return n

    def delete(self, bin_id: str, request_id: str) -> bool:
        """Remove one captured request. Returns True when it existed.

        The bin itself (and any pin on it) is kept, like clear().
        """
        with self._lock:
            bucket = self._bins.get(bin_id)
            if not bucket:
                return False
            for index, item in enumerate(bucket):
                if item.id == request_id:
                    del bucket[index]
                    return True
            return False

    def _prune_candidates(self, now: float | None = None, *, keep: str | None = None) -> list[str]:
        if self.max_bins is None and self.max_age_days is None:
            return []

        current = time.time() if now is None else float(now)
        removed: list[str] = []

        if self.max_age_days is not None:
            cutoff = current - self.max_age_days * 86_400.0
            for bin_id, records in self._bins.items():
                if bin_id in self._pinned:
                    continue
                activity = _last_activity(records)
                if activity is not None and activity < cutoff:
                    removed.append(bin_id)

        dropped = set(removed)
        remaining = {
            bin_id: records for bin_id, records in self._bins.items() if bin_id not in dropped
        }
        if self.max_bins is not None and len(remaining) > self.max_bins:
            # Empty bins have no activity; drop them before data-bearing bins,
            # then remove the least recently active data bins. Pinned bins are
            # never candidates: they still count toward max_bins, so pinning
            # can leave fewer slots for the rest. ``keep`` is the bin a capture
            # just landed in: it survives its own add even when pinned bins
            # fill the cap (the caller was already told the record exists).
            candidates = sorted(
                (
                    (bin_id, records)
                    for bin_id, records in remaining.items()
                    if bin_id not in self._pinned and bin_id != keep
                ),
                key=lambda item: (
                    _last_activity(item[1]) is not None,
                    _last_activity(item[1]) or 0.0,
                    item[0],
                ),
            )
            for bin_id, _records in candidates:
                if len(remaining) <= self.max_bins:
                    break
                removed.append(bin_id)
                del remaining[bin_id]

        return removed

    def _prune_locked(self, now: float | None = None, *, keep: str | None = None) -> list[str]:
        removed = self._prune_candidates(now, keep=keep)
        for bin_id in removed:
            del self._bins[bin_id]
        return removed

    def preview_prune(self, now: float | None = None) -> list[str]:
        """Return bin ids retention would remove without changing the store."""
        with self._lock:
            return self._prune_candidates(now)

    def prune(self, now: float | None = None) -> list[str]:
        """Apply the configured retention policy and return removed bin ids."""
        with self._lock:
            return self._prune_locked(now)

    def import_bin(self, bin_id: str, records: list[RequestRecord]) -> None:
        """Insert a whole bin in one step, refusing to overwrite an existing one.

        Retention is not applied here: an import is not a capture, so it never
        silently drops the imported bin (or another one). The next capture,
        explicit prune, or data-file open enforces the configured limits.
        """
        if len(records) > self.limit:
            raise ValueError(
                f"bin has {len(records)} requests, more than the store keeps ({self.limit})"
            )
        with self._lock:
            if bin_id in self._bins:
                raise BinExistsError(f"bin {bin_id!r} already exists")
            self._bins[bin_id] = [replace(record, bin_id=bin_id) for record in records]

    def subscribe(self, listener: Listener) -> Callable[[], None]:
        self._listeners.append(listener)

        def unsub() -> None:
            if listener in self._listeners:
                self._listeners.remove(listener)

        return unsub


def _matches(record: RequestRecord, needle: str) -> bool:
    if (
        needle in record.path.casefold()
        or needle in record.query.casefold()
        or needle in record.body.casefold()
    ):
        return True
    return any(needle in f"{key}: {value}".casefold() for key, value in record.headers.items())


def new_record(
    bin_id: str,
    method: str,
    path: str,
    query: str,
    headers: dict[str, str],
    body: str,
    remote: str,
    signatures: dict[str, bool] | None = None,
    size: int | None = None,
) -> RequestRecord:
    if size is None:
        # A capture stores binary bodies with replacement characters, and a
        # hand-edited body may carry a lone surrogate: never raise here.
        size = len(body.encode("utf-8", errors="replace"))
    elif isinstance(size, bool) or not isinstance(size, int) or size < 0:
        raise ValueError("size must be a non-negative integer")
    return RequestRecord(
        id=secrets.token_hex(8),
        bin_id=bin_id,
        method=method.upper(),
        path=path,
        query=query,
        headers=headers,
        body=body,
        content_type=headers.get("content-type", ""),
        remote=remote,
        created_at=time.time(),
        size=size,
        signatures=signatures or {},
    )


def record_from_dict(bin_id: str, item: Any, *, strict: bool = False) -> RequestRecord:
    """Build a record from persisted JSON.

    Non-strict mode keeps the old data-file behaviour (missing method/path get
    defaults). Strict mode is used for archives and requires the core fields.
    """
    if not isinstance(item, dict):
        raise ValueError("must be an object")
    if strict:
        for field_name in (
            "id",
            "method",
            "path",
            "headers",
            "body",
            "created_at",
            "size",
        ):
            if field_name not in item:
                raise ValueError(f"missing {field_name!r}")

    ident = item.get("id")
    if not isinstance(ident, str) or not ident:
        raise ValueError("needs a non-empty 'id'")
    if strict:
        if not REQUEST_ID_RE.fullmatch(ident):
            raise ValueError("'id' must be a URL-safe token ([A-Za-z0-9._~-], at most 128)")
        if ident in RESERVED_REQUEST_IDS:
            raise ValueError(f"'id' {ident!r} is reserved by the API")
        if ident in DOT_SEGMENT_IDS:
            raise ValueError("'id' must not be a dot segment ('.' or '..')")

    method = item.get("method", "POST")
    if not isinstance(method, str) or not method.strip():
        raise ValueError("needs a non-empty 'method'")
    if strict and not METHOD_TOKEN_RE.fullmatch(method):
        raise ValueError("'method' must be an HTTP method token")

    path = item.get("path", "/")
    if not isinstance(path, str) or not path:
        raise ValueError("needs a non-empty 'path'")
    if not path.startswith("/"):
        raise ValueError("'path' must start with '/'")

    query = item.get("query", "")
    if not isinstance(query, str):
        raise ValueError("'query' must be a string")

    headers = item.get("headers", {})
    if not isinstance(headers, dict) or not all(
        isinstance(key, str) and isinstance(value, str) for key, value in headers.items()
    ):
        raise ValueError("'headers' must be an object of string keys and values")

    body = item.get("body", "")
    if not isinstance(body, str):
        raise ValueError("'body' must be a string")

    content_type = item.get("content_type", headers.get("content-type", ""))
    if not isinstance(content_type, str):
        raise ValueError("'content_type' must be a string")

    remote = item.get("remote", "")
    if not isinstance(remote, str):
        raise ValueError("'remote' must be a string")

    created_at = item.get("created_at", 0)
    if isinstance(created_at, bool) or not isinstance(created_at, (int, float)):
        raise ValueError("'created_at' must be a non-negative number")
    created_value = _as_finite_float(created_at)
    if created_value is None or created_value < 0:
        raise ValueError("'created_at' must be a non-negative number")

    # Encode lazily: a body with a lone surrogate cannot be encoded strictly,
    # and an eager default would fail even when 'size' is present. The fallback
    # matches new_record(): measure the text as UTF-8 with replacement instead
    # of dropping a legacy record that has no stored size.
    size = item["size"] if "size" in item else len(body.encode("utf-8", errors="replace"))
    if isinstance(size, bool) or not isinstance(size, int) or size < 0:
        raise ValueError("'size' must be a non-negative integer")

    signatures = item.get("signatures", {})
    if not isinstance(signatures, dict) or not all(
        isinstance(key, str) and isinstance(value, bool) for key, value in signatures.items()
    ):
        raise ValueError("'signatures' must be an object of string keys and boolean values")

    return RequestRecord(
        id=ident,
        bin_id=bin_id,
        method=method.upper(),
        path=path,
        query=query,
        headers=dict(headers),
        body=body,
        content_type=content_type,
        remote=remote,
        created_at=created_value,
        size=size,
        signatures=dict(signatures),
    )
