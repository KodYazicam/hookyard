"""Replay rate limiting and a metadata-only audit trail.

Both pieces are shared by every replay caller on one inspector (UI, scripts,
and MCP). The audit entry deliberately carries only the time, bin id, target
host, and result status: request/response bodies, headers, query strings,
credentials, and full URLs never reach the log or the ring buffer.
"""

from __future__ import annotations

import json
import logging
import math
import os
import threading
import time
from collections import deque
from collections.abc import Callable
from typing import Any
from urllib.parse import urlparse

logger = logging.getLogger(__name__)

REPLAY_RATE_LIMIT_ENV = "HOOKYARD_REPLAY_RATE_LIMIT"
DEFAULT_REPLAY_RATE_LIMIT = 10
RATE_LIMIT_WINDOW_SECONDS = 60.0
AUDIT_BUFFER_SIZE = 200
# The longest DNS name (RFC 1035); a longer host can never resolve.
MAX_HOST_CHARS = 253


def _checked_limit(value: int, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{label} must be a positive integer")
    return value


def resolve_replay_rate_limit(limit: int | None = None) -> int:
    """Resolve the replay cap from an explicit value, the env, or the default."""
    if limit is None:
        raw = os.environ.get(REPLAY_RATE_LIMIT_ENV, "").strip()
        if not raw:
            return DEFAULT_REPLAY_RATE_LIMIT
        try:
            parsed = int(raw)
        except ValueError as error:
            raise ValueError(f"{REPLAY_RATE_LIMIT_ENV} must be a positive integer") from error
        return _checked_limit(parsed, REPLAY_RATE_LIMIT_ENV)
    return _checked_limit(limit, "--replay-rate-limit")


def _target_host(target: str) -> str:
    """Return only the host name of a replay target (never the full URL).

    Capped to the longest possible DNS name: the ring buffer is bounded, and
    a target inside the API body cap could otherwise park megabytes in every
    entry (200 entries of a 16 MB host).
    """
    try:
        return (urlparse(target).hostname or "").lower()[:MAX_HOST_CHARS]
    except ValueError:
        return ""


class ReplayLimiter:
    """Sliding-window limiter shared by all replay callers on an inspector."""

    def __init__(
        self,
        limit: int = DEFAULT_REPLAY_RATE_LIMIT,
        window: float = RATE_LIMIT_WINDOW_SECONDS,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.limit = _checked_limit(limit, "replay rate limit")
        if window <= 0:
            raise ValueError("replay rate limit window must be > 0")
        self.window = float(window)
        self._clock = clock or time.monotonic
        self._lock = threading.Lock()
        self._attempts: deque[float] = deque()

    def acquire(self) -> tuple[bool, int]:
        """Reserve one attempt.

        Returns ``(allowed, retry_after)``. ``retry_after`` is 0 when the
        attempt is allowed and the whole seconds until a slot frees otherwise.
        """
        now = self._clock()
        with self._lock:
            while self._attempts and now - self._attempts[0] >= self.window:
                self._attempts.popleft()
            if len(self._attempts) >= self.limit:
                retry = self._attempts[0] + self.window - now
                return False, max(1, math.ceil(min(retry, self.window)))
            self._attempts.append(now)
            return True, 0


class ReplayAudit:
    """Bounded, thread-safe in-memory ring buffer of replay metadata."""

    def __init__(self, capacity: int = AUDIT_BUFFER_SIZE) -> None:
        if isinstance(capacity, bool) or not isinstance(capacity, int) or capacity < 1:
            raise ValueError("audit capacity must be a positive integer")
        self._entries: deque[dict[str, Any]] = deque(maxlen=capacity)
        self._lock = threading.Lock()

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

    def record(self, bin_id: str, target: str, status: int) -> dict[str, Any]:
        """Record one attempt and emit it through the ``hookyard.audit`` logger."""
        entry: dict[str, Any] = {
            "time": round(time.time(), 3),
            "bin": str(bin_id),
            "host": _target_host(target),
            "status": int(status),
        }
        with self._lock:
            self._entries.append(entry)
        logger.info("%s", json.dumps(entry, sort_keys=True))
        return dict(entry)

    def recent(self, limit: int = 50) -> list[dict[str, Any]]:
        """Return up to ``limit`` entries, newest first, as copies."""
        if limit < 1:
            return []
        with self._lock:
            items = list(self._entries)[-limit:]
        return [dict(entry) for entry in reversed(items)]
