from __future__ import annotations

import asyncio
import time

from hookyard.app import Hub


def test_hub_broadcast_drops_stalled_and_failing_clients(monkeypatch) -> None:
    monkeypatch.setattr("hookyard.app.WS_SEND_TIMEOUT", 0.01)

    async def scenario():
        hub = Hub()
        received: list[dict] = []

        class FakeClient:
            def __init__(self, *, stall: bool = False, fail: bool = False) -> None:
                self.stall = stall
                self.fail = fail

            async def send_json(self, payload: dict) -> None:
                if self.fail:
                    raise RuntimeError("gone")
                if self.stall:
                    await asyncio.sleep(10)
                received.append(payload)

        healthy = FakeClient()
        stalled = FakeClient(stall=True)
        broken = FakeClient(fail=True)
        hub.clients = [healthy, stalled, broken]  # type: ignore[list-item]
        started = time.monotonic()
        await hub.broadcast({"type": "request"})
        return time.monotonic() - started, hub.clients, received, healthy

    elapsed, clients, received, healthy = asyncio.run(scenario())
    # A stalled client must not hold the broadcast for its full sleep.
    assert elapsed < 1
    assert clients == [healthy]
    assert received == [{"type": "request"}]
