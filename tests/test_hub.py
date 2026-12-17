from __future__ import annotations

import asyncio
import json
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

            async def send_text(self, message: str) -> None:
                if self.fail:
                    raise RuntimeError("gone")
                if self.stall:
                    await asyncio.sleep(10)
                received.append(json.loads(message))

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


def test_hub_broadcast_escapes_a_surrogate_once_for_every_client() -> None:
    async def scenario() -> list[str]:
        hub = Hub()
        received: list[str] = []

        class FakeClient:
            async def send_text(self, message: str) -> None:
                received.append(message)

        hub.clients = [FakeClient(), FakeClient()]  # type: ignore[list-item]
        await hub.broadcast({"type": "request", "record": {"body": "bad\ud800"}})
        return received

    messages = asyncio.run(scenario())
    assert len(messages) == 2
    # ASCII escapes keep the frame encodable, and every client gets the same
    # already-serialized document instead of re-encoding the payload.
    assert messages[0] == messages[1]
    assert "\\ud800" in messages[0]
    assert json.loads(messages[0])["record"]["body"] == "bad\ud800"
