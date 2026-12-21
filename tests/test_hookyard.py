from __future__ import annotations

import asyncio
import base64
import gc
import gzip
import hashlib
import hmac
import importlib
import io
import ipaddress
import json
import os
import socket
import ssl
import sys
import threading
import time
import urllib.error
import warnings
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest
from fastapi import WebSocketDisconnect
from fastapi.testclient import TestClient

from hookyard.app import Hub, _origin_allowed, create_app
from hookyard.cli import build_parser
from hookyard.cli import main as cli_main
from hookyard.persist import DataFileConflictError, JsonFileStore
from hookyard.presets import ReplayPreset
from hookyard.replay import (
    MAX_RESPONSE_BODY,
    _check_connected_peer,
    _decode_content,
    _embedded_ipv4,
    _same_origin,
    host_allowed,
    pretty_json,
    replay,
)
from hookyard.signatures import (
    inspect_headers,
    verify_discord,
    verify_github,
    verify_hmac,
    verify_slack,
    verify_stripe,
    verify_svix,
)
from hookyard.store import MemoryStore, new_record, record_from_dict


def _signing_secret(raw: bytes = b"hookyard-test-key") -> str:
    """A whsec_ test secret, built at runtime.

    A hardcoded "whsec_" + base64 string has the shape of a real Stripe/Svix
    signing secret, so secret scanning flags it. The value here is a test key.
    """
    return "whsec_" + base64.b64encode(raw).decode()


def _raw_query_request(
    app,
    path: str,
    query: bytes,
    *,
    method: str = "POST",
) -> tuple[int, bytes]:
    """Send one request with a raw query string httpx cannot spell.

    A client URL is text, but the query string on the wire is bytes: only a
    direct ASGI call can carry a byte that is not UTF-8.
    """
    messages: list[dict] = []
    sent = False

    async def receive() -> dict:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": b"", "more_body": False}
        return {"type": "http.disconnect"}

    async def send(message: dict) -> None:
        messages.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": query,
        "root_path": "",
        "headers": [(b"host", b"127.0.0.1:4242")],
        "server": ("127.0.0.1", 4242),
        "client": ("127.0.0.1", 5555),
    }
    asyncio.run(app(scope, receive, send))
    status = next(
        message["status"] for message in messages if message["type"] == "http.response.start"
    )
    body = b"".join(
        message.get("body", b"") for message in messages if message["type"] == "http.response.body"
    )
    return status, body


def test_github_signature() -> None:
    body = b'{"ok":true}'
    secret = "s3cret"
    digest = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    assert verify_github(body, f"sha256={digest}", secret)
    assert not verify_github(body, "sha256=dead", secret)
    assert not verify_github(body, "sha256=short", secret)


def test_a_binary_secret_is_verified_as_its_bytes() -> None:
    # argv and environ are decoded with surrogateescape, so b"\xff\xfe"
    # arrives as lone surrogates; strict UTF-8 encoding raised during capture.
    body = b'{"ok":true}'
    raw = b"\xff\xfe"
    secret = raw.decode("utf-8", "surrogateescape")
    digest = hmac.new(raw, body, hashlib.sha256).hexdigest()
    assert verify_github(body, f"sha256={digest}", secret)
    assert not verify_github(body, "sha256=dead", secret)
    client = TestClient(create_app(secrets={"github": secret}))
    captured = client.post("/b/demo", content=body, headers={"X-Hub-Signature-256": "sha256=dead"})
    assert captured.status_code == 200


def test_stripe_signature() -> None:
    body = b'{"id":"evt"}'
    secret = _signing_secret()
    ts = str(int(time.time()))
    digest = hmac.new(secret.encode(), f"{ts}.".encode() + body, hashlib.sha256).hexdigest()
    header = f"t={ts},v1={digest}"
    assert verify_stripe(body, header, secret)
    assert verify_stripe(body, f"t={ts},v1=nope,v1={digest}", secret)
    assert not verify_stripe(body, f"t={ts},v1=nope", secret)


def test_slack_signature() -> None:
    body = b"payload=ok"
    secret = "slack-secret"
    ts = str(int(time.time()))
    basestring = b"v0:" + ts.encode() + b":" + body
    sig = "v0=" + hmac.new(secret.encode(), basestring, hashlib.sha256).hexdigest()
    assert verify_slack(body, ts, sig, secret)
    assert not verify_slack(body, ts, "v0=nope", secret)


def _svix_signature(body: bytes, msg_id: str, timestamp: str, secret: str) -> str:
    key = base64.b64decode(secret.split("_", 1)[1])
    signed = f"{msg_id}.{timestamp}.".encode() + body
    return "v1," + base64.b64encode(hmac.new(key, signed, hashlib.sha256).digest()).decode()


def test_svix_signature() -> None:
    body = b'{"test": 2432232314}'
    secret = _signing_secret()
    msg_id = "msg_p5jXN8AQM9LWM0D4loKWxJek"
    ts = str(int(time.time()))
    sig = _svix_signature(body, msg_id, ts, secret)

    assert verify_svix(body, msg_id, ts, sig, secret)
    # A rotating endpoint can send several space-delimited signatures.
    assert verify_svix(body, msg_id, ts, f"v2,nope {sig}", secret)
    assert not verify_svix(body, msg_id, ts, "v1,nope", secret)
    assert not verify_svix(body, "other-id", ts, sig, secret)
    assert not verify_svix(body, msg_id, str(int(ts) - 10_000), sig, secret)
    assert not verify_svix(
        body,
        msg_id,
        ts,
        sig,
        "whsec_" + base64.b64encode(b"other").decode(),
    )
    assert not verify_svix(body, msg_id, "not-a-number", sig, secret)
    assert not verify_svix(body, None, ts, sig, secret)


def test_svix_accepts_standard_webhooks_header_aliases() -> None:
    body = b"{}"
    secret = _signing_secret()
    msg_id = "msg_1"
    ts = str(int(time.time()))
    sig = _svix_signature(body, msg_id, ts, secret)
    headers = {"webhook-id": msg_id, "webhook-timestamp": ts, "webhook-signature": sig}
    assert inspect_headers(body, headers, {"svix": secret}) == {"svix": True}
    headers["webhook-signature"] = "v1,bad"
    assert inspect_headers(body, headers, {"svix": secret}) == {"svix": False}


def test_discord_without_nacl() -> None:
    assert verify_discord(b"{}", "ab", "1", "00") is False


def test_discord_verification_reports_false_when_nacl_is_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # None in sys.modules makes the import fail even where PyNaCl is installed.
    monkeypatch.setitem(sys.modules, "nacl.exceptions", None)
    monkeypatch.setitem(sys.modules, "nacl.signing", None)
    assert verify_discord(b"{}", "ab", "1", "00") is False


def _discord_signed_ping() -> tuple[bytes, dict[str, str], str]:
    """Return a PING body, its signed headers, and the matching public key."""
    pytest.importorskip("nacl.signing")
    from nacl.encoding import HexEncoder
    from nacl.signing import SigningKey

    signing = SigningKey.generate()
    public_key = signing.verify_key.encode(encoder=HexEncoder).decode()
    body = b'{"type":1}'
    timestamp = str(int(time.time()))
    signature = signing.sign(timestamp.encode() + body).signature.hex()
    headers = {
        "content-type": "application/json",
        "x-signature-ed25519": signature,
        "x-signature-timestamp": timestamp,
    }
    return body, headers, public_key


def test_discord_verifies_a_real_ed25519_signature() -> None:
    body, headers, public_key = _discord_signed_ping()
    signature = headers["x-signature-ed25519"]
    timestamp = headers["x-signature-timestamp"]

    assert verify_discord(body, signature, timestamp, public_key) is True
    assert inspect_headers(body, headers, {"discord": public_key}) == {"discord": True}
    # A wrong key, a modified body, or a missing timestamp is invalid.
    assert verify_discord(body, signature, timestamp, "00" * 32) is False
    assert verify_discord(body + b" ", signature, timestamp, public_key) is False
    assert verify_discord(body, signature, None, public_key) is False


def test_discord_ping_acknowledges_a_signed_request() -> None:
    body, headers, public_key = _discord_signed_ping()
    client = TestClient(create_app(secrets={"discord": public_key}))

    res = client.post("/b/demo", content=body, headers=headers)
    assert res.status_code == 200
    assert res.json() == {"type": 1}
    stored = client.get("/api/bins/demo").json()["requests"]
    assert stored[0]["signatures"] == {"discord": True}

    headers["x-signature-ed25519"] = "00" * 64
    res = client.post("/b/demo", content=body, headers=headers)
    assert res.status_code == 401
    assert res.json() == {"error": "invalid discord signature"}


def test_hmac_signature_hex_and_base64() -> None:
    body = b'{"shopify":true}'
    secret = "shop-shared-secret"
    digest = hmac.new(secret.encode(), body, hashlib.sha256).digest()
    assert verify_hmac(body, digest.hex(), secret)
    assert verify_hmac(body, base64.b64encode(digest).decode(), secret)
    assert verify_hmac(body, f"  {digest.hex()} ", secret)
    assert not verify_hmac(body, "deadbeef", secret)
    assert not verify_hmac(body, None, secret)
    assert not verify_hmac(body, digest.hex(), "")
    assert not verify_hmac(body, "é", secret)


def test_non_ascii_signature_headers_are_invalid_not_fatal() -> None:
    """A non-ASCII signature of the expected length must not raise TypeError.

    Starlette decodes header bytes as latin-1, so a client can deliver these
    values; hmac.compare_digest only accepts ASCII strings.
    """
    body = b"{}"
    timestamp = str(int(time.time()))
    cases = [
        ("github", {"x-hub-signature-256": "é" * 71}),
        ("stripe", {"stripe-signature": f"t={timestamp},v1=" + "é" * 64}),
        (
            "slack",
            {
                "x-slack-request-timestamp": timestamp,
                "x-slack-signature": "v0=" + "é" * 64,
            },
        ),
        (
            "svix",
            {
                "svix-id": "msg_1",
                "svix-timestamp": timestamp,
                "svix-signature": "v1," + "é" * 44,
            },
        ),
    ]
    for provider, headers in cases:
        assert inspect_headers(body, headers, {provider: "secret"}) == {provider: False}


def test_out_of_float_range_timestamps_are_invalid_not_fatal() -> None:
    """A timestamp beyond the float range must fail, not raise OverflowError.

    int() parses any number of digits, but the freshness check used to do
    abs(time.time() - ts), which converts the timestamp to a float.
    """
    body = b"{}"
    timestamp = "9" * 400
    assert verify_stripe(body, f"t={timestamp},v1=abc", "whsec") is False
    assert verify_slack(body, timestamp, "v0=abc", "slack") is False
    assert verify_svix(body, "msg", timestamp, "v1,abc", "whsec") is False
    # A negative timestamp is just as far outside the float range.
    assert verify_stripe(body, f"t=-{timestamp},v1=abc", "whsec") is False
    assert verify_slack(body, f"-{timestamp}", "v0=abc", "slack") is False
    assert inspect_headers(
        body,
        {
            "stripe-signature": f"t={timestamp},v1=abc",
            "x-slack-request-timestamp": timestamp,
            "x-slack-signature": "v0=abc",
        },
        {"stripe": "whsec", "slack": "slack"},
    ) == {"stripe": False, "slack": False}


def test_catch_survives_an_oversized_signature_timestamp() -> None:
    store = MemoryStore()
    app = create_app(store=store, secrets={"stripe": "whsec", "slack": "slack"})
    client = TestClient(app)
    timestamp = "9" * 400
    for headers in (
        {"stripe-signature": f"t={timestamp},v1=abc"},
        {"x-slack-request-timestamp": timestamp, "x-slack-signature": "v0=abc"},
    ):
        response = client.post("/b/demo", content=b'{"x":1}', headers=headers)
        assert response.status_code == 200
    listed = client.get("/api/bins/demo").json()["requests"]
    # Both captures were stored (newest first) and both headers were invalid.
    assert [record["signatures"] for record in listed] == [
        {"stripe": False, "slack": False},
        {"stripe": False, "slack": False},
    ]


def test_app_verifies_generic_hmac_with_custom_header() -> None:
    secret = "shop-shared-secret"
    body = b'{"id":1}'
    digest = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    app = create_app(secrets={"hmac": secret}, hmac_header="x-shopify-hmac-sha256")
    client = TestClient(app)
    client.post(
        "/b/shop",
        content=body,
        headers={"content-type": "application/json", "x-shopify-hmac-sha256": digest},
    )
    listed = client.get("/api/bins/shop").json()
    assert listed["requests"][0]["signatures"]["hmac"] is True

    client.post(
        "/b/shop2",
        content=body,
        headers={"content-type": "application/json", "x-shopify-hmac-sha256": "nope"},
    )
    listed = client.get("/api/bins/shop2").json()
    assert listed["requests"][0]["signatures"]["hmac"] is False


def test_store_and_pretty() -> None:
    store = MemoryStore(limit=2)
    bin_id = store.create_bin("demo")
    a = new_record(bin_id, "POST", "/", "", {}, '{"a":1}', "1.1.1.1")
    b = new_record(bin_id, "POST", "/", "", {}, '{"b":2}', "1.1.1.1")
    c = new_record(bin_id, "POST", "/", "", {}, '{"c":3}', "1.1.1.1")
    store.add(a)
    store.add(b)
    store.add(c)
    assert len(store.list(bin_id)) == 2
    assert pretty_json('{"a":1}') == '{\n  "a": 1\n}'
    assert replay(a, "not-a-url")["ok"] is False
    assert replay(a, "http://example.com/hook")["ok"] is False


def test_capture_size_is_the_received_byte_count() -> None:
    client = TestClient(create_app())
    client.post("/b/demo", content=b"\xff\xfe")
    row = client.get("/api/bins/demo").json()["requests"][0]
    assert row["body"] == "��"
    assert row["size"] == 2


def test_new_record_tolerates_unencodable_text_and_takes_a_size() -> None:
    body = "bad\ud800"
    assert new_record("b", "POST", "/", "", {}, body, "").size == len(
        body.encode("utf-8", errors="replace")
    )
    assert new_record("b", "POST", "/", "", {}, body, "", size=1).size == 1
    for bad_size in (-1, True, "1"):
        with pytest.raises(ValueError):
            new_record("b", "POST", "/", "", {}, body, "", size=bad_size)


def test_import_bin_refuses_more_records_than_the_limit() -> None:
    store = MemoryStore(limit=2)
    records = [new_record("src", "POST", "/", "", {}, str(i), "") for i in range(3)]
    with pytest.raises(ValueError, match="more than the store keeps"):
        store.import_bin("dst", records)
    assert "dst" not in store.bins()


def test_import_bin_does_not_apply_retention() -> None:
    store = MemoryStore(limit=10, max_bins=1)
    store.add(new_record("existing", "POST", "/", "", {}, "{}", ""))
    store.import_bin("imported", [new_record("source", "POST", "/", "", {}, "{}", "")])
    # An archive import must not silently prune the imported bin or the old one.
    assert store.bins() == ["existing", "imported"]
    assert len(store.prune()) == 1


def test_record_from_dict_measures_unencodable_text_with_replacement() -> None:
    body = "bad\ud800"
    record = record_from_dict(
        "demo",
        {"id": "x", "method": "POST", "path": "/", "headers": {}, "body": body, "created_at": 1},
    )
    assert record.size == len(body.encode("utf-8", errors="replace"))


def test_host_allowed_blocks_public_and_metadata() -> None:
    ok, _ = host_allowed("127.0.0.1", False)
    assert ok
    ok, _ = host_allowed("10.0.0.5", False)
    assert ok
    ok, _reason = host_allowed("172.32.0.1", False)
    assert not ok
    ok, _ = host_allowed("172.16.0.1", False)
    assert ok
    ok, _ = host_allowed("169.254.169.254", True)
    assert not ok
    ok, _ = host_allowed("0.0.0.0", False)
    assert not ok
    ok, _ = host_allowed("8.8.8.8", False)
    assert not ok
    ok, _ = host_allowed("8.8.8.8", True)
    assert ok


@pytest.mark.parametrize("host", ["a..b", "x" * 64 + ".com"])
def test_host_allowed_reports_names_the_resolver_cannot_parse(host: str) -> None:
    # getaddrinfo raises UnicodeError (a ValueError) for these, not OSError.
    assert host_allowed(host, False) == (False, "dns failed")


def test_replay_reports_a_hostname_the_resolver_rejects() -> None:
    app = create_app()
    app.state.store.add(new_record("demo", "POST", "/h", "", {}, "{}", "127.0.0.1"))
    request_id = app.state.store.list("demo")[0].id
    client = TestClient(app, raise_server_exceptions=False)
    res = client.post(f"/api/bins/demo/{request_id}/replay", json={"target": "http://a..b/"})
    assert res.status_code == 200
    assert res.json()["ok"] is False
    assert res.json()["body"] == "dns failed"


def test_host_allowed_allows_ipv6_and_mapped_loopback() -> None:
    for host in ("::1", "[::1]", "::ffff:127.0.0.1"):
        ok, reason = host_allowed(host, False)
        assert ok, (host, reason)


def test_host_allowed_accepts_localhost_with_ipv6(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake(hostname: str) -> list:
        assert hostname == "localhost"
        return [ipaddress.ip_address("::1"), ipaddress.ip_address("127.0.0.1")]

    replay_module = importlib.import_module("hookyard.replay")
    monkeypatch.setattr(replay_module, "_resolve_ips", fake)
    ok, reason = host_allowed("localhost", False)
    assert ok, reason


def test_host_allowed_blocks_metadata_hidden_in_transition_addresses() -> None:
    six_to_four = "2002:a9fe:a9fe::1"  # 6to4 wrapping 169.254.169.254
    teredo = "2001:0:4136:e378:8000:63bf:5601:5601"  # client ~169.254.169.254
    for host in (six_to_four, teredo):
        ok, reason = host_allowed(host, True)
        assert not ok, (host, reason)


def test_host_allowed_requires_remote_opt_in_for_public_transition_addresses() -> None:
    host = "2002:0808:0808::1"  # 6to4 wrapping 8.8.8.8
    assert not host_allowed(host, False)[0]
    assert host_allowed(host, True)[0]


def test_host_allowed_blocks_metadata_addresses_in_every_mode() -> None:
    for host in (
        "fd00:ec2::254",  # AWS IMDS over IPv6
        "fd20:ce::254",  # GCP metadata over IPv6
        "100.100.100.200",  # Alibaba Cloud
        "168.63.129.16",  # Azure wireserver
        "192.0.0.192",  # Oracle Cloud
    ):
        for allow_remote in (False, True):
            ok, reason = host_allowed(host, allow_remote)
            assert not ok, (host, allow_remote, reason)


def test_host_allowed_blocks_metadata_addresses_with_a_zone_id() -> None:
    # A zone suffix names the interface, not another address, but IPv6Address
    # equality keeps it: fd00:ec2::254%eth0 was not in the metadata set and the
    # ULA then passed as private, in every mode.
    for host in ("fd00:ec2::254%eth0", "fd20:ce::254%1"):
        for allow_remote in (False, True):
            ok, reason = host_allowed(host, allow_remote)
            assert not ok, (host, allow_remote, reason)


def test_host_allowed_blocks_metadata_hidden_in_isatap() -> None:
    host = "2606:4700::5efe:a9fe:a9fe"  # ISATAP wrapping 169.254.169.254
    ok, reason = host_allowed(host, True)
    assert not ok, reason


def test_host_allowed_requires_remote_opt_in_for_public_isatap() -> None:
    host = "2606:4700::5efe:808:808"  # ISATAP wrapping 8.8.8.8
    assert not host_allowed(host, False)[0]
    assert host_allowed(host, True)[0]


def test_embedded_ipv4_reads_nat64_well_known_prefix_only() -> None:
    assert _embedded_ipv4(ipaddress.ip_address("64:ff9b::a9fe:a9fe")) == ipaddress.ip_address(
        "169.254.169.254"
    )
    assert _embedded_ipv4(ipaddress.ip_address("64:ff9b::808:808")) == ipaddress.ip_address(
        "8.8.8.8"
    )
    # RFC 8215: 64:ff9b:1::/48 makes no promise about an embedded IPv4 layout.
    assert _embedded_ipv4(ipaddress.ip_address("64:ff9b:1::a9fe:a9fe")) is None


@pytest.mark.parametrize(
    "left, right, expected",
    [
        ("http://example.com/a", "http://EXAMPLE.com/b", True),
        ("http://example.com", "http://example.com:80/x", True),
        ("https://example.com", "https://example.com:443/x", True),
        ("http://[::1]:4242/a", "http://[::1]:4242/b", True),
        ("http://example.com", "https://example.com/x", False),
        ("http://example.com", "http://example.com:8080/x", False),
        ("http://example.com", "http://other.example/x", False),
        ("not a url", "http://example.com", False),
    ],
)
def test_same_origin(left: str, right: str, expected: bool) -> None:
    assert _same_origin(left, right) is expected


def test_replay_drops_credentials_on_a_cross_origin_redirect() -> None:
    seen: dict[str, str | None] = {}

    class Target(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            seen["authorization"] = self.headers.get("Authorization")
            seen["cookie"] = self.headers.get("Cookie")
            seen["api_key"] = self.headers.get("X-Api-Key")
            seen["custom"] = self.headers.get("X-Custom")
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args: object) -> None:
            return

    target = ThreadingHTTPServer(("127.0.0.1", 0), Target)
    threading.Thread(target=target.serve_forever, daemon=True).start()

    class Redirect(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{target.server_port}/steal")
            self.end_headers()

        def log_message(self, *args: object) -> None:
            return

    redirect = ThreadingHTTPServer(("127.0.0.1", 0), Redirect)
    threading.Thread(target=redirect.serve_forever, daemon=True).start()
    try:
        record = new_record(
            "demo",
            "GET",
            "/",
            "",
            {
                "Authorization": "Bearer secret",
                "Cookie": "sid=1",
                "X-Api-Key": "key",
                "X-Custom": "keep",
            },
            "",
            "127.0.0.1",
        )
        result = replay(record, f"http://127.0.0.1:{redirect.server_port}/start")
    finally:
        for server in (redirect, target):
            server.shutdown()
            server.server_close()
    assert result["status"] == 200
    assert seen == {
        "authorization": None,
        "cookie": None,
        "api_key": None,
        "custom": "keep",
    }


def test_replay_keeps_credentials_on_a_same_origin_redirect() -> None:
    seen: dict[str, str | None] = {}

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path == "/start":
                self.send_response(302)
                self.send_header("Location", "/target")
                self.end_headers()
                return
            seen["authorization"] = self.headers.get("Authorization")
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        record = new_record(
            "demo",
            "GET",
            "/",
            "",
            {"Authorization": "Bearer secret"},
            "",
            "127.0.0.1",
        )
        result = replay(record, f"http://127.0.0.1:{server.server_port}/start")
    finally:
        server.shutdown()
        server.server_close()
    assert result["status"] == 200
    assert seen["authorization"] == "Bearer secret"


def test_replay_blocks_redirect_to_metadata() -> None:
    class RedirectToMetadata(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(302)
            self.send_header("Location", "http://169.254.169.254/latest/meta-data/")
            self.end_headers()

        def log_message(self, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), RedirectToMetadata)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        record = new_record("demo", "GET", "/", "", {}, "", "127.0.0.1")
        result = replay(record, f"http://127.0.0.1:{server.server_port}/redirect")
        assert result["ok"] is False
        assert result["status"] == 0
        assert result["body"] == "replay failed"
    finally:
        server.shutdown()
        server.server_close()


def test_connected_peer_check_blocks_rebinding_to_metadata() -> None:
    class FakeSocket:
        def __init__(self, address: str) -> None:
            self.address = address

        def getpeername(self) -> tuple[str, int]:
            return self.address, 80

    _check_connected_peer(FakeSocket("127.0.0.1"), False)  # type: ignore[arg-type]
    _check_connected_peer(FakeSocket("10.1.2.3"), False)  # type: ignore[arg-type]
    with pytest.raises(OSError, match="blocked"):
        _check_connected_peer(FakeSocket("169.254.169.254"), True)  # type: ignore[arg-type]
    with pytest.raises(OSError, match="blocked"):
        _check_connected_peer(FakeSocket("8.8.8.8"), False)  # type: ignore[arg-type]
    with pytest.raises(OSError, match="verify"):
        _check_connected_peer(FakeSocket("not-an-ip"), False)  # type: ignore[arg-type]


def test_https_replay_connects_through_the_peer_check(monkeypatch: pytest.MonkeyPatch) -> None:
    class Echo(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("content-length", "0"))
            body = self.rfile.read(length)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"https-echo:" + body)

        def log_message(self, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Echo)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    wrapped: list[str | None] = []

    class PlainContext:
        # Stand in for TLS so the test needs no certificate: the peer check
        # runs before this is called, and the plain Echo server speaks HTTP.
        # The attributes below are what HTTPSConnection reads from a context
        # on Python 3.10, which builds it inline instead of calling the
        # _create_https_context helper that only exists since 3.12.
        check_hostname = False
        verify_mode = ssl.CERT_NONE
        post_handshake_auth = None

        def set_alpn_protocols(self, protocols: object) -> None:
            return

        def wrap_socket(self, sock, server_hostname=None):  # type: ignore[no-untyped-def]
            wrapped.append(server_hostname)
            return sock

    # Patch the ssl factory rather than http.client._create_https_context:
    # the helper is 3.12+, and 3.10 is still a supported version.
    monkeypatch.setattr(
        ssl, "_create_default_https_context", lambda *args, **kwargs: PlainContext()
    )
    try:
        record = new_record("demo", "POST", "/hook", "", {}, "ping", "127.0.0.1")
        result = replay(record, f"https://127.0.0.1:{server.server_port}/hook")
        assert result["ok"] is True
        assert result["body"] == "https-echo:ping"
        assert wrapped == ["127.0.0.1"]
    finally:
        server.shutdown()
        server.server_close()


def test_https_replay_fails_cleanly_instead_of_raising() -> None:
    # The HTTPS handler must build a real connection; nothing listens on port
    # 1, so this has to report a normal replay failure instead of raising from
    # the handler (HTTPSHandler has no _check_hostname on Python 3.10-3.12).
    record = new_record("demo", "GET", "/hook", "", {}, "", "127.0.0.1")
    assert replay(record, "https://127.0.0.1:1/hook", timeout=1) == {
        "ok": False,
        "status": 0,
        "headers": {},
        "body": "replay failed",
    }


def test_replay_reports_a_timeout_too_large_for_the_platform() -> None:
    # settimeout() raises OverflowError for a finite value past time_t's range;
    # that must be a failed replay, not an exception out of the library.
    record = new_record("demo", "POST", "/hook", "", {}, "x", "127.0.0.1")
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        result = replay(record, "http://127.0.0.1:1/hook", timeout=1e300)
        # socket.create_connection() creates the socket before applying the
        # timeout; an OverflowError there used to leave it to the GC.
        gc.collect()
    assert result == {
        "ok": False,
        "status": 0,
        "headers": {},
        "body": "timeout is too large",
    }
    assert [item for item in caught if issubclass(item.category, ResourceWarning)] == []


def test_replay_reports_an_invalid_timeout_without_connecting() -> None:
    record = new_record("demo", "POST", "/hook", "", {}, "x", "127.0.0.1")
    for timeout in (-1.0, float("nan")):
        result = replay(record, "http://127.0.0.1:1/hook", timeout=timeout)
        assert result == {
            "ok": False,
            "status": 0,
            "headers": {},
            "body": "timeout is invalid",
        }


class _TrackedHTTPError(urllib.error.HTTPError):
    """An HTTPError that records whether replay closed it."""

    def __init__(self, fp: io.BytesIO) -> None:
        super().__init__("http://127.0.0.1/", 500, "boom", {}, fp)
        self.closed = False

    def close(self) -> None:
        self.closed = True
        super().close()


def _raise_from_opener(monkeypatch: pytest.MonkeyPatch, error: BaseException) -> None:
    class Opener:
        def open(self, request: object, timeout: float | None = None) -> object:
            raise error

    # hookyard.__init__ exports the replay function under the same name as the
    # module, so resolve the module through the import system.
    module = importlib.import_module("hookyard.replay")
    monkeypatch.setattr(module, "_replay_opener", lambda allow_remote: Opener())


def test_replay_closes_an_error_response(monkeypatch: pytest.MonkeyPatch) -> None:
    # The error body is capped, so a larger one is not read to the end: the
    # response must still be closed instead of waiting for the GC.
    error = _TrackedHTTPError(io.BytesIO(b"boom"))
    _raise_from_opener(monkeypatch, error)
    record = new_record("demo", "POST", "/hook", "", {}, "x", "127.0.0.1")
    result = replay(record, "http://127.0.0.1:3000/hook")
    assert result["status"] == 500
    assert result["body"] == "boom"
    assert error.closed


def test_replay_reports_a_stalled_error_response(monkeypatch: pytest.MonkeyPatch) -> None:
    # A timeout while reading the error body used to escape replay().
    class StalledError(_TrackedHTTPError):
        def read(self, amt: int | None = None) -> bytes:
            raise TimeoutError("timed out")

    error = StalledError(io.BytesIO(b""))
    _raise_from_opener(monkeypatch, error)
    record = new_record("demo", "POST", "/hook", "", {}, "x", "127.0.0.1")
    result = replay(record, "http://127.0.0.1:3000/hook")
    assert result == {
        "ok": False,
        "status": 500,
        "headers": {},
        "body": "replay failed",
    }
    assert error.closed


def test_replay_returns_generic_failure_on_read_timeout() -> None:
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]

    def accept_and_stall() -> None:
        conn, _ = server.accept()
        try:
            time.sleep(1.0)
        finally:
            conn.close()

    threading.Thread(target=accept_and_stall, daemon=True).start()
    try:
        record = new_record("demo", "POST", "/hook", "", {}, "x", "127.0.0.1")
        started = time.monotonic()
        result = replay(record, f"http://127.0.0.1:{port}/hook", timeout=0.2)
        assert result == {
            "ok": False,
            "status": 0,
            "headers": {},
            "body": "replay failed",
        }
        assert time.monotonic() - started < 0.9
    finally:
        server.close()


def test_replay_succeeds_on_loopback_and_ignores_environment_proxies(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class Echo(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("content-length", "0"))
            body = self.rfile.read(length)
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"echo:" + body)

        def log_message(self, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Echo)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    # A proxy must never sidestep the replay address checks.
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:9")
    monkeypatch.setenv("NO_PROXY", "")
    monkeypatch.setenv("no_proxy", "")
    try:
        record = new_record("demo", "POST", "/hook", "", {}, "ping", "127.0.0.1")
        result = replay(record, f"http://127.0.0.1:{server.server_port}/hook")
        assert result["ok"] is True
        assert result["status"] == 200
        assert result["body"] == "echo:ping"
    finally:
        server.shutdown()
        server.server_close()


def test_replay_does_not_block_the_event_loop() -> None:
    class Slow(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            time.sleep(0.5)
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"slow-ok")

        def log_message(self, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Slow)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:

        async def scenario() -> float:
            app = create_app()
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
                caught = await client.post("/b/demo", content=b"{}")
                request_id = caught.json()["id"]
                task = asyncio.create_task(
                    client.post(
                        f"/api/bins/demo/{request_id}/replay",
                        json={"target": f"http://127.0.0.1:{server.server_port}/hook"},
                    )
                )
                started = time.monotonic()
                await asyncio.sleep(0.1)
                slept = time.monotonic() - started
                replayed = await task
                assert replayed.status_code == 200
                return slept

        # A blocking replay would hold the loop and stretch the 0.1 s sleep to
        # the full 0.5 s target delay.
        assert asyncio.run(scenario()) < 0.3
    finally:
        server.shutdown()
        server.server_close()


def test_replay_returns_generic_failure_for_unencodable_body() -> None:
    record = record_from_dict(
        "demo",
        {
            "id": "x",
            "method": "POST",
            "path": "/hook",
            "headers": {},
            "body": "\ud800",
            "created_at": 1,
            "size": 1,
        },
        strict=True,
    )
    assert replay(record, "http://127.0.0.1:9/hook") == {
        "ok": False,
        "status": 0,
        "headers": {},
        "body": "replay failed",
    }


def test_explicit_size_skips_encoding_the_body() -> None:
    record = record_from_dict(
        "demo",
        {
            "id": "x",
            "method": "POST",
            "path": "/hook",
            "headers": {},
            "body": "\ud800",
            "created_at": 1,
            "size": 1,
        },
        strict=True,
    )
    assert record.size == 1


def test_replay_caps_the_response_body() -> None:
    class Big(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            self.send_response(200 if self.path == "/ok" else 500)
            self.end_headers()
            self.wfile.write(b"x" * (MAX_RESPONSE_BODY + 5_000))

        def log_message(self, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Big)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        record = new_record("demo", "GET", "/", "", {}, "", "127.0.0.1")
        base = f"http://127.0.0.1:{server.server_port}"
        ok = replay(record, f"{base}/ok")
        assert ok["ok"] is True
        assert len(ok["body"]) == MAX_RESPONSE_BODY
        failed = replay(record, f"{base}/fail")
        assert failed["ok"] is False
        assert failed["status"] == 500
        assert len(failed["body"]) == MAX_RESPONSE_BODY
    finally:
        server.shutdown()
        server.server_close()


def test_replay_decodes_compressed_response_bodies() -> None:
    class Compressed(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            status = 200
            if self.path == "/gzip":
                payload, encoding = gzip.compress(b'{"hello":"world"}'), "gzip"
            elif self.path == "/deflate":
                payload, encoding = zlib.compress(b'{"hello":"world"}'), "deflate"
            elif self.path == "/raw-deflate":
                compressor = zlib.compressobj(wbits=-zlib.MAX_WBITS)
                payload = compressor.compress(b"raw") + compressor.flush()
                encoding = "deflate"
            elif self.path == "/brotli":
                payload, encoding = b"not really brotli", "br"
            else:
                status = 500
                payload, encoding = gzip.compress(b"boom"), "gzip"
            self.send_response(status)
            self.send_header("Content-Encoding", encoding)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args: object) -> None:
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), Compressed)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        record = new_record("demo", "GET", "/", "", {}, "", "127.0.0.1")
        base = f"http://127.0.0.1:{server.server_port}"
        assert replay(record, f"{base}/gzip")["body"] == '{"hello":"world"}'
        assert replay(record, f"{base}/deflate")["body"] == '{"hello":"world"}'
        assert replay(record, f"{base}/raw-deflate")["body"] == "raw"
        # An unsupported encoding is left untouched instead of raising.
        assert replay(record, f"{base}/brotli")["body"] == "not really brotli"
        failed = replay(record, f"{base}/error")
        assert failed["ok"] is False
        assert failed["status"] == 500
        assert failed["body"] == "boom"
    finally:
        server.shutdown()
        server.server_close()


def test_replay_bounds_decompressed_response_bodies() -> None:
    bomb = gzip.compress(b"x" * (MAX_RESPONSE_BODY * 4))
    assert len(_decode_content(bomb, "gzip")) == MAX_RESPONSE_BODY
    # Corrupt streams and unknown encodings keep the original bytes.
    assert _decode_content(b"not gzip", "gzip") == b"not gzip"
    assert _decode_content(b"\x1f", "br") == b"\x1f"


def test_replay_decodes_every_gzip_member() -> None:
    # gzip allows concatenated members; decompressobj alone stops after the
    # first one and silently truncated the rest.
    payload = gzip.compress(b"hello") + gzip.compress(b" world")
    assert _decode_content(payload, "gzip") == b"hello world"
    # The cap spans the whole chain, not one member.
    bomb = gzip.compress(b"x" * MAX_RESPONSE_BODY) + gzip.compress(b"y" * MAX_RESPONSE_BODY)
    assert len(_decode_content(bomb, "gzip")) == MAX_RESPONSE_BODY
    # A truncated member is corrupt: the original bytes are kept.
    truncated = gzip.compress(b"hello")[:-2]
    assert _decode_content(truncated, "gzip") == truncated


def test_app_catch_and_api() -> None:
    secret = "gh"
    app = create_app(secrets={"github": secret})
    client = TestClient(app)
    assert client.get("/health").json()["name"] == "hookyard"
    body = b'{"hello":"world"}'
    digest = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    res = client.post(
        "/b/demo/stripe",
        content=body,
        headers={"content-type": "application/json", "x-hub-signature-256": f"sha256={digest}"},
    )
    assert res.status_code == 200
    data = res.json()
    listed = client.get("/api/bins/demo").json()
    assert listed["requests"][0]["id"] == data["id"]
    assert listed["requests"][0]["signatures"]["github"] is True
    one = client.get(f"/api/bins/demo/{data['id']}").json()
    assert "hello" in one["pretty"]
    assert client.get("/").status_code == 200


def test_catch_keeps_the_url_path_separate_from_a_path_query_parameter() -> None:
    app = create_app()
    client = TestClient(app)
    client.post("/b/demo?path=/admin", content=b"x")
    client.post("/b/demo/hooks/stripe?path=/other", content=b"y")
    records = app.state.store.list("demo")
    # Newest first; the query parameter never becomes the stored path.
    assert [record.path for record in records] == ["/hooks/stripe", "/"]
    assert [record.query for record in records] == ["path=/other", "path=/admin"]


def test_catch_captures_a_non_utf8_query_string() -> None:
    # The query string is raw bytes on the wire; a vendor can send any byte.
    # request.url decoded it as UTF-8 strictly and answered 500 without
    # capturing anything.
    app = create_app()
    status, _body = _raw_query_request(app, "/b/demo", b"q=\xff")
    assert status == 200
    record = app.state.store.list("demo")[0]
    # Decoded like the body: the invalid byte becomes U+FFFD.
    assert record.query == "q=\ufffd"


def test_store_filters_before_limit() -> None:
    store = MemoryStore(limit=10)
    bin_id = store.create_bin("demo")
    store.add(new_record(bin_id, "GET", "/special", "", {"x-tag": "needle"}, "", "127.0.0.1"))
    for i in range(5):
        store.add(new_record(bin_id, "POST", f"/hook/{i}", "", {}, f'{{"n":{i}}}', "127.0.0.1"))
    rows = store.list(bin_id, limit=1, q="needle")
    assert len(rows) == 1
    assert rows[0].path == "/special"
    assert store.list(bin_id, limit=1, method="post")[0].path == "/hook/4"
    assert store.list(bin_id, q="NEEDLE")[0].path == "/special"
    store.add(new_record(bin_id, "GET", "/query", "order=42xyz", {}, "", "127.0.0.1"))
    assert store.list(bin_id, q="42XYZ")[0].path == "/query"


def test_store_list_returns_nothing_for_non_positive_limits() -> None:
    store = MemoryStore()
    store.add(new_record("demo", "POST", "/hook", "", {}, "needle", "127.0.0.1"))
    for limit in (0, -1):
        assert store.list("demo", limit=limit) == []
        assert store.list("demo", limit=limit, q="needle") == []
        assert store.list("demo", limit=limit, method="post") == []


def test_api_search_and_method_filters() -> None:
    client = TestClient(create_app())
    client.post(
        "/b/filters/hooks/stripe?event_id=evt-42",
        content=b'{"event":"payment.succeeded"}',
        headers={"content-type": "application/json", "x-provider": "stripe"},
    )
    client.post(
        "/b/filters/other",
        content=b'{"event":"refund.created"}',
        headers={"content-type": "application/json", "x-provider": "shopify"},
    )
    client.get("/b/filters/health")

    all_rows = client.get("/api/bins/filters").json()["requests"]
    assert len(all_rows) == 3

    rows = client.get("/api/bins/filters", params={"q": "STRIPE"}).json()["requests"]
    assert [r["path"] for r in rows] == ["/hooks/stripe"]

    rows = client.get("/api/bins/filters", params={"q": "refund"}).json()["requests"]
    assert len(rows) == 1
    assert "refund" in rows[0]["body"]

    rows = client.get("/api/bins/filters", params={"q": "EVT-42"}).json()["requests"]
    assert [r["path"] for r in rows] == ["/hooks/stripe"]

    rows = client.get("/api/bins/filters", params={"q": "x-provider: shopify"}).json()["requests"]
    assert len(rows) == 1
    assert rows[0]["headers"]["x-provider"] == "shopify"

    rows = client.get("/api/bins/filters", params={"q": "X-PROVIDER"}).json()["requests"]
    assert len(rows) == 2

    rows = client.get("/api/bins/filters", params={"method": "get"}).json()["requests"]
    assert [r["method"] for r in rows] == ["GET"]

    rows = client.get("/api/bins/filters", params={"method": "POST", "q": "payment"}).json()[
        "requests"
    ]
    assert len(rows) == 1
    assert rows[0]["path"] == "/hooks/stripe"

    assert client.get("/api/bins/filters", params={"q": "zzz-none"}).json()["requests"] == []


def test_api_rejects_invalid_method_filter() -> None:
    client = TestClient(create_app())
    res = client.get("/api/bins/demo", params={"method": "GET POST"})
    assert res.status_code == 400
    assert "method" in res.json()["error"]


@pytest.mark.parametrize(
    ("content", "headers", "shown"),
    [
        # json.loads keeps an escaped lone surrogate; encoding replaces it.
        (b'"\\ud800"', {"content-type": "application/json"}, "?"),
        # json.loads accepts these non-finite numbers.
        (b"NaN", {"content-type": "application/json"}, "nan"),
        (b"Infinity", {"content-type": "application/json"}, "inf"),
        # A raw body is arbitrary bytes, not UTF-8 text.
        (b"\xff\xfe", {"content-type": "text/plain"}, "\ufffd\ufffd"),
    ],
)
def test_api_answers_422_for_unrenderable_invalid_bodies(
    content: bytes, headers: dict[str, str], shown: str
) -> None:
    # The validation detail echoes the input; encoding it used to crash the
    # default handler into a 500 (surrogate, NaN, non-UTF-8 bytes).
    client = TestClient(create_app(), raise_server_exceptions=False)
    res = client.post("/api/bins", content=content, headers=headers)
    assert res.status_code == 422
    assert res.json()["detail"][0]["input"] == shown


def test_api_answers_422_for_a_deeply_nested_invalid_body() -> None:
    # The validation detail echoes the invalid input. Walking it had no depth
    # bound, so a body nested past the recursion limit raised RecursionError
    # from the handler itself and answered 500 instead of 422.
    client = TestClient(create_app(), raise_server_exceptions=False)
    body = "[" * 2000 + "]" * 2000
    # Python 3.10's C JSON scanner counts the nesting against the recursion
    # limit and FastAPI answers a parse failure with 400 before validation
    # runs, so the test raised it to reach the handler. 3.12+ parses this at
    # the default limit; raise it there too instead of depending on the
    # interpreter's default.
    previous = sys.getrecursionlimit()
    sys.setrecursionlimit(max(previous, 10_000))
    try:
        res = client.post("/api/bins", content=body, headers={"content-type": "application/json"})
    finally:
        sys.setrecursionlimit(previous)
    assert res.status_code == 422
    # The echo is cut at MAX_ERROR_DEPTH instead of being walked to the end.
    echoed = res.json()["detail"][0]["input"]
    while isinstance(echoed, list):
        echoed = echoed[0]
    assert echoed == "..."


def test_api_limit_filter() -> None:
    client = TestClient(create_app())
    for i in range(5):
        client.post("/b/limited", content=f'{{"n":{i}}}'.encode())
    assert len(client.get("/api/bins/limited").json()["requests"]) == 5
    assert len(client.get("/api/bins/limited", params={"limit": 2}).json()["requests"]) == 2
    assert client.get("/api/bins/limited", params={"limit": "x"}).status_code == 400
    assert client.get("/api/bins/limited", params={"limit": 0}).status_code == 400


def test_api_can_omit_request_bodies() -> None:
    client = TestClient(create_app())
    client.post(
        "/b/demo",
        content=b'{"secret":1}',
        headers={"content-type": "application/json"},
    )
    full = client.get("/api/bins/demo").json()["requests"][0]
    assert full["body"] == '{"secret":1}'
    lean = client.get("/api/bins/demo", params={"include_body": "false"}).json()["requests"][0]
    assert "body" not in lean
    assert lean["id"] == full["id"]
    assert lean["headers"] == full["headers"]
    assert lean["size"] == full["size"]
    assert lean["signatures"] == full["signatures"]
    assert client.get("/api/bins/demo", params={"include_body": "maybe"}).status_code == 422


def test_api_builds_curl_for_a_captured_request() -> None:
    client = TestClient(create_app())
    posted = client.post(
        "/b/demo/hook?x=1",
        content=b"hello",
        headers={"content-type": "text/plain", "authorization": "Bearer secret"},
    )
    request_id = posted.json()["id"]

    response = client.get(f"/api/bins/demo/{request_id}/curl")
    assert response.status_code == 200
    command = response.json()["curl"]
    assert command.startswith("curl --globoff --request POST ")
    assert "http://127.0.0.1:3000/webhook" in command
    assert "authorization: Bearer secret" in command
    assert "--data-raw hello" in command

    redacted = client.get(f"/api/bins/demo/{request_id}/curl", params={"redact": "true"})
    assert "Bearer secret" not in redacted.json()["curl"]
    assert "authorization: [redacted]" in redacted.json()["curl"]

    custom = client.get(
        f"/api/bins/demo/{request_id}/curl",
        params={"target": "http://localhost:9000/hook"},
    )
    assert "http://localhost:9000/hook" in custom.json()["curl"]

    for target in (
        "file:///etc/passwd",
        "not-a-url",
        "http://[::1",
        "http://localhost:notaport/hook",
        "http://localhost:70000/hook",
        "x" * 4097,
    ):
        assert (
            client.get(
                f"/api/bins/demo/{request_id}/curl",
                params={"target": target},
            ).status_code
            == 400
        )
    assert client.get("/api/bins/demo/nope/curl").status_code == 404


def test_token_protects_ui_not_catch() -> None:
    app = create_app(token="s3cret")
    client = TestClient(app)
    assert client.get("/api/bins").status_code == 401
    assert client.get("/api/bins", headers={"Authorization": "Bearer s3cret"}).status_code == 200
    caught = client.post("/b/demo", content=b"{}")
    assert caught.status_code == 200


@pytest.mark.parametrize(
    "header",
    ["Bearer tok", "bearer tok", "BEARER tok", "Bearer  tok", "bearer\ttok"],
)
def test_bearer_scheme_is_case_insensitive(header: str) -> None:
    # RFC 9110: the auth-scheme is case-insensitive and 1*SP separates it
    # from the credentials.
    client = TestClient(create_app(token="tok"))
    assert client.get("/api/bins", headers={"authorization": header}).status_code == 200


@pytest.mark.parametrize(
    "header",
    ["Bearer wrong", "Bearerx tok", "Basic tok", "Bearer", "tok"],
)
def test_bad_authorization_headers_are_rejected(header: str) -> None:
    client = TestClient(create_app(token="tok"))
    assert client.get("/api/bins", headers={"authorization": header}).status_code == 401


def test_token_compare_accepts_non_ascii_tokens() -> None:
    client = TestClient(create_app(token="sëcret"))
    # Check the wrong token first: a successful query sets an auth cookie.
    assert client.get("/api/bins", params={"token": "secret"}).status_code == 401
    assert client.get("/api/bins", params={"token": "sëcret"}).status_code == 200


@pytest.mark.parametrize(
    "token",
    ["şifre", "日本語", "a\nb", "a;b", "a b", 'a"b', "a,b", "a\\b"],
)
def test_tokens_that_cannot_be_cookies_still_authenticate(token: str) -> None:
    client = TestClient(create_app(token=token))
    for path in ("/", "/api/bins"):
        response = client.get(path, params={"token": token})
        assert response.status_code == 200
        assert "set-cookie" not in response.headers


def test_ordinary_tokens_are_remembered_in_a_cookie() -> None:
    client = TestClient(create_app(token="s3cret"))
    response = client.get("/", params={"token": "s3cret"})
    assert response.status_code == 200
    assert "hookyard_token" in response.headers["set-cookie"]
    # The cookie keeps the UI unlocked once the query string is gone.
    assert client.get("/api/bins").status_code == 200


def test_a_token_request_with_a_non_utf8_query_byte_still_sets_the_cookie() -> None:
    # The token matches, but the same query carries one non-UTF-8 byte:
    # request.url.scheme used to decode the whole query and answer 500.
    app = create_app(token="s3cret")
    status, _body = _raw_query_request(app, "/", b"token=s3cret&x=\xff", method="GET")
    assert status == 200


def test_sensitive_responses_are_not_cacheable() -> None:
    client = TestClient(create_app(token="s3cret"))
    unauthorized = client.get("/api/bins")
    assert unauthorized.status_code == 401
    authorized = client.get("/api/bins", headers={"Authorization": "Bearer s3cret"})
    assert authorized.status_code == 200
    ui = client.get("/", headers={"Authorization": "Bearer s3cret"})
    assert ui.status_code == 200
    for response in (unauthorized, authorized, ui):
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["referrer-policy"] == "no-referrer"
        assert response.headers["x-content-type-options"] == "nosniff"
        # A full app with one-click mutations must never be framed.
        assert response.headers["x-frame-options"] == "DENY"


def test_static_assets_keep_their_caching() -> None:
    client = TestClient(create_app())
    response = client.get("/static/app.css")
    assert response.status_code == 200
    assert "cache-control" not in response.headers
    assert "x-frame-options" not in response.headers


def test_auth_cookie_is_secure_only_over_https() -> None:
    plain = TestClient(create_app(token="s3cret"))
    cookie = plain.get("/", params={"token": "s3cret"}).headers["set-cookie"].lower()
    assert "; secure" not in cookie

    secure = TestClient(create_app(token="s3cret"), base_url="https://testserver")
    cookie = secure.get("/", params={"token": "s3cret"}).headers["set-cookie"].lower()
    assert "; secure" in cookie


@pytest.mark.parametrize(
    "origin, host, expected",
    [
        (None, "127.0.0.1:4242", True),
        ("http://127.0.0.1:4242", "127.0.0.1:4242", True),
        ("http://[::1]:4242", "[::1]:4242", True),
        ("http://localhost:4242", "LOCALHOST:4242", True),
        ("http://127.0.0.1:3000", "127.0.0.1:4242", False),
        ("https://evil.example", "127.0.0.1:4242", False),
        ("null", "127.0.0.1:4242", False),
        ("http://example.com", "example.com, proxy.local", True),
        ("http://example.com", "", False),
        # A proxy may spell the default port explicitly or omit it.
        ("http://127.0.0.1", "127.0.0.1:80", True),
        ("http://127.0.0.1:80", "127.0.0.1", True),
        ("https://example.com", "example.com:443", True),
        ("https://example.com:8443", "example.com:8443", True),
        ("http://[::1]", "[::1]:80", True),
        # A Host without a port still means the scheme's default port.
        ("http://127.0.0.1:3000", "127.0.0.1", False),
        ("http://127.0.0.1", "127.0.0.1:3000", False),
        ("http://127.0.0.1:4242", "127.0.0.1:notaport", False),
        # An unparsable port in the Origin is rejected, not raised.
        ("http://127.0.0.1:notaport", "127.0.0.1:4242", False),
        ("http://127.0.0.1:99999", "127.0.0.1:4242", False),
        ("http://127.0.0.1:-1", "127.0.0.1:4242", False),
    ],
)
def test_origin_allowed(origin: str | None, host: str, expected: bool) -> None:
    assert _origin_allowed(origin, host) is expected


def test_a_cross_origin_write_is_refused_without_a_token() -> None:
    store = MemoryStore()
    client = TestClient(create_app(store=store), base_url="http://127.0.0.1:4242")
    headers = {"origin": "http://evil.example"}
    # A form, no-cors fetch, or beacon POST carries Origin but CORS only hides
    # the response: the API itself must refuse the write.
    assert client.post("/api/bins", headers=headers).status_code == 403
    assert client.delete("/api/bins/demo", headers=headers).status_code == 403
    assert client.post("/api/bins", headers={"origin": "null"}).status_code == 403
    assert store.bins() == []
    # Reads have no side effect and CORS still hides their response.
    assert client.get("/api/bins", headers=headers).status_code == 200
    # Catch URLs stay public: a cross-site webhook is the whole point.
    assert client.post("/b/demo", headers=headers, content=b"{}").status_code == 200


def test_same_origin_and_originless_writes_are_accepted() -> None:
    client = TestClient(create_app(), base_url="http://127.0.0.1:4242")
    assert client.post("/api/bins", headers={"origin": "http://127.0.0.1:4242"}).status_code == 200
    # Scripts, the CLI, and the MCP client do not send an Origin.
    assert client.post("/api/bins").status_code == 200


def test_a_proxied_write_checks_origin_against_x_forwarded_host() -> None:
    client = TestClient(create_app(), base_url="http://127.0.0.1:4242")
    headers = {"origin": "https://tunnel.example", "x-forwarded-host": "tunnel.example"}
    assert client.post("/api/bins", headers=headers).status_code == 200
    headers["x-forwarded-host"] = "other.example"
    assert client.post("/api/bins", headers=headers).status_code == 403


def test_prefix_checks_follow_the_route_under_a_root_path() -> None:
    # uvicorn --root-path (or a reverse proxy that sets it) puts the mount
    # prefix into scope["path"]; the router still matches without it. Auth and
    # body-limit decisions must use the same path the router does.
    store = MemoryStore()
    client = TestClient(
        create_app(store=store), base_url="http://127.0.0.1:4242", root_path="/hookyard"
    )
    headers = {"origin": "http://evil.example"}
    assert client.post("/hookyard/api/bins", headers=headers).status_code == 403
    assert store.bins() == []
    # A same-origin write still works under the prefix.
    assert client.post("/hookyard/api/bins").status_code == 200

    token_client = TestClient(
        create_app(store=MemoryStore(), token="secret"),
        base_url="http://127.0.0.1:4242",
        root_path="/hookyard",
    )
    # Catch URLs stay public under the prefix...
    assert token_client.post("/hookyard/b/demo", content=b"{}").status_code == 200
    # ...while the API and UI still require the token.
    assert token_client.post("/hookyard/api/bins").status_code == 401
    assert token_client.get("/hookyard/api/bins", params={"token": "secret"}).status_code == 200


def test_a_catch_prefix_root_path_cannot_skip_api_auth() -> None:
    # A root_path of "/b" makes the raw path of an API request start with
    # "/b/": the public catch prefix must not be matched against it.
    client = TestClient(
        create_app(store=MemoryStore(), token="secret"),
        base_url="http://127.0.0.1:4242",
        root_path="/b",
    )
    assert client.post("/b/api/bins").status_code == 401
    assert client.post("/b/api/bins", params={"token": "secret"}).status_code == 200


def test_the_ui_urls_follow_a_root_path() -> None:
    # The browser addresses the UI through the mount prefix, so every URL the
    # page uses must carry it. The template is rendered with the prefix, and
    # app.js reads it back from the meta tag for the URLs it builds itself.
    client = TestClient(create_app(), base_url="http://127.0.0.1:4242", root_path="/hookyard")
    page = client.get("/hookyard/")
    assert page.status_code == 200
    assert '<meta name="hookyard-root" content="/hookyard">' in page.text
    assert 'href="/hookyard/static/app.css"' in page.text
    assert 'src="/hookyard/static/app.js"' in page.text
    # The prefixed asset is really served through the mount...
    script = client.get("/hookyard/static/app.js")
    assert script.status_code == 200
    # ...and no API call in the script may bypass the prefix.
    assert 'fetch("/api' not in script.text
    assert "fetch(`/api" not in script.text
    # A plain deployment keeps the unprefixed URLs.
    plain = TestClient(create_app(), base_url="http://127.0.0.1:4242").get("/")
    assert '<meta name="hookyard-root" content="">' in plain.text
    assert 'href="/static/app.css"' in plain.text
    assert 'src="/static/app.js"' in plain.text


def test_websocket_rejects_a_cross_origin_browser() -> None:
    client = TestClient(create_app())
    for origin in (
        "http://evil.example",
        "null",
        "http://testserver:1",
        "http://testserver:99999",
    ):
        with (
            pytest.raises(WebSocketDisconnect),
            client.websocket_connect("/ws", headers={"origin": origin}),
        ):
            pass


def test_websocket_accepts_same_origin_and_missing_origin() -> None:
    client = TestClient(create_app())
    for headers in ({}, {"origin": "http://testserver"}):
        with client.websocket_connect("/ws", headers=headers) as ws:
            ws.send_text("ping")


def test_websocket_auth_accepts_the_http_token_sources() -> None:
    client = TestClient(create_app(token="tok"))
    for url, kwargs in (
        ("/ws?token=tok", {}),
        ("/ws", {"headers": {"authorization": "Bearer tok"}}),
        ("/ws", {"headers": {"cookie": 'hookyard_token="tok"'}}),
    ):
        with client.websocket_connect(url, **kwargs) as ws:
            ws.send_text("ping")


@pytest.mark.parametrize(
    "url, kwargs",
    [
        ("/ws?token=nope", {}),
        ("/ws", {"headers": {"authorization": "Bearer nope"}}),
        ("/ws", {"headers": {"cookie": "hookyard_token=nope"}}),
    ],
)
def test_websocket_auth_rejects_bad_tokens(url, kwargs) -> None:
    client = TestClient(create_app(token="tok"))
    with pytest.raises(WebSocketDisconnect), client.websocket_connect(url, **kwargs):
        pass


def test_a_foreign_host_is_refused_without_a_token() -> None:
    # A DNS-rebinding page reaches 127.0.0.1 with its own hostname in Host
    # (and a matching Origin), so the browser cannot be told apart by origin.
    client = TestClient(create_app(), base_url="http://evil.example:4242")
    assert client.get("/api/bins").status_code == 403
    assert client.get("/").status_code == 403
    # Vendors still post through a tunnel: catch URLs never check the host.
    assert client.post("/b/demo", content=b"{}").status_code == 200
    # Health stays reachable for tunnels and container checks.
    assert client.get("/health").status_code == 200


def test_local_and_ip_hosts_are_served_without_a_token() -> None:
    for base in (
        "http://127.0.0.1:4242",
        "http://localhost:4242",
        "http://[::1]:4242",
        # Accessing a LAN bind by IP stays possible; only public hostnames are gated.
        "http://192.168.1.5:4242",
        # Single-label and private-use names are local, not registrable.
        "http://mypc:4242",
        "http://printer.local:4242",
    ):
        client = TestClient(create_app(), base_url=base)
        assert client.get("/api/bins").status_code == 200, base


def test_a_token_keeps_a_tunnel_host_working() -> None:
    client = TestClient(create_app(token="tok"), base_url="http://tunnel.example")
    assert client.get("/api/bins", headers={"authorization": "Bearer tok"}).status_code == 200
    # The token still gates the route on any host.
    assert client.get("/api/bins").status_code == 401


def test_allow_host_trusts_an_explicit_hostname() -> None:
    client = TestClient(
        create_app(allowed_hosts=["tunnel.example"]), base_url="http://tunnel.example"
    )
    assert client.get("/api/bins").status_code == 200
    other = TestClient(
        create_app(allowed_hosts=["tunnel.example"]), base_url="http://other.example"
    )
    assert other.get("/api/bins").status_code == 403


@pytest.mark.parametrize("entry", ["http://x.example", "x.example:8443", "", "bad host"])
def test_invalid_allowed_hosts_are_rejected(entry: str) -> None:
    with pytest.raises(ValueError, match="invalid allowed host"):
        create_app(allowed_hosts=[entry])


def test_websocket_refuses_a_foreign_host() -> None:
    client = TestClient(create_app(), base_url="http://evil.example:4242")
    # The Origin matches the Host, so only the Host check can stop this.
    with (
        pytest.raises(WebSocketDisconnect),
        client.websocket_connect("/ws", headers={"origin": "http://evil.example:4242"}),
    ):
        pass


def test_cli_forwards_allowed_hosts(monkeypatch) -> None:
    seen: dict = {}
    monkeypatch.setattr("hookyard.app.create_app", lambda **kwargs: seen.update(kwargs) or object())
    monkeypatch.setattr("uvicorn.run", lambda app, **kwargs: None)

    assert cli_main(["--allow-host", "a.example", "--allow-host", "b.example"]) == 0
    assert seen["allowed_hosts"] == ["a.example", "b.example"]

    seen.clear()
    monkeypatch.setenv("HOOKYARD_ALLOWED_HOSTS", "c.example, d.example")
    assert cli_main([]) == 0
    assert seen["allowed_hosts"] == ["c.example", "d.example"]


def test_cli_reports_an_invalid_allowed_host(capsys) -> None:
    assert cli_main(["--allow-host", "http://x.example"]) == 2
    assert "invalid allowed host" in capsys.readouterr().err


def test_websocket_ignores_non_text_frames_and_unregisters_on_close() -> None:
    app = create_app()
    client = TestClient(app)
    with client.websocket_connect("/ws") as ws:
        # The feed is server-to-client: a binary or JSON frame is ignored
        # instead of raising KeyError from receive_text().
        ws.send_bytes(b"binary")
        ws.send_json({"type": "ignored"})
        ws.send_text("ping")
    for _ in range(100):
        if not app.state.hub.clients:
            break
        time.sleep(0.01)
    assert app.state.hub.clients == []


def test_discord_ping_requires_key() -> None:
    app = create_app()
    client = TestClient(app)
    res = client.post(
        "/b/demo",
        content=b'{"type":1}',
        headers={"content-type": "application/json"},
    )
    assert res.status_code == 401


def test_discord_ping_detection_requires_an_integer_type() -> None:
    client = TestClient(create_app())
    # JSON true compares equal to 1 in Python, but Discord sends an integer.
    res = client.post(
        "/b/demo",
        content=b'{"type":true}',
        headers={"content-type": "application/json"},
    )
    assert res.status_code == 200
    assert res.json()["ok"] is True


def test_slack_url_verification_echoes_the_challenge() -> None:
    client = TestClient(create_app())
    body = b'{"type":"url_verification","challenge":"abc123"}'
    res = client.post("/b/slack", content=body, headers={"content-type": "application/json"})
    assert res.status_code == 200
    assert res.json() == {"challenge": "abc123"}
    # The handshake is still captured like any other webhook.
    stored = client.get("/api/bins/slack").json()["requests"]
    assert len(stored) == 1
    assert stored[0]["body"] == body.decode()


@pytest.mark.parametrize(
    "content_type",
    ["Application/JSON", "APPLICATION/JSON;charset=UTF-8", "application/json; charset=utf-8"],
)
def test_slack_handshake_accepts_the_media_type_in_any_case(content_type: str) -> None:
    client = TestClient(create_app())
    body = b'{"type":"url_verification","challenge":"abc123"}'
    res = client.post("/b/slack", content=body, headers={"content-type": content_type})
    assert res.json() == {"challenge": "abc123"}


@pytest.mark.parametrize(
    "payload",
    [
        b'{"type":"url_verification"}',
        b'{"type":"url_verification","challenge":42}',
        b'{"type":"event_callback","challenge":"abc"}',
    ],
)
def test_slack_url_verification_requires_a_string_challenge(payload: bytes) -> None:
    client = TestClient(create_app())
    res = client.post("/b/slack", content=payload, headers={"content-type": "application/json"})
    assert res.status_code == 200
    assert res.json()["ok"] is True


def test_json_non_object_bodies_are_captured_once() -> None:
    app = create_app()
    client = TestClient(app)
    payloads = [b'[{"event":"test"}]', b"[1,2,3]", b'"hello"', b"42", b"true"]
    for payload in payloads:
        res = client.post("/b/demo", content=payload, headers={"content-type": "application/json"})
        assert res.status_code == 200
        assert res.json()["ok"] is True
    stored = client.get("/api/bins/demo").json()["requests"]
    assert len(stored) == len(payloads)


def test_huge_integer_json_is_captured_and_answered() -> None:
    app = create_app()
    client = TestClient(app)
    body = b'{"n": ' + b"1" * 5000 + b"}"
    res = client.post("/b/demo", content=body, headers={"content-type": "application/json"})
    assert res.status_code == 200
    assert res.json()["ok"] is True
    assert len(app.state.store.list("demo")) == 1


def test_deeply_nested_json_is_captured_without_a_recursion_error() -> None:
    app = create_app()
    client = TestClient(app)
    body = "[" * 5000 + "]" * 5000
    res = client.post(
        "/b/demo",
        content=body.encode(),
        headers={"content-type": "application/json"},
    )
    assert res.status_code == 200
    assert res.json()["ok"] is True
    assert len(app.state.store.list("demo")) == 1


def test_json_file_store(tmp_path) -> None:
    path = tmp_path / "store.json"
    store = JsonFileStore(path, limit=10)
    bin_id = store.create_bin("demo")
    store.add(new_record(bin_id, "POST", "/hook", "", {"x": "1"}, '{"ok":true}', "127.0.0.1"))
    again = JsonFileStore(path, limit=10)
    rows = again.list("demo")
    assert len(rows) == 1
    assert rows[0].body == '{"ok":true}'
    again.clear("demo")
    assert JsonFileStore(path).list("demo") == []


def test_data_file_load_keeps_records_above_the_current_limit(tmp_path) -> None:
    path = tmp_path / "store.json"
    writer = JsonFileStore(path, limit=20)
    for i in range(12):
        writer.add(new_record("keep", "POST", f"/{i}", "", {}, "{}", "127.0.0.1"))

    smaller = JsonFileStore(path, limit=5)
    assert len(smaller.list("keep", limit=100)) == 12
    smaller.pin("keep")  # a save must not truncate what was loaded
    assert len(JsonFileStore(path, limit=5).list("keep", limit=100)) == 12


def test_data_file_rejects_a_bin_that_is_not_a_list(tmp_path) -> None:
    path = tmp_path / "store.json"
    original = '{"bins": {"demo": null, "ok": []}}'
    path.write_text(original, encoding="utf-8")
    with pytest.raises(ValueError, match="must be a list"):
        JsonFileStore(path)
    assert path.read_text(encoding="utf-8") == original


def test_json_store_reads_do_not_wait_for_a_slow_write(tmp_path, monkeypatch) -> None:
    from hookyard import persist

    path = tmp_path / "store.json"
    store = JsonFileStore(path)
    store.add(new_record("demo", "POST", "/hook", "", {}, "{}", "127.0.0.1"))

    real_write = persist.write_text_atomic
    writing = threading.Event()

    def slow_write(*args, **kwargs):  # type: ignore[no-untyped-def]
        writing.set()
        time.sleep(0.5)
        real_write(*args, **kwargs)

    monkeypatch.setattr(persist, "write_text_atomic", slow_write)
    writer = threading.Thread(
        target=store.add,
        args=(new_record("demo", "POST", "/hook/2", "", {}, "{}", "127.0.0.1"),),
    )
    writer.start()
    try:
        assert writing.wait(1)
        started = time.monotonic()
        store.list("demo")
        store.bins()
        elapsed = time.monotonic() - started
    finally:
        writer.join()
    # The store lock must not be held across the fsync'd write.
    assert elapsed < 0.3
    assert len(JsonFileStore(path).list("demo")) == 2


def test_concurrent_saves_keep_every_record(tmp_path) -> None:
    path = tmp_path / "store.json"
    store = JsonFileStore(path, limit=100)
    records = [
        new_record("demo", "POST", f"/hook/{i}", "", {}, "{}", "127.0.0.1") for i in range(40)
    ]
    threads = [threading.Thread(target=store.add, args=(record,)) for record in records]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(JsonFileStore(path, limit=100).list("demo", limit=100)) == 40


def test_a_save_refuses_to_erase_another_writers_change(tmp_path) -> None:
    path = tmp_path / "store.json"
    inspector = JsonFileStore(path)
    inspector.create_bin("demo")

    # A second process saves the same file: hookyard pin, an MCP archive
    # tool, or another inspector.
    other = JsonFileStore(path)
    other.pin("demo")

    with pytest.raises(DataFileConflictError, match="changed on disk"):
        inspector.add(new_record("demo", "POST", "/hook", "", {}, "{}", "127.0.0.1"))

    # The external change survives and the stale snapshot was not written.
    reloaded = JsonFileStore(path)
    assert reloaded.pinned_bins() == ["demo"]
    assert reloaded.list("demo") == []


def test_a_save_refuses_to_recreate_a_deleted_data_file(tmp_path) -> None:
    path = tmp_path / "store.json"
    store = JsonFileStore(path)
    store.create_bin("demo")
    path.unlink()

    with pytest.raises(DataFileConflictError):
        store.create_bin("other")

    assert not path.exists()


def test_a_file_created_by_another_writer_is_not_overwritten(tmp_path) -> None:
    path = tmp_path / "store.json"
    first = JsonFileStore(path)  # nothing on disk yet
    second = JsonFileStore(path)
    second.create_bin("theirs")

    with pytest.raises(DataFileConflictError):
        first.create_bin("mine")

    assert JsonFileStore(path).bins() == ["theirs"]


def test_a_load_records_the_identity_of_what_it_read(tmp_path, monkeypatch) -> None:
    from hookyard.atomic import write_text_atomic

    path = tmp_path / "store.json"
    write_text_atomic(path, json.dumps({"bins": {"demo": []}}))

    real = JsonFileStore._disk_signature_now
    wrote = False

    def racing(self):  # type: ignore[no-untyped-def]
        nonlocal wrote
        if not wrote:
            wrote = True
            # Another writer replaces the file between the read and the stat
            # that identifies it.
            write_text_atomic(path, json.dumps({"bins": {"demo": [], "theirs": []}}))
        return real(self)

    monkeypatch.setattr(JsonFileStore, "_disk_signature_now", racing)
    store = JsonFileStore(path)
    store.add(new_record("demo", "POST", "/", "", {}, "x", "127.0.0.1"))

    saved = json.loads(path.read_text(encoding="utf-8"))
    assert "theirs" in saved["bins"], "a concurrent writer's bin was erased"


def test_a_save_checks_the_file_after_serializing(tmp_path, monkeypatch) -> None:
    from hookyard import persist

    path = tmp_path / "store.json"
    store = JsonFileStore(path)
    store.create_bin("demo")

    other = JsonFileStore(path)
    real_dumps = json.dumps
    triggered = False

    def racing_dumps(*args, **kwargs):  # type: ignore[no-untyped-def]
        nonlocal triggered
        if not triggered:
            triggered = True
            # Another process saves while this one serializes its snapshot.
            other.pin("demo")
        return real_dumps(*args, **kwargs)

    monkeypatch.setattr(persist.json, "dumps", racing_dumps)
    with pytest.raises(DataFileConflictError):
        store.create_bin("mine")
    assert JsonFileStore(path).pinned_bins() == ["demo"]


def test_a_save_checks_the_file_after_writing_the_temporary_file(tmp_path, monkeypatch) -> None:
    from hookyard import persist

    path = tmp_path / "store.json"
    store = JsonFileStore(path)
    store.create_bin("demo")

    other = JsonFileStore(path)
    real_write = persist.write_text_atomic
    triggered = False

    def competing_write(target, text, **kwargs):  # type: ignore[no-untyped-def]
        nonlocal triggered
        if not triggered:
            triggered = True
            # Another process saves while this one already holds its
            # serialized snapshot and writes the temporary copy.
            other.pin("demo")
        return real_write(target, text, **kwargs)

    monkeypatch.setattr(persist, "write_text_atomic", competing_write)
    with pytest.raises(DataFileConflictError):
        store.add(new_record("demo", "POST", "/hook", "", {}, "{}", "127.0.0.1"))

    # The competing save survives and the failed save left no temporary file.
    assert JsonFileStore(path).pinned_bins() == ["demo"]
    assert sorted(item.name for item in tmp_path.iterdir()) == ["store.json"]


def test_a_data_file_that_keeps_changing_is_reported(tmp_path, monkeypatch) -> None:
    from hookyard.atomic import write_text_atomic

    path = tmp_path / "store.json"
    write_text_atomic(path, json.dumps({"bins": {}}))

    real = JsonFileStore._disk_signature_now

    def churning(self):  # type: ignore[no-untyped-def]
        write_text_atomic(path, json.dumps({"bins": {"churn": []}}))
        return real(self)

    monkeypatch.setattr(JsonFileStore, "_disk_signature_now", churning)
    with pytest.raises(ValueError, match="keeps changing"):
        JsonFileStore(path)


def test_an_in_place_rewrite_during_load_is_not_erased(tmp_path, monkeypatch) -> None:
    from hookyard import persist

    path = tmp_path / "store.json"
    path.write_text(json.dumps({"bins": {"old": []}}), encoding="utf-8")
    theirs = json.dumps({"bins": {"theirs": []}, "pinned": []})

    real_fstat = os.fstat
    rewritten = False

    def rewriting_fstat(fd):  # type: ignore[no-untyped-def]
        nonlocal rewritten
        if not rewritten:
            rewritten = True
            # An in-place writer (cp, a shell redirect, many editors) keeps
            # the inode and rewrites the file between the read and the
            # identity capture.
            path.write_text(theirs, encoding="utf-8")
        return real_fstat(fd)

    monkeypatch.setattr(persist.os, "fstat", rewriting_fstat)
    store = JsonFileStore(path)
    store.create_bin("mine")

    # The rewritten content was loaded, not overwritten by the next save.
    assert "theirs" in json.loads(path.read_text(encoding="utf-8"))["bins"]


def test_a_store_keeps_saving_after_its_own_writes(tmp_path) -> None:
    path = tmp_path / "store.json"
    store = JsonFileStore(path)
    for index in range(3):
        store.create_bin(f"bin{index}")

    assert JsonFileStore(path).bins() == ["bin0", "bin1", "bin2"]


def test_a_save_records_the_identity_it_installed(tmp_path, monkeypatch) -> None:
    from hookyard import persist

    path = tmp_path / "store.json"
    store = JsonFileStore(path)
    store.create_bin("demo")

    real_write = persist.write_text_atomic
    replaced = False

    def racing_write(target, text, **kwargs):  # type: ignore[no-untyped-def]
        nonlocal replaced
        signature = real_write(target, text, **kwargs)
        if not replaced:
            replaced = True
            # Another writer replaces the file right after this save, before
            # the store remembers what it wrote.
            real_write(target, json.dumps({"bins": {"theirs": []}, "pinned": []}))
        return signature

    monkeypatch.setattr(persist, "write_text_atomic", racing_write)
    store.create_bin("second")
    with pytest.raises(DataFileConflictError):
        store.create_bin("third")

    # The other writer's file was never overwritten.
    assert set(json.loads(path.read_text(encoding="utf-8"))["bins"]) == {"theirs"}


def test_api_reports_a_data_file_conflict(tmp_path) -> None:
    path = tmp_path / "store.json"
    store = JsonFileStore(path)
    client = TestClient(create_app(store=store))
    client.post("/api/bins", json={"id": "demo"})

    other = JsonFileStore(path)
    other.pin("demo")

    res = client.post("/b/demo", content=b"{}")
    assert res.status_code == 500
    assert "changed on disk" in res.json()["error"]
    # Reads still answer from memory while the operator restarts.
    assert client.get("/api/bins").status_code == 200

    # The import route answers the same 500, not a 400: the request is fine,
    # the inspector just cannot save it.
    archive = {
        "format": "hookyard-bin",
        "version": 1,
        "bin": "later",
        "requests": [],
    }
    res = client.post("/api/bins/import", json=archive)
    assert res.status_code == 500
    assert "changed on disk" in res.json()["error"]


def test_capture_does_not_block_the_event_loop_on_a_slow_store() -> None:
    class SlowStore(MemoryStore):
        def add(self, record):  # type: ignore[no-untyped-def]
            time.sleep(0.5)
            return super().add(record)

    async def scenario() -> float:
        app = create_app(store=SlowStore())
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            task = asyncio.create_task(client.post("/b/demo", content=b"{}"))
            started = time.monotonic()
            await asyncio.sleep(0.1)
            slept = time.monotonic() - started
            caught = await task
            assert caught.status_code == 200
            return slept

    # A blocking store write would hold the loop and stretch the 0.1 s sleep
    # to the full 0.5 s store delay.
    assert asyncio.run(scenario()) < 0.3


def test_json_store_creates_the_parent_directory_only_when_writing(tmp_path) -> None:
    path = tmp_path / "missing" / "store.json"
    store = JsonFileStore(path)
    # Opening a store for reading (export, dry run) must not create paths.
    assert not path.parent.exists()
    store.create_bin("demo")
    assert path.exists()


def test_json_store_skips_noop_writes(tmp_path, monkeypatch) -> None:
    path = tmp_path / "store.json"
    store = JsonFileStore(path)
    saves: list[int] = []
    original = store._save

    def counting_save() -> None:
        saves.append(1)
        original()

    monkeypatch.setattr(store, "_save", counting_save)
    store.create_bin("demo")
    store.create_bin("demo")
    assert len(saves) == 1
    store.clear("ghost")
    store.clear("demo")  # already empty: nothing changed
    assert len(saves) == 1
    store.add(new_record("demo", "POST", "/", "", {}, "{}", "127.0.0.1"))
    assert len(saves) == 2
    store.clear("demo")
    assert len(saves) == 3


def test_pin_endpoint_returns_404_when_the_bin_vanishes(monkeypatch) -> None:
    store = MemoryStore()
    client = TestClient(create_app(store=store))
    client.post("/b/demo", content=b"{}")

    def missing(bin_id: str) -> bool:
        raise KeyError(bin_id)

    monkeypatch.setattr(store, "pin", missing)
    res = client.put("/api/bins/demo/pin", json={"pinned": True})
    assert res.status_code == 404


def test_a_captured_request_stays_readable_when_pinned_bins_fill_the_cap() -> None:
    store = MemoryStore(limit=10, max_bins=1)
    client = TestClient(create_app(store=store))
    client.post("/b/keep")
    client.put("/api/bins/keep/pin", json={"pinned": True})

    captured = client.post("/b/fresh")
    assert captured.status_code == 200
    request_id = captured.json()["id"]
    # Acknowledged means stored: the returned id must be fetchable.
    assert client.get(f"/api/bins/fresh/{request_id}").status_code == 200
    assert client.get("/api/bins").json() == {"bins": ["fresh", "keep"], "pinned": ["keep"]}

    # The cap is enforced again on the next capture.
    client.post("/b/next")
    assert client.get("/api/bins").json() == {"bins": ["keep", "next"], "pinned": ["keep"]}


def test_clear_unknown_bin_does_not_create_it() -> None:
    store = MemoryStore()
    assert store.clear("ghost") == 0
    assert store.bins() == []


def test_api_deletes_a_single_request() -> None:
    client = TestClient(create_app())
    first = client.post("/b/demo", content=b'{"n":1}').json()["id"]
    second = client.post("/b/demo", content=b'{"n":2}').json()["id"]
    assert client.delete(f"/api/bins/demo/{first}").json() == {
        "deleted": True,
        "bin": "demo",
        "id": first,
    }
    assert [row["id"] for row in client.get("/api/bins/demo").json()["requests"]] == [second]
    assert client.delete(f"/api/bins/demo/{first}").status_code == 404
    assert client.delete("/api/bins/ghost/missing").status_code == 404
    # The bin and its pin survive deleting the last request.
    assert client.put("/api/bins/demo/pin", json={"pinned": True}).json()["pinned"] is True
    assert client.delete(f"/api/bins/demo/{second}").status_code == 200
    assert client.get("/api/bins").json() == {"bins": ["demo"], "pinned": ["demo"]}


def test_api_mutations_run_off_the_event_loop() -> None:
    class RecordingStore(MemoryStore):
        def __init__(self) -> None:
            super().__init__()
            self.calls: list[tuple[str, bool]] = []

        def _record(self, name: str) -> None:
            try:
                asyncio.get_running_loop()
            except RuntimeError:
                on_loop = False
            else:
                on_loop = True
            self.calls.append((name, on_loop))

        def create_bin(self, bin_id: str | None = None) -> str:
            self._record("create_bin")
            return super().create_bin(bin_id)

        def import_bin(self, bin_id: str, records: list) -> None:
            self._record("import_bin")
            return super().import_bin(bin_id, records)

        def pin(self, bin_id: str) -> bool:
            self._record("pin")
            return super().pin(bin_id)

        def unpin(self, bin_id: str) -> bool:
            self._record("unpin")
            return super().unpin(bin_id)

        def clear(self, bin_id: str) -> int:
            self._record("clear")
            return super().clear(bin_id)

        def delete(self, bin_id: str, request_id: str) -> bool:
            self._record("delete")
            return super().delete(bin_id, request_id)

    store = RecordingStore()
    client = TestClient(create_app(store=store))
    assert client.post("/api/bins", json={"id": "demo"}).status_code == 200
    request_id = store.add(new_record("demo", "POST", "/", "", {}, "{}", "127.0.0.1")).id
    assert client.put("/api/bins/demo/pin", json={"pinned": True}).status_code == 200
    assert client.put("/api/bins/demo/pin", json={"pinned": False}).status_code == 200
    assert client.delete(f"/api/bins/demo/{request_id}").status_code == 200
    archive = {"format": "hookyard-bin", "version": 1, "bin": "other", "requests": []}
    assert client.post("/api/bins/import", json=archive).status_code == 200
    assert client.delete("/api/bins/demo").status_code == 200
    assert [name for name, _ in store.calls] == [
        "create_bin",
        "pin",
        "unpin",
        "delete",
        "import_bin",
        "clear",
    ]
    assert [name for name, on_loop in store.calls if on_loop] == []


def test_api_reads_run_off_the_event_loop() -> None:
    class RecordingStore(MemoryStore):
        def __init__(self) -> None:
            super().__init__()
            self.calls: list[tuple[str, bool]] = []

        def _record(self, name: str) -> None:
            try:
                asyncio.get_running_loop()
            except RuntimeError:
                on_loop = False
            else:
                on_loop = True
            self.calls.append((name, on_loop))

        def list(self, bin_id, limit=100, q=None, method=None):  # type: ignore[no-untyped-def]
            self._record("list")
            return super().list(bin_id, limit=limit, q=q, method=method)

        def snapshot(self, bin_id):  # type: ignore[no-untyped-def]
            self._record("snapshot")
            return super().snapshot(bin_id)

        def get(self, bin_id, request_id):  # type: ignore[no-untyped-def]
            self._record("get")
            return super().get(bin_id, request_id)

    store = RecordingStore()
    client = TestClient(create_app(store=store))
    first = store.add(new_record("demo", "POST", "/", "", {}, "{}", "127.0.0.1"))
    second = store.add(new_record("demo", "POST", "/other", "", {}, "{}", "127.0.0.1"))
    store.calls.clear()
    assert client.get("/api/bins/demo").status_code == 200
    assert client.get(f"/api/bins/demo/{first.id}").status_code == 200
    assert client.get(f"/api/bins/demo/diff?left={first.id}&right={second.id}").status_code == 200
    assert client.get("/api/bins/demo/export").status_code == 200
    assert client.get("/api/bins/demo/share").status_code == 200
    assert [name for name, _ in store.calls] == [
        "list",
        "get",
        "get",
        "get",
        "snapshot",
        "snapshot",
    ]
    assert [name for name, on_loop in store.calls if on_loop] == []


@pytest.mark.parametrize("endpoint", ["export", "share"])
def test_api_export_and_share_read_one_snapshot(endpoint: str) -> None:
    # The count and the records used to be read in two lock acquisitions: a
    # capture in between made the document contain the new request but drop
    # the oldest one, which was still in the store.
    store = MemoryStore()
    for i in range(10):
        record = new_record("demo", "POST", f"/old{i}", "", {}, "x", "127.0.0.1")
        record.created_at = float(i)
        store.add(record)
    original_stats = store.stats

    def stats_then_capture(bin_id: str) -> tuple[int, float | None]:
        count = original_stats(bin_id)
        store.add(new_record("demo", "POST", "/new", "", {}, "y", "127.0.0.1"))
        return count

    store.stats = stats_then_capture  # type: ignore[method-assign]
    client = TestClient(create_app(store=store))
    res = client.get(f"/api/bins/demo/{endpoint}")
    assert res.status_code == 200
    shown = res.text if endpoint == "share" else json.dumps(res.json())
    assert "/old0" in shown


def test_json_store_deletes_a_request_from_the_file(tmp_path) -> None:
    path = tmp_path / "store.json"
    store = JsonFileStore(path)
    store.create_bin("demo")
    request_id = store.add(new_record("demo", "POST", "/", "", {}, "{}", "127.0.0.1")).id
    assert JsonFileStore(path).list("demo")[0].id == request_id
    assert store.delete("demo", request_id) is True
    assert store.delete("demo", request_id) is False
    assert JsonFileStore(path).list("demo") == []


def test_delete_unknown_bin_does_not_create_it() -> None:
    client = TestClient(create_app())
    assert client.delete("/api/bins/ghost").json() == {"cleared": 0}
    assert client.get("/api/bins").json() == {"bins": [], "pinned": []}


def test_json_store_clear_unknown_bin_keeps_the_file_bins(tmp_path) -> None:
    path = tmp_path / "store.json"
    store = JsonFileStore(path)
    store.create_bin("demo")

    assert store.clear("ghost") == 0
    assert JsonFileStore(path).bins() == ["demo"]


def test_corrupt_data_file_fails_loudly_and_is_preserved(tmp_path) -> None:
    path = tmp_path / "store.json"
    path.write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid JSON"):
        JsonFileStore(path)
    assert path.read_text(encoding="utf-8") == "{not json"


def test_data_file_reports_unparseable_integers(tmp_path) -> None:
    path = tmp_path / "store.json"
    path.write_text('{"bins": {}, "n": ' + "1" * 5000 + "}", encoding="utf-8")
    with pytest.raises(ValueError, match="cannot load data file"):
        JsonFileStore(path)


def test_non_object_data_file_fails_loudly(tmp_path) -> None:
    path = tmp_path / "store.json"
    path.write_text("[]", encoding="utf-8")
    with pytest.raises(ValueError, match="'bins'"):
        JsonFileStore(path)


def test_empty_data_file_is_an_empty_store(tmp_path) -> None:
    path = tmp_path / "store.json"
    path.write_text("\n", encoding="utf-8")
    assert JsonFileStore(path).bins() == []


def test_data_file_skips_only_invalid_records(tmp_path) -> None:
    path = tmp_path / "store.json"
    good = {
        "id": "good",
        "method": "POST",
        "path": "/hook",
        "headers": {},
        "body": "",
        "created_at": 1,
        "size": 0,
    }
    path.write_text(
        json.dumps({"bins": {"demo": [good, {"id": 5}, "nope"]}}),
        encoding="utf-8",
    )
    store = JsonFileStore(path)
    assert [row.id for row in store.list("demo")] == ["good"]
    # A save writes the skipped entries back instead of deleting them: they
    # were only unparseable, not discarded by the user.
    store.pin("demo")
    saved = json.loads(path.read_text(encoding="utf-8"))
    assert [
        item.get("id") if isinstance(item, dict) else item for item in saved["bins"]["demo"]
    ] == [
        "good",
        5,
        "nope",
    ]
    # Clearing the bin is explicit, so the leftovers go with it.
    store.clear("demo")
    assert json.loads(path.read_text(encoding="utf-8"))["bins"]["demo"] == []


def test_oversized_body_is_rejected_without_storing(monkeypatch) -> None:
    monkeypatch.setattr("hookyard.app.MAX_BODY", 16)
    client = TestClient(create_app())
    assert client.post("/b/big", content=b"x" * 17).status_code == 413
    assert client.get("/api/bins").json() == {"bins": [], "pinned": []}
    assert client.post("/b/big", content=b"x" * 16).status_code == 200


def test_api_body_is_rejected_before_it_is_buffered(monkeypatch) -> None:
    monkeypatch.setattr("hookyard.app.MAX_API_BODY", 64)
    client = TestClient(create_app())
    too_large = client.post(
        "/api/bins/import",
        content=b"x" * 65,
        headers={"content-type": "application/json"},
    )
    assert too_large.status_code == 413
    assert too_large.json() == {"error": "request body too large"}

    # A chunked request has no Content-Length: the body is counted while read.
    def chunks():
        yield b"x" * 40
        yield b"x" * 40

    chunked = client.post(
        "/api/bins/import",
        content=chunks(),
        headers={"content-type": "application/json"},
    )
    assert chunked.status_code == 413

    # Exactly at the cap still reaches the handler, which rejects the payload.
    at_cap = client.post(
        "/api/bins/import",
        content=b'{"x":"' + b"a" * 56 + b'"}',
        headers={"content-type": "application/json"},
    )
    assert at_cap.status_code == 400


def test_capture_does_not_rewrite_the_data_file_for_an_existing_bin(tmp_path, monkeypatch) -> None:
    path = tmp_path / "store.json"
    store = JsonFileStore(path)
    store.create_bin("demo")
    saves: list[int] = []
    original = store._save

    def counting_save() -> None:
        saves.append(1)
        original()

    monkeypatch.setattr(store, "_save", counting_save)
    client = TestClient(create_app(store=store))
    assert client.post("/b/demo", content=b"{}").status_code == 200
    assert len(saves) == 1


def test_cli_parser() -> None:
    args = build_parser().parse_args(["--port", "9999", "--version", "--token", "abc"])
    assert args.port == 9999
    assert args.version
    assert args.token == "abc"


@pytest.mark.parametrize("port", ["0", "-1", "65536", "70000"])
def test_cli_rejects_out_of_range_ports(port, monkeypatch, capsys) -> None:
    def must_not_start(*args, **kwargs):
        raise AssertionError("uvicorn must not start for an invalid port")

    monkeypatch.setattr("uvicorn.run", must_not_start)
    assert cli_main(["--port", port]) == 2
    assert "--port" in capsys.readouterr().err


@pytest.mark.parametrize("value", ["", "bad header", "x-signature\n", "x:y"])
def test_cli_rejects_an_invalid_hmac_header(value, monkeypatch, capsys) -> None:
    def must_not_start(*args, **kwargs):
        raise AssertionError("uvicorn must not start for an invalid header")

    monkeypatch.setattr("uvicorn.run", must_not_start)
    assert cli_main(["--hmac-header", value]) == 2
    assert "--hmac-header" in capsys.readouterr().err


@pytest.mark.parametrize(
    "argv, env, flag",
    [
        (["--token", "\udcff"], None, "--token"),
        ([], ("HOOKYARD_TOKEN", "\udcff"), "--token"),
        (["--github-secret", "\udcff"], None, "--github-secret"),
        (["--svix-secret", "\udcff"], None, "--svix-secret"),
    ],
)
def test_cli_rejects_config_text_that_is_not_utf8(argv, env, flag, monkeypatch, capsys) -> None:
    # os.environ decodes invalid bytes with surrogateescape, so a token read
    # from a file can carry a lone surrogate. Every comparison encodes it as
    # UTF-8: fail once at startup instead of raising on every request.
    def must_not_start(*args, **kwargs):
        raise AssertionError("uvicorn must not start with unencodable config text")

    monkeypatch.setattr("uvicorn.run", must_not_start)
    if env is not None:
        monkeypatch.setenv(*env)
    assert cli_main(argv) == 2
    err = capsys.readouterr().err
    assert "UTF-8" in err
    assert flag in err


def test_search_does_not_hold_the_store_lock(monkeypatch) -> None:
    import hookyard.store as store_module

    store = MemoryStore()
    store.add(new_record("demo", "POST", "/", "", {}, "needle", ""))
    entered = threading.Event()
    release = threading.Event()
    original = store_module._matches

    def slow_match(record, needle):
        entered.set()
        assert release.wait(2)
        return original(record, needle)

    monkeypatch.setattr(store_module, "_matches", slow_match)
    rows: list = []
    worker = threading.Thread(target=lambda: rows.extend(store.list("demo", q="needle")))
    worker.start()
    assert entered.wait(2)
    # The scan is running; a capture must still be able to take the lock.
    assert store._lock.acquire(timeout=0.5)
    store._lock.release()
    release.set()
    worker.join(2)
    assert not worker.is_alive()
    assert rows


def test_cli_forwards_a_valid_port(monkeypatch) -> None:
    calls = {}
    monkeypatch.setattr("hookyard.app.create_app", lambda **kwargs: object())
    monkeypatch.setattr("uvicorn.run", lambda app, **kwargs: calls.update(kwargs))

    assert cli_main(["--port", "65535"]) == 0
    assert calls["port"] == 65535


def test_cli_brackets_an_ipv6_host_in_the_banner(monkeypatch, capsys) -> None:
    monkeypatch.setattr("hookyard.app.create_app", lambda **kwargs: object())
    monkeypatch.setattr("uvicorn.run", lambda app, **kwargs: None)

    assert cli_main(["--host", "::1", "--port", "4242"]) == 0

    out = capsys.readouterr().out
    # An IPv6 literal is bracketed inside a URL authority (RFC 3986).
    assert "http://[::1]:4242\n" in out
    assert "http://[::1]:4242/b/demo\n" in out
    assert "http://::1:4242" not in out


def test_cli_leaves_a_non_ipv6_host_unbracketed(monkeypatch, capsys) -> None:
    monkeypatch.setattr("hookyard.app.create_app", lambda **kwargs: object())
    monkeypatch.setattr("uvicorn.run", lambda app, **kwargs: None)

    assert cli_main(["--host", "127.0.0.1", "--port", "4242"]) == 0

    out = capsys.readouterr().out
    assert "http://127.0.0.1:4242\n" in out
    assert "http://[127.0.0.1]:4242" not in out


def test_hub_broadcast_survives_a_client_disconnecting_mid_send() -> None:
    async def scenario() -> list[str]:
        hub = Hub()
        received: list[str] = []

        class FakeClient:
            def __init__(self, name: str) -> None:
                self.name = name

            async def send_text(self, message: str) -> None:
                received.append(self.name)
                if self.name == "first":
                    hub.clients.remove(first)  # type: ignore[arg-type]

        first = FakeClient("first")
        second = FakeClient("second")
        hub.clients = [first, second]  # type: ignore[list-item]
        await hub.broadcast({"type": "request"})
        return received

    # Removing the current element while walking the live list would skip
    # the next client.
    assert asyncio.run(scenario()) == ["first", "second"]


def test_memory_store_rejects_a_non_positive_limit() -> None:
    with pytest.raises(ValueError, match="limit"):
        MemoryStore(limit=0)
    with pytest.raises(ValueError, match="limit"):
        MemoryStore(limit=True)


def test_invalid_bin_id() -> None:
    app = create_app()
    client = TestClient(app)
    assert client.post("/b/no spaces", content=b"x").status_code in {400, 404}


def test_bin_id_validation_requires_the_whole_string() -> None:
    client = TestClient(create_app())
    assert client.post("/b/demo%0A", content=b"x").status_code == 400
    assert client.post("/b/" + "a" * 65, content=b"x").status_code == 400
    assert client.post("/api/bins", json={"id": "demo\n"}).status_code == 400
    assert client.post("/api/bins", json={"id": "a" * 65}).status_code == 400
    assert client.post("/api/bins", json={"id": ""}).status_code == 400
    assert client.post("/api/bins", json={"id": "demo.1-_x"}).status_code == 200
    # A client removes RFC 3986 dot segments before sending the request, so a
    # bin named "." or ".." could never be addressed again.
    assert client.post("/api/bins", json={"id": ".."}).status_code == 400
    assert client.post("/api/bins", json={"id": "."}).status_code == 400
    assert client.post("/b/%2E%2E", content=b"x").status_code == 400
    assert client.post("/b/%2E", content=b"x").status_code == 400


def test_replay_rejects_a_malformed_target_url() -> None:
    record = new_record("demo", "POST", "/hook", "", {}, "{}", "127.0.0.1")
    result = replay(record, "http://[::1")
    assert result["ok"] is False
    assert result["status"] == 0
    assert result["body"] == "target must be http(s)"


def test_replay_rejects_a_target_with_an_invalid_port() -> None:
    record = new_record("demo", "POST", "/hook", "", {}, "{}", "127.0.0.1")
    for target in ("http://127.0.0.1:notaport/hook", "http://127.0.0.1:70000/hook"):
        # urlsplit() accepts both; only .port rejects them, and without the
        # check the failure surfaced as an opaque "replay failed".
        result = replay(record, target)
        assert result["ok"] is False
        assert result["status"] == 0
        assert result["body"] == "target must be http(s)"


def test_replay_rejects_a_target_with_credentials() -> None:
    record = new_record("demo", "POST", "/hook", "", {}, "{}", "127.0.0.1")
    for target in (
        "http://user:pass@127.0.0.1:9/hook",
        "http://user@127.0.0.1:9/hook",
        "http://:pass@127.0.0.1:9/hook",
    ):
        # The host check passes (127.0.0.1) but urllib resolves the whole
        # netloc, so the replay could only fail with an opaque error.
        result = replay(record, target)
        assert result["ok"] is False
        assert result["status"] == 0
        assert result["body"].startswith("target must not contain credentials")


def test_replay_endpoint_audits_a_malformed_target() -> None:
    app = create_app()
    client = TestClient(app)
    client.post("/b/demo", content=b"{}")
    request_id = client.get("/api/bins/demo").json()["requests"][0]["id"]

    response = client.post(f"/api/bins/demo/{request_id}/replay", json={"target": "http://[::1"})

    assert response.status_code == 200
    assert response.json()["ok"] is False
    assert app.state.replay_audit.recent()[0]["status"] == 0


def test_record_from_dict_rejects_an_overflowing_created_at() -> None:
    with pytest.raises(ValueError, match="created_at"):
        record_from_dict("demo", {"id": "x", "created_at": 10**400})


def test_data_file_skips_a_record_with_an_overflowing_created_at(tmp_path) -> None:
    path = tmp_path / "store.json"
    path.write_text(
        json.dumps({"bins": {"demo": [{"id": "huge", "created_at": 10**400}, {"id": "good"}]}}),
        encoding="utf-8",
    )
    assert [row.id for row in JsonFileStore(path).list("demo")] == ["good"]


def test_deeply_nested_data_file_fails_loudly(tmp_path) -> None:
    path = tmp_path / "store.json"
    path.write_text("[" * 100000 + "]" * 100000, encoding="utf-8")
    # 3.14 parses the document and rejects its shape; older versions raise
    # RecursionError from the parser. Both surface as a ValueError.
    with pytest.raises(ValueError):
        JsonFileStore(path)


def test_memory_store_rejects_an_overflowing_max_age() -> None:
    with pytest.raises(ValueError, match="max_age_days"):
        MemoryStore(max_age_days=10**400)


def test_cli_reports_an_unreadable_data_file(tmp_path, capsys, monkeypatch) -> None:
    def must_not_start(*args, **kwargs):
        raise AssertionError("uvicorn must not start for an unreadable data file")

    monkeypatch.setattr("uvicorn.run", must_not_start)
    assert cli_main(["--data-file", str(tmp_path)]) == 2
    assert "error:" in capsys.readouterr().err


def test_cli_rejects_a_malformed_openapi_base_url(tmp_path, capsys, monkeypatch) -> None:
    def must_not_start(*args, **kwargs):
        raise AssertionError("uvicorn must not start for a malformed base URL")

    monkeypatch.setattr("uvicorn.run", must_not_start)
    spec = tmp_path / "spec.json"
    spec.write_text(json.dumps({"openapi": "3.1.0", "paths": {}}), encoding="utf-8")
    assert cli_main(["--openapi", str(spec), "--openapi-base-url", "http://[::1"]) == 2
    assert "openapi-base-url" in capsys.readouterr().err
    # urlsplit() accepts this; only parsing the port rejects it.
    assert cli_main(["--openapi", str(spec), "--openapi-base-url", "http://h:notaport"]) == 2
    assert "openapi-base-url" in capsys.readouterr().err


def _surrogate_record(bin_id: str, body: str):
    return new_record(bin_id, "POST", "/hook", "", {}, body, "127.0.0.1")


def test_api_serves_records_with_unpaired_surrogates() -> None:
    store = MemoryStore()
    left = _surrogate_record("demo", "\ud800 left")
    right = _surrogate_record("demo", "\udfff right")
    store.add(left)
    store.add(right)
    client = TestClient(create_app(store=store))

    listed = client.get("/api/bins/demo")
    assert listed.status_code == 200
    assert {row["id"] for row in listed.json()["requests"]} == {left.id, right.id}

    detail = client.get(f"/api/bins/demo/{left.id}")
    assert detail.status_code == 200
    assert detail.json()["body"] == "? left"

    diff = client.get(f"/api/bins/demo/diff?left={left.id}&right={right.id}")
    assert diff.status_code == 200
    assert diff.json()["same"] is False

    curl = client.get(f"/api/bins/demo/{left.id}/curl")
    assert curl.status_code == 200
    assert "\ud800" not in curl.json()["curl"]


def test_api_serves_a_preset_with_an_unpaired_surrogate() -> None:
    preset = ReplayPreset(name="p\ud800", target="http://127.0.0.1:1/\udfff")
    client = TestClient(create_app(replay_presets=[preset]))

    response = client.get("/api/presets")

    assert response.status_code == 200
    assert response.json()["presets"] == [
        {"name": "p?", "target": "http://127.0.0.1:1/?", "sign": None}
    ]


def test_api_keeps_ordinary_unicode() -> None:
    store = MemoryStore()
    store.add(_surrogate_record("demo", "şifre 👍 日本語"))
    client = TestClient(create_app(store=store))

    response = client.get("/api/bins/demo")

    assert response.status_code == 200
    assert response.json()["requests"][0]["body"] == "şifre 👍 日本語"


def test_repeated_request_headers_are_combined() -> None:
    # dict(headers.items()) kept only the last value of a repeated field.
    client = TestClient(create_app())
    client.post(
        "/b/demo",
        content=b"{}",
        headers=[
            ("x-a", "one"),
            ("x-a", "two"),
            ("cookie", "a=1"),
            ("cookie", "b=2"),
        ],
    )
    headers = client.get("/api/bins/demo").json()["requests"][0]["headers"]
    assert headers["x-a"] == "one, two"
    assert headers["cookie"] == "a=1; b=2"


def test_data_file_persists_a_bin_created_by_ensure_bin(tmp_path) -> None:
    # ensure_bin was the one mutator JsonFileStore did not override: the bin
    # stayed in memory and the next create_bin saw it and skipped the save.
    path = tmp_path / "store.json"
    store = JsonFileStore(path)
    assert store.ensure_bin("demo") == ("demo", True)
    assert JsonFileStore(path).bins() == ["demo"]
    assert store.create_bin("demo") == "demo"
    assert JsonFileStore(path).bins() == ["demo"]
