from __future__ import annotations

import contextlib
import http.client
import ipaddress
import json
import logging
import socket
import urllib.error
import urllib.request
import zlib
from functools import partial
from typing import Any
from urllib.parse import urlparse

from .store import RequestRecord

logger = logging.getLogger(__name__)

MAX_RESPONSE_BODY = 64_000

HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
}

# Headers that authenticate the caller instead of describing the payload.
# urllib copies every header into a redirected request, so a redirect to a
# different origin would otherwise receive the captured webhook's credentials.
CREDENTIAL_HEADERS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "cookie2",
    "x-api-key",
    "x-auth-token",
}

BLOCKED_HOSTS = {
    "169.254.169.254",
    "metadata.google.internal",
    "metadata.goog",
    "metadata.google.internal.",
    "kubernetes.default",
    "kubernetes.default.svc",
}

# Well-known cloud metadata addresses that live outside link-local space.
# They are blocked in every mode: some are ULA or shared address space that
# replay otherwise allows so it can reach local services.
METADATA_ADDRESSES = {
    ipaddress.ip_address("169.254.169.254"),  # AWS, Azure, GCP, OpenStack, ...
    ipaddress.ip_address("fd00:ec2::254"),  # AWS IMDS over IPv6
    ipaddress.ip_address("fd20:ce::254"),  # GCP metadata over IPv6
    ipaddress.ip_address("100.100.100.200"),  # Alibaba Cloud
    ipaddress.ip_address("168.63.129.16"),  # Azure wireserver
    ipaddress.ip_address("192.0.0.192"),  # Oracle Cloud
}

# Transition mechanisms that carry an IPv4 address inside an IPv6 one.
_SIX_TO_FOUR = ipaddress.ip_network("2002::/16")
_TEREDO = ipaddress.ip_network("2001::/32")
_NAT64_WKP = ipaddress.ip_network("64:ff9b::/96")
_ISATAP_MARKER = 0x5EFE


def _embedded_ipv4(ip: ipaddress.IPv6Address) -> ipaddress.IPv4Address | None:
    """Return the IPv4 address a transition address really points at."""
    if ip in _SIX_TO_FOUR:
        # 2002:V4:...  -- the IPv4 address follows the 16-bit prefix.
        return ipaddress.IPv4Address((int(ip) >> 80) & 0xFFFFFFFF)
    if ip in _TEREDO:
        # 2001:0:...:CLIENT -- the client address is stored bitwise inverted.
        return ipaddress.IPv4Address(~int(ip) & 0xFFFFFFFF)
    if ip in _NAT64_WKP:
        # 64:ff9b::V4 -- the well-known NAT64 prefix is a /96.
        return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    # ISATAP: the interface id is 0000:5efe:V4 (the u bit may also be set).
    # 64:ff9b:1::/48 is deliberately not parsed: RFC 8215 reserves it for
    # local use without promising an embedded IPv4 layout.
    if (int(ip) >> 32) & 0xFFFF == _ISATAP_MARKER:
        return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return None


def _ip_is_blocked(ip: ipaddress.IPv4Address | ipaddress.IPv6Address, allow_remote: bool) -> bool:
    if getattr(ip, "scope_id", None) is not None:
        # A zone suffix names the interface, not another address, but
        # IPv6Address equality and hashing keep it: fd00:ec2::254%eth0 is not
        # in the metadata set and its ULA range then passes as private.
        # Classify the bare address.
        ip = ipaddress.IPv6Address(int(ip))
    mapped = getattr(ip, "ipv4_mapped", None)
    if mapped is not None:
        return _ip_is_blocked(mapped, allow_remote)
    if ip.version == 6:
        # Check the embedded IPv4 address so cloud metadata stays unreachable
        # through 6to4, Teredo, NAT64, and ISATAP, not just through plain IPv4
        # or mapped IPv6.
        embedded = _embedded_ipv4(ip)  # type: ignore[arg-type]
        if embedded is not None:
            return _ip_is_blocked(embedded, allow_remote)
    if ip in METADATA_ADDRESSES:
        return True
    # ::1 is also in ipaddress's reserved range, so loopback must win.
    if ip.is_loopback:
        return False
    if ip.is_unspecified or ip.is_multicast or ip.is_reserved or ip.is_link_local:
        return True
    if ip.is_private:
        return False
    return not allow_remote


def _resolve_ips(hostname: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
    try:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except UnicodeError as error:
        # An empty or over-long label (or a surrogate) is a ValueError, not an
        # OSError; report it like any other unusable name.
        raise OSError("invalid hostname") from error
    ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    for info in infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        ips.append(ipaddress.ip_address(sockaddr[0]))
    return ips


def host_allowed(hostname: str, allow_remote: bool) -> tuple[bool, str]:
    host = (hostname or "").strip().lower().rstrip(".")
    if not host:
        return False, "missing hostname"
    if host in BLOCKED_HOSTS:
        return False, "metadata hosts are blocked"
    if host in {"0.0.0.0", "::", "[::]"}:
        return False, "unspecified address is blocked"
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
        if _ip_is_blocked(ip, allow_remote):
            return False, f"blocked address {ip}"
        return True, ""
    except ValueError:
        pass
    try:
        ips = _resolve_ips(host)
    except OSError:
        return False, "dns failed"
    if not ips:
        return False, "dns returned no addresses"
    for ip in ips:
        if _ip_is_blocked(ip, allow_remote):
            return False, f"{host} resolved to blocked address {ip}"
    return True, ""


def _close_quietly(response: Any) -> None:
    """Close a response without masking the error that is already reported."""
    with contextlib.suppress(Exception):
        response.close()


def _timeout_problem(timeout: float) -> str | None:
    """Return why a socket timeout cannot be used, or None when it can.

    ``socket.create_connection()`` creates the socket before it applies the
    timeout, so a value the platform cannot represent (a huge float overflows
    ``time_t``) raises ``OverflowError`` while that socket is open and only
    the garbage collector closes it. Converting the same value on a
    throwaway socket reports the failure without opening a connection.
    """
    try:
        probe = socket.socket()
    except OSError:
        # No socket to test with: let the real attempt report its error.
        return None
    try:
        probe.settimeout(timeout)
    except OverflowError:
        return "timeout is too large"
    except (TypeError, ValueError):
        return "timeout is invalid"
    finally:
        probe.close()
    return None


def _origin(url: str) -> tuple[str, str, int] | None:
    """Return the ``(scheme, host, port)`` origin of an http(s) URL."""
    try:
        parts = urlparse(url)
        port = parts.port
    except ValueError:
        return None
    scheme = parts.scheme.lower()
    host = (parts.hostname or "").lower()
    if scheme not in {"http", "https"} or not host:
        return None
    if port is None:
        port = 80 if scheme == "http" else 443
    return scheme, host, port


def _same_origin(left: str, right: str) -> bool:
    left_origin = _origin(left)
    return left_origin is not None and left_origin == _origin(right)


def _drop_credentials(request: urllib.request.Request) -> None:
    """Remove credential headers from a request that changed origin."""
    for headers in (request.headers, request.unredirected_hdrs):
        for name in [key for key in headers if key.lower() in CREDENTIAL_HEADERS]:
            del headers[name]


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Re-run the SSRF host checks for every redirect target."""

    def __init__(self, allow_remote: bool) -> None:
        self.allow_remote = allow_remote
        super().__init__()

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        parsed = urlparse(newurl)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            raise urllib.error.URLError("redirect target must be http(s)")
        if parsed.username is not None or parsed.password is not None:
            raise urllib.error.URLError("redirect target must not contain credentials")
        allowed, reason = host_allowed(parsed.hostname or "", self.allow_remote)
        if not allowed:
            raise urllib.error.URLError(f"redirect blocked: {reason}")
        redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
        if redirected is not None and not _same_origin(req.full_url, newurl):
            # The redirect left the origin the credentials were meant for.
            _drop_credentials(redirected)
        return redirected


def _check_connected_peer(sock: socket.socket | None, allow_remote: bool) -> None:
    """Validate the address we actually connected to.

    ``host_allowed`` checks the addresses a name resolves to, but the name is
    resolved again when the connection is made (DNS rebinding). Checking the
    peer of the live socket closes that gap.
    """
    if sock is None:
        raise OSError("no connected socket to verify")
    try:
        peer = str(sock.getpeername()[0]).split("%", 1)[0]
        ip = ipaddress.ip_address(peer)
    except (OSError, ValueError) as error:
        raise OSError("cannot verify the connected peer address") from error
    if _ip_is_blocked(ip, allow_remote):
        raise OSError(f"connected peer {ip} is blocked")


class _PeerCheckedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, *args: Any, allow_remote: bool = False, **kwargs: Any) -> None:
        self.allow_remote = allow_remote
        super().__init__(*args, **kwargs)

    def connect(self) -> None:
        super().connect()
        try:
            _check_connected_peer(self.sock, self.allow_remote)
        except OSError:
            self.close()
            raise


class _PeerCheckedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, *args: Any, allow_remote: bool = False, **kwargs: Any) -> None:
        self.allow_remote = allow_remote
        super().__init__(*args, **kwargs)

    def connect(self) -> None:
        # Check the TCP peer before the TLS handshake sends anything.
        http.client.HTTPConnection.connect(self)
        try:
            _check_connected_peer(self.sock, self.allow_remote)
        except OSError:
            self.close()
            raise
        server_hostname = self._tunnel_host or self.host
        self.sock = self._context.wrap_socket(self.sock, server_hostname=server_hostname)


class _PeerCheckedHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, allow_remote: bool) -> None:
        self.allow_remote = allow_remote
        super().__init__()

    def http_open(self, req):  # type: ignore[no-untyped-def]
        connection = partial(_PeerCheckedHTTPConnection, allow_remote=self.allow_remote)
        return self.do_open(connection, req)


class _PeerCheckedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, allow_remote: bool) -> None:
        self.allow_remote = allow_remote
        super().__init__()

    def https_open(self, req):  # type: ignore[no-untyped-def]
        connection = partial(_PeerCheckedHTTPSConnection, allow_remote=self.allow_remote)
        # HTTPSHandler already folded its hostname policy into self._context;
        # forwarding a separate check_hostname kwarg would reach the
        # connection factory and is not part of do_open's contract.
        return self.do_open(connection, req, context=self._context)


def _replay_opener(allow_remote: bool) -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(
        # Never let an environment proxy sidestep the address checks.
        urllib.request.ProxyHandler({}),
        _SafeRedirectHandler(allow_remote),
        _PeerCheckedHTTPHandler(allow_remote),
        _PeerCheckedHTTPSHandler(allow_remote),
    )


def _decompress_all(payload: bytes, wbits: int) -> bytes:
    """Decode every concatenated compressed member, bounded to MAX_RESPONSE_BODY.

    ``zlib.decompressobj`` stops at the end of one member and keeps the rest in
    ``unused_data``: a gzip body sent as several members (valid gzip) was
    truncated to its first member. Decode member after member until the input
    is spent or the output cap is reached.
    """
    output = bytearray()
    remaining = payload
    while remaining and len(output) < MAX_RESPONSE_BODY:
        decoder = zlib.decompressobj(wbits)
        output += decoder.decompress(remaining, MAX_RESPONSE_BODY - len(output))
        if len(output) >= MAX_RESPONSE_BODY:
            break
        if not decoder.eof:
            # A truncated member is a corrupt stream like any other.
            raise zlib.error("incomplete compressed stream")
        if decoder.unused_data == remaining:
            # A degenerate member that consumed nothing: stop, do not loop.
            break
        remaining = decoder.unused_data
    return bytes(output)


def _decode_content(payload: bytes, encoding: str | None) -> bytes:
    """Decode a compressed response body, bounded to MAX_RESPONSE_BODY.

    Unknown encodings and corrupt streams keep the original bytes; the
    response headers still describe what the server actually sent.
    """
    coding = (encoding or "").strip().lower()
    if coding in {"gzip", "x-gzip"}:
        try:
            return _decompress_all(payload, 16 + zlib.MAX_WBITS)
        except zlib.error:
            return payload
    if coding == "deflate":
        try:
            return _decompress_all(payload, zlib.MAX_WBITS)
        except zlib.error:
            pass
        try:
            # Some servers send raw deflate without the zlib wrapper.
            return _decompress_all(payload, -zlib.MAX_WBITS)
        except zlib.error:
            return payload
    return payload


def replay(
    record: RequestRecord,
    target: str,
    timeout: float = 10.0,
    allow_remote: bool = False,
    extra_headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    try:
        parsed = urlparse(target)
        # urlsplit() accepts a non-numeric or out-of-range port; only .port
        # raises, and such a target can never be reached.
        _ = parsed.port
    except ValueError:
        # An unbalanced IPv6 bracket (http://[::1) raises instead of parsing.
        return {"ok": False, "status": 0, "headers": {}, "body": "target must be http(s)"}
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return {"ok": False, "status": 0, "headers": {}, "body": "target must be http(s)"}
    if parsed.username is not None or parsed.password is not None:
        # urllib resolves the netloc as a host name, so userinfo can only
        # fail DNS after passing the host check: reject it up front instead.
        return {
            "ok": False,
            "status": 0,
            "headers": {},
            "body": "target must not contain credentials (user:pass@); send them as headers",
        }
    hostname = parsed.hostname or ""
    allowed, reason = host_allowed(hostname, allow_remote)
    if not allowed:
        return {
            "ok": False,
            "status": 0,
            "headers": {},
            "body": (
                reason
                or "replay is limited to localhost/private hosts "
                "(pass allow_remote to override public IPs; metadata stays blocked)"
            ),
        }
    problem = _timeout_problem(timeout)
    if problem is not None:
        return {"ok": False, "status": 0, "headers": {}, "body": problem}
    headers = {
        k: v
        for k, v in record.headers.items()
        if k.lower() not in HOP_BY_HOP and not k.lower().startswith(":")
    }
    if extra_headers:
        replaced = {key.lower() for key in extra_headers}
        headers = {key: value for key, value in headers.items() if key.lower() not in replaced}
        headers.update(extra_headers)
    opener = _replay_opener(allow_remote)
    try:
        # Encoding and Request building can fail on captured text that is not
        # UTF-8 encodable (lone surrogates from a hand-edited data file).
        data = record.body.encode("utf-8") if record.body else None
        request = urllib.request.Request(target, data=data, method=record.method, headers=headers)
        with opener.open(request, timeout=timeout) as response:
            payload = response.read(MAX_RESPONSE_BODY)
            return {
                "ok": True,
                "status": response.status,
                "headers": dict(response.headers.items()),
                "body": _decode_content(payload, response.headers.get("Content-Encoding")).decode(
                    "utf-8", errors="replace"
                ),
            }
    except urllib.error.HTTPError as error:
        status = error.code
        try:
            payload = error.read(MAX_RESPONSE_BODY)
            encoding = error.headers.get("Content-Encoding") if error.headers else None
            return {
                "ok": False,
                "status": status,
                "headers": dict(error.headers.items()) if error.headers else {},
                "body": _decode_content(payload, encoding).decode("utf-8", errors="replace"),
            }
        except (TimeoutError, OSError, http.client.HTTPException, ValueError) as read_error:
            # A stalled, reset, or garbage error response is a failed replay
            # like any other; it must not escape the library.
            logger.warning("replay failed for %s: %s", hostname, read_error)
            return {"ok": False, "status": status, "headers": {}, "body": "replay failed"}
        finally:
            # The body is capped, so a larger error response is not read to
            # the end: close the connection instead of leaving it to the GC.
            _close_quietly(error)
    except urllib.error.URLError as error:
        logger.warning("replay failed for %s: %s", hostname, error.reason)
        return {"ok": False, "status": 0, "headers": {}, "body": "replay failed"}
    except (TimeoutError, OSError, http.client.HTTPException, ValueError) as error:
        # Read-side failures (a target that stalls, resets, or sends garbage)
        # are not wrapped in URLError by urllib.
        logger.warning("replay failed for %s: %s", hostname, error)
        return {"ok": False, "status": 0, "headers": {}, "body": "replay failed"}


def pretty_json(text: str) -> str:
    try:
        return json.dumps(json.loads(text), indent=2)
    except Exception:
        return text
