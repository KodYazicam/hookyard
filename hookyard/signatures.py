from __future__ import annotations

import base64
import hashlib
import hmac
import time


def _eq(left: str, right: str) -> bool:
    if len(left) != len(right):
        return False
    if not (left.isascii() and right.isascii()):
        # hmac.compare_digest raises TypeError for non-ASCII str values, and a
        # signature is ASCII by definition: a non-ASCII header is simply invalid.
        return False
    return hmac.compare_digest(left, right)


def _fresh(timestamp: int, tolerance: int) -> bool:
    """Whether a unix timestamp is within ``tolerance`` seconds of now.

    Compared as integers: a header may carry a timestamp far outside the
    float range, and that must simply fail the check instead of raising
    OverflowError while the webhook is being captured.
    """
    return abs(int(time.time()) - timestamp) <= tolerance


def verify_github(body: bytes, signature_header: str | None, secret: str) -> bool:
    if not signature_header or not secret:
        return False
    digest = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    expected = f"sha256={digest}"
    return _eq(expected, signature_header)


def verify_stripe(
    body: bytes,
    signature_header: str | None,
    secret: str,
    tolerance: int = 300,
) -> bool:
    if not signature_header or not secret:
        return False
    timestamp = None
    signatures: list[str] = []
    for item in signature_header.split(","):
        if "=" not in item:
            continue
        key, value = item.strip().split("=", 1)
        if key == "t":
            timestamp = value
        elif key == "v1":
            signatures.append(value)
    if not timestamp or not signatures:
        return False
    try:
        ts = int(timestamp)
    except ValueError:
        return False
    if not _fresh(ts, tolerance):
        return False
    signed = f"{timestamp}.".encode() + body
    digest = hmac.new(secret.encode(), signed, hashlib.sha256).hexdigest()
    return any(_eq(digest, signature) for signature in signatures)


def verify_slack(
    body: bytes,
    timestamp: str | None,
    signature: str | None,
    secret: str,
    tolerance: int = 300,
) -> bool:
    if not timestamp or not signature or not secret:
        return False
    try:
        ts = int(timestamp)
    except ValueError:
        return False
    if not _fresh(ts, tolerance):
        return False
    basestring = b"v0:" + timestamp.encode("utf-8") + b":" + body
    digest = "v0=" + hmac.new(secret.encode(), basestring, hashlib.sha256).hexdigest()
    return _eq(digest, signature)


def verify_discord(
    body: bytes,
    signature: str | None,
    timestamp: str | None,
    public_key_hex: str,
) -> bool:
    """Ed25519 verification. Returns False when pynacl is missing or the key is invalid."""
    if not signature or not timestamp or not public_key_hex:
        return False
    try:
        from nacl.exceptions import BadSignatureError  # type: ignore
        from nacl.signing import VerifyKey  # type: ignore
    except ImportError:
        return False
    try:
        key = VerifyKey(bytes.fromhex(public_key_hex))
        key.verify(timestamp.encode() + body, bytes.fromhex(signature))
        return True
    except (ValueError, BadSignatureError):
        return False


def verify_hmac(body: bytes, signature: str | None, secret: str) -> bool:
    """Raw HMAC-SHA256 over the body. Accepts a hex or base64 digest of the
    same MAC, so plain X-Signature services and Shopify-style
    X-Shopify-Hmac-SHA256 headers both verify."""
    if not signature or not secret:
        return False
    sig = signature.strip()
    if not sig.isascii():
        return False
    digest = hmac.new(secret.encode(), body, hashlib.sha256).digest()
    return _eq(digest.hex(), sig) or _eq(base64.b64encode(digest).decode(), sig)


SIGN_PROVIDERS = {"github", "stripe", "slack", "hmac"}
_MISSING_SECRET = {
    "github": "github secret is not configured; pass --github-secret or HOOKYARD_GITHUB_SECRET",
    "stripe": "stripe secret is not configured; pass --stripe-secret or HOOKYARD_STRIPE_SECRET",
    "slack": "slack secret is not configured; pass --slack-secret or HOOKYARD_SLACK_SECRET",
    "hmac": "hmac secret is not configured; pass --hmac-secret or HOOKYARD_HMAC_SECRET",
}


def sign_github(body: bytes, secret: str, timestamp: float | None = None) -> dict[str, str]:
    if not secret:
        raise ValueError(_MISSING_SECRET["github"])
    digest = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return {"X-Hub-Signature-256": f"sha256={digest}"}


def sign_stripe(body: bytes, secret: str, timestamp: float | None = None) -> dict[str, str]:
    if not secret:
        raise ValueError(_MISSING_SECRET["stripe"])
    ts = str(int(timestamp if timestamp is not None else time.time()))
    digest = hmac.new(secret.encode(), f"{ts}.".encode() + body, hashlib.sha256).hexdigest()
    return {"Stripe-Signature": f"t={ts},v1={digest}"}


def sign_slack(body: bytes, secret: str, timestamp: float | None = None) -> dict[str, str]:
    if not secret:
        raise ValueError(_MISSING_SECRET["slack"])
    ts = str(int(timestamp if timestamp is not None else time.time()))
    basestring = b"v0:" + ts.encode() + b":" + body
    digest = "v0=" + hmac.new(secret.encode(), basestring, hashlib.sha256).hexdigest()
    return {"X-Slack-Request-Timestamp": ts, "X-Slack-Signature": digest}


def sign_hmac(body: bytes, secret: str, header: str = "x-signature") -> dict[str, str]:
    if not secret:
        raise ValueError(_MISSING_SECRET["hmac"])
    digest = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return {header: digest}


def sign_replay(
    provider: str,
    body: bytes,
    secret: str,
    hmac_header: str = "x-signature",
) -> dict[str, str]:
    """Return fresh signature headers for a replay preset."""
    if provider == "github":
        return sign_github(body, secret)
    if provider == "stripe":
        return sign_stripe(body, secret)
    if provider == "slack":
        return sign_slack(body, secret)
    if provider == "hmac":
        return sign_hmac(body, secret, hmac_header)
    raise ValueError(f"unsupported sign provider {provider!r}")


def inspect_headers(
    body: bytes,
    headers: dict[str, str],
    secrets: dict[str, str],
    hmac_header: str = "x-signature",
) -> dict[str, bool]:
    lower = {k.lower(): v for k, v in headers.items()}
    result: dict[str, bool] = {}
    if "github" in secrets:
        result["github"] = verify_github(body, lower.get("x-hub-signature-256"), secrets["github"])
    if "stripe" in secrets:
        result["stripe"] = verify_stripe(body, lower.get("stripe-signature"), secrets["stripe"])
    if "slack" in secrets:
        result["slack"] = verify_slack(
            body,
            lower.get("x-slack-request-timestamp"),
            lower.get("x-slack-signature"),
            secrets["slack"],
        )
    if "discord" in secrets:
        result["discord"] = verify_discord(
            body,
            lower.get("x-signature-ed25519"),
            lower.get("x-signature-timestamp"),
            secrets["discord"],
        )
    if "hmac" in secrets:
        result["hmac"] = verify_hmac(body, lower.get(hmac_header.lower()), secrets["hmac"])
    return result
