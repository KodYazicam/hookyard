from __future__ import annotations

import pytest

from hookyard.client import origin


@pytest.mark.parametrize(
    ("left", "right"),
    [
        ("http://127.0.0.1:4242/a", "http://127.0.0.1:4242/b"),
        ("HTTP://Example.COM", "http://example.com:80/path"),
        ("https://example.com", "https://example.com:443"),
        ("http://[::1]:4242", "http://[::1]:4242/x"),
    ],
)
def test_origin_is_normalized(left: str, right: str) -> None:
    assert origin(left) == origin(right)


@pytest.mark.parametrize(
    ("left", "right"),
    [
        ("http://127.0.0.1:4242", "http://127.0.0.1:4243"),
        ("http://127.0.0.1", "https://127.0.0.1"),
        ("http://127.0.0.1", "http://localhost"),
    ],
)
def test_origin_distinguishes_hosts_ports_and_schemes(left: str, right: str) -> None:
    assert origin(left) != origin(right)


@pytest.mark.parametrize(
    "url",
    [
        "",
        "ftp://example.com",
        "http://",
        "http://127.0.0.1:notaport",
        "http://127.0.0.1:99999",
        "http://[::1",
    ],
)
def test_origin_rejects_unusable_urls(url: str) -> None:
    assert origin(url) is None
