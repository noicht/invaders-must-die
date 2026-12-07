"""Tests for reverse-DNS resolution helpers."""

from imd.hostname import _sanitize, resolve_hostname


def test_sanitize_strips_and_caps():
    assert _sanitize("  host.example.com  ") == "host.example.com"
    assert _sanitize("a" * 300) == "a" * 253
    assert _sanitize("bad\x00name\x7f") == "bad?name?"
    assert _sanitize("   ") is None
    assert _sanitize("") is None


def test_resolve_hostname_invalid_ip_returns_none():
    assert resolve_hostname("999.999.999.999", timeout=1.0) is None
    assert resolve_hostname("not-an-ip", timeout=1.0) is None
