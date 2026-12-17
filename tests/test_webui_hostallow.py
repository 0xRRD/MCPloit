"""Anti DNS-rebinding host allowlist: localhost by default; MCPLOIT_UI_ALLOWED_HOSTS opt-in."""
import os

from mcploit.webui import host_allowed


def test_localhost_allowed_by_default():
    assert host_allowed("127.0.0.1:8000")
    assert host_allowed("localhost:8000")
    assert host_allowed("")  # missing Host header (same-origin fetch)


def test_external_ip_rejected_by_default(monkeypatch):
    monkeypatch.delenv("MCPLOIT_UI_ALLOWED_HOSTS", raising=False)
    assert not host_allowed("192.0.2.5:8000")
    assert not host_allowed("evil.example.com")


def test_env_allowlist_permits_specific_ip(monkeypatch):
    monkeypatch.setenv("MCPLOIT_UI_ALLOWED_HOSTS", "192.0.2.5, 10.0.0.9")
    assert host_allowed("192.0.2.5:8000")
    assert host_allowed("10.0.0.9")
    assert host_allowed("127.0.0.1:8000")      # localhost still allowed
    assert not host_allowed("10.9.9.9:8000")   # not in the list -> still rejected
