from __future__ import annotations

import pytest

from linux_mcp.config import Settings


def test_defaults_bind_to_local_port_5000(monkeypatch):
    monkeypatch.delenv("MCP_HOST", raising=False)
    monkeypatch.delenv("MCP_PORT", raising=False)
    settings = Settings.from_env()
    assert settings.mcp_host == "127.0.0.1"
    assert settings.mcp_port == 5000


def test_remote_validation_requires_https(monkeypatch):
    monkeypatch.setenv("MCP_PUBLIC_URL", "http://linux-mcp.example.com")
    monkeypatch.setenv("OAUTH_OWNER_PASSWORD", "a-long-owner-passphrase")
    settings = Settings.from_env()
    with pytest.raises(ValueError, match="https"):
        settings.validate_http()


def test_remote_validation_requires_owner_password(monkeypatch):
    monkeypatch.setenv("MCP_PUBLIC_URL", "https://linux-mcp.example.com")
    monkeypatch.setenv("OAUTH_OWNER_PASSWORD", "short")
    settings = Settings.from_env()
    with pytest.raises(ValueError, match="16 characters"):
        settings.validate_http()
