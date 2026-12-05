from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from linux_mcp.config import Settings
from linux_mcp.ssh_client import _capture_stream, build_remote_command


def test_remote_command_quotes_directory_and_script():
    command = "printf '%s' 'hello; touch /tmp/should-not-run'"
    actual = build_remote_command(command, "/var/www/site with spaces")
    assert actual == (
        "cd -- '/var/www/site with spaces' && "
        "exec /bin/bash -c 'printf '%s' '\"'\"'hello; touch /tmp/should-not-run'\"'\"''"
    )


def test_output_reader_enforces_shared_budget():
    async def run():
        reader = asyncio.StreamReader()
        budget = {"remaining": 5, "truncated": False}
        task = asyncio.create_task(_capture_stream(reader, budget))
        reader.feed_data(b"123456")
        reader.feed_eof()
        return await task, budget

    (result, budget) = asyncio.run(run())
    data, total = result
    assert data == b"12345"
    assert total == 6
    assert budget["remaining"] == 0
    assert budget["truncated"] is True


def make_settings(tmp_path: Path, monkeypatch) -> Settings:
    key = tmp_path / "id_ed25519"
    known_hosts = tmp_path / "known_hosts"
    key.write_text("fake key content")
    key.chmod(0o600)
    known_hosts.write_text("127.0.0.1 ssh-ed25519 AAAATEST")
    monkeypatch.setenv("MCP_PUBLIC_URL", "https://linux-mcp.example.com")
    monkeypatch.setenv("MCP_ALLOWED_HOSTS", "linux-mcp.example.com")
    monkeypatch.setenv("OAUTH_OWNER_PASSWORD", "this-is-a-long-owner-passphrase")
    monkeypatch.setenv("SSH_KEY_PATH", str(key))
    monkeypatch.setenv("SSH_KNOWN_HOSTS_PATH", str(known_hosts))
    monkeypatch.setenv("OAUTH_DB_PATH", str(tmp_path / "oauth.sqlite3"))
    monkeypatch.setenv("COMMAND_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    return Settings.from_env()


def test_remote_settings_validate_with_private_key_and_known_hosts(tmp_path, monkeypatch):
    settings = make_settings(tmp_path, monkeypatch)
    settings.validate_http()
    assert settings.ssh_host == "127.0.0.1"
    assert settings.ssh_username == "root"


def test_private_key_with_open_permissions_is_rejected(tmp_path, monkeypatch):
    settings = make_settings(tmp_path, monkeypatch)
    settings.ssh_key_path.chmod(0o644)
    with pytest.raises(ValueError, match="permissions are too open"):
        settings.validate_http()


def test_missing_known_hosts_is_rejected(tmp_path, monkeypatch):
    settings = make_settings(tmp_path, monkeypatch)
    settings.ssh_known_hosts_path.unlink()
    with pytest.raises(ValueError, match="known_hosts file does not exist"):
        settings.validate_http()
