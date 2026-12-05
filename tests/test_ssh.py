from __future__ import annotations

import asyncio
import shlex
from pathlib import Path

import pytest

from linux_mcp.config import Settings
from linux_mcp.ssh_client import _capture_stream, _prepare_file_batch, build_remote_command


def test_remote_command_quotes_directory_and_script():
    command = "printf '%s' 'hello; touch /tmp/should-not-run'"
    actual = build_remote_command(command, "/var/www/site with spaces")
    assert actual == (
        f"cd -- {shlex.quote('/var/www/site with spaces')} && "
        f"exec /bin/bash -c {shlex.quote(command)}"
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
    monkeypatch.delenv("MAX_FILE_BYTES", raising=False)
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



def test_prepare_file_batch_accepts_multiple_files_and_defaults_mode(tmp_path, monkeypatch):
    settings = make_settings(tmp_path, monkeypatch)
    prepared = _prepare_file_batch(
        [
            {"path": "/srv/app/main.py", "content": "print('hello')"},
            {"path": "/srv/app/config.py", "content": "DEBUG = False", "file_mode": 0o600},
        ],
        settings,
    )

    assert [item["path"] for item in prepared] == [
        "/srv/app/main.py",
        "/srv/app/config.py",
    ]
    assert prepared[0]["file_mode"] == 0o644
    assert prepared[1]["file_mode"] == 0o600
    assert prepared[0]["content"] == b"print('hello')"
    assert all(item["temporary_path"].endswith(".tmp") for item in prepared)


def test_prepare_file_batch_rejects_duplicate_normalized_paths(tmp_path, monkeypatch):
    settings = make_settings(tmp_path, monkeypatch)
    with pytest.raises(ValueError, match="Duplicate target path"):
        _prepare_file_batch(
            [
                {"path": "/srv/app/main.py", "content": "first"},
                {"path": "/srv/app/../app/main.py", "content": "second"},
            ],
            settings,
        )


def test_prepare_file_batch_accepts_fifty_files(tmp_path, monkeypatch):
    settings = make_settings(tmp_path, monkeypatch)
    files = [
        {"path": f"/srv/app/file-{index}.txt", "content": "x"}
        for index in range(50)
    ]
    assert len(_prepare_file_batch(files, settings)) == 50


def test_prepare_file_batch_rejects_more_than_fifty_files(tmp_path, monkeypatch):
    settings = make_settings(tmp_path, monkeypatch)
    files = [
        {"path": f"/srv/app/file-{index}.txt", "content": "x"}
        for index in range(51)
    ]
    with pytest.raises(ValueError, match="at most 50 files"):
        _prepare_file_batch(files, settings)


def test_default_file_limit_is_two_mib(tmp_path, monkeypatch):
    settings = make_settings(tmp_path, monkeypatch)
    assert settings.max_file_bytes == 2 * 1024 * 1024


def test_prepare_file_batch_accepts_two_mib_file(tmp_path, monkeypatch):
    settings = make_settings(tmp_path, monkeypatch)
    content = "x" * (2 * 1024 * 1024)
    prepared = _prepare_file_batch(
        [{"path": "/srv/app/large.txt", "content": content}],
        settings,
    )
    assert len(prepared[0]["content"]) == 2 * 1024 * 1024


def test_prepare_file_batch_rejects_file_over_two_mib(tmp_path, monkeypatch):
    settings = make_settings(tmp_path, monkeypatch)
    content = "x" * (2 * 1024 * 1024 + 1)
    with pytest.raises(ValueError, match="MAX_FILE_BYTES"):
        _prepare_file_batch(
            [{"path": "/srv/app/too-large.txt", "content": content}],
            settings,
        )


def test_prepare_file_batch_accepts_exactly_twenty_mib(tmp_path, monkeypatch):
    settings = make_settings(tmp_path, monkeypatch)
    content = "x" * (2 * 1024 * 1024)
    files = [
        {"path": f"/srv/app/file-{index}.txt", "content": content}
        for index in range(10)
    ]
    prepared = _prepare_file_batch(files, settings)
    assert sum(len(item["content"]) for item in prepared) == 20 * 1024 * 1024


def test_prepare_file_batch_rejects_total_size_over_twenty_mib(tmp_path, monkeypatch):
    settings = make_settings(tmp_path, monkeypatch)
    content = "x" * (2 * 1024 * 1024)
    files = [
        {"path": f"/srv/app/file-{index}.txt", "content": content}
        for index in range(10)
    ]
    files.append({"path": "/srv/app/extra.txt", "content": "x"})
    with pytest.raises(ValueError, match="20 MiB"):
        _prepare_file_batch(files, settings)
