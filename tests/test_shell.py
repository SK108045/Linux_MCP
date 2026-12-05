from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from linux_mcp.shell import execute_command


def run(command: str, tmp_path: Path, **overrides):
    options = {
        "working_directory": str(tmp_path),
        "timeout_seconds": 5,
        "shell_path": "/bin/bash",
        "max_timeout_seconds": 10,
        "max_command_length": 1000,
        "max_output_bytes": 1024,
        "audit_path": tmp_path / "data" / "audit.jsonl",
    }
    options.update(overrides)
    return asyncio.run(execute_command(command, **options))


def test_command_returns_stdout_and_exit_code(tmp_path: Path):
    result = run("printf 'hello linux'", tmp_path)
    assert result["stdout"] == "hello linux"
    assert result["exit_code"] == 0
    assert result["timed_out"] is False
    assert result["audit_logged"] is True


def test_nonzero_exit_code_is_returned(tmp_path: Path):
    result = run("printf 'bad' >&2; exit 7", tmp_path)
    assert result["stderr"] == "bad"
    assert result["exit_code"] == 7


def test_output_is_truncated(tmp_path: Path):
    result = run("head -c 5000 /dev/zero | tr '\\\\0' x", tmp_path, max_output_bytes=100)
    assert len(result["stdout"].encode()) == 100
    assert result["output_truncated"] is True


def test_timeout_terminates_process_group(tmp_path: Path):
    result = run("sleep 10", tmp_path, timeout_seconds=1)
    assert result["timed_out"] is True
    assert result["exit_code"] is not None


def test_audit_does_not_store_raw_command(tmp_path: Path):
    secret_command = "printf PRIVATE_COMMAND_CONTENT"
    result = run(secret_command, tmp_path)
    audit = (tmp_path / "data" / "audit.jsonl").read_text()
    event = json.loads(audit.strip())
    assert result["command_sha256"] == event["command_sha256"]
    assert "PRIVATE_COMMAND_CONTENT" not in audit
    assert event["exit_code"] == 0


def test_invalid_working_directory_fails(tmp_path: Path):
    with pytest.raises(FileNotFoundError):
        run("pwd", tmp_path, working_directory=str(tmp_path / "missing"))


def test_command_length_is_enforced(tmp_path: Path):
    with pytest.raises(ValueError, match="MAX_COMMAND_LENGTH"):
        run("x" * 20, tmp_path, max_command_length=10)
