"""Asynchronous Bash execution with bounded output, timeout and metadata-only audit."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import signal
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


def _append_audit(path: Path, event: dict[str, Any]) -> bool:
    """Append one metadata-only audit event with owner-only file permissions."""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_WRONLY | os.O_APPEND | os.O_CREAT
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(path, flags, 0o600)
        try:
            os.fchmod(fd, 0o600)
            payload = (json.dumps(event, separators=(",", ":")) + "\n").encode()
            os.write(fd, payload)
        finally:
            os.close(fd)
        return True
    except OSError:
        logger.exception("Could not write the Linux MCP command audit event.")
        return False


def _decode_bounded(
    stdout: bytes, stderr: bytes, max_output_bytes: int
) -> tuple[str, str, bool]:
    combined_size = len(stdout) + len(stderr)
    remaining = max_output_bytes
    stdout_part = stdout[:remaining]
    remaining -= len(stdout_part)
    stderr_part = stderr[:remaining]
    truncated = combined_size > max_output_bytes
    return (
        stdout_part.decode("utf-8", errors="replace"),
        stderr_part.decode("utf-8", errors="replace"),
        truncated,
    )


async def execute_command(
    command: str,
    *,
    working_directory: str,
    timeout_seconds: int,
    shell_path: str,
    max_timeout_seconds: int,
    max_command_length: int,
    max_output_bytes: int,
    audit_path: Path,
) -> dict[str, Any]:
    """Execute a caller-supplied Bash command as the service OS user.

    This is intentionally unrestricted command execution, not a sandbox. Access is
    controlled by the remote OAuth layer and by the account running this service.
    """
    if not isinstance(command, str) or not command.strip():
        raise ValueError("command must be a non-empty string.")
    if len(command) > max_command_length:
        raise ValueError(f"command exceeds MAX_COMMAND_LENGTH ({max_command_length}).")
    if not 1 <= timeout_seconds <= max_timeout_seconds:
        raise ValueError(
            f"timeout_seconds must be between 1 and {max_timeout_seconds}."
        )

    requested_cwd = working_directory.strip() or os.getcwd()
    cwd = Path(requested_cwd).expanduser().resolve(strict=True)
    if not cwd.is_dir():
        raise ValueError(f"working_directory is not a directory: {cwd}")

    started = time.monotonic()
    command_hash = hashlib.sha256(command.encode("utf-8")).hexdigest()
    process = await asyncio.create_subprocess_exec(
        shell_path,
        "-lc",
        command,
        cwd=str(cwd),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        start_new_session=True,
    )
    communicate_task = asyncio.create_task(process.communicate())
    timed_out = False

    try:
        stdout, stderr = await asyncio.wait_for(
            asyncio.shield(communicate_task), timeout=timeout_seconds
        )
    except asyncio.TimeoutError:
        timed_out = True
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            stdout, stderr = await asyncio.wait_for(
                asyncio.shield(communicate_task), timeout=5
            )
        except asyncio.TimeoutError:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            stdout, stderr = await communicate_task
    except asyncio.CancelledError:
        # A disconnected MCP client must not leave a root shell running.
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            await asyncio.wait_for(asyncio.shield(communicate_task), timeout=5)
        except asyncio.TimeoutError:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            await communicate_task
        raise

    duration = round(time.monotonic() - started, 3)
    stdout_text, stderr_text, truncated = _decode_bounded(
        stdout, stderr, max_output_bytes
    )
    event = {
        "timestamp": datetime.now(UTC).isoformat(),
        "os_user": os.getenv("USER", str(os.getuid())),
        "working_directory": str(cwd),
        "command_sha256": command_hash,
        "exit_code": process.returncode,
        "timed_out": timed_out,
        "duration_seconds": duration,
        "stdout_bytes": len(stdout),
        "stderr_bytes": len(stderr),
        "output_truncated": truncated,
    }
    audit_logged = _append_audit(audit_path, event)

    return {
        "exit_code": process.returncode,
        "stdout": stdout_text,
        "stderr": stderr_text,
        "timed_out": timed_out,
        "duration_seconds": duration,
        "output_truncated": truncated,
        "audit_logged": audit_logged,
        "command_sha256": command_hash,
    }
