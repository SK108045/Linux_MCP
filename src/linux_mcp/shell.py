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


async def _capture_stream(
    stream: asyncio.StreamReader,
    budget: dict[str, Any],
    budget_lock: asyncio.Lock,
) -> tuple[bytes, int]:
    """Drain a subprocess pipe while retaining no more than the shared output budget."""
    retained: list[bytes] = []
    total_bytes = 0

    while chunk := await stream.read(65536):
        total_bytes += len(chunk)
        async with budget_lock:
            keep = min(len(chunk), budget["remaining"])
            budget["remaining"] -= keep
            if keep < len(chunk):
                budget["truncated"] = True
        if keep:
            retained.append(chunk[:keep])

    return b"".join(retained), total_bytes


async def _terminate_process_group(
    process: asyncio.subprocess.Process,
    wait_task: asyncio.Task[int],
) -> None:
    """Terminate the shell and descendants, escalating if SIGTERM is ignored."""
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass

    try:
        await asyncio.wait_for(asyncio.shield(wait_task), timeout=5)
    except TimeoutError:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        await wait_task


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
    Output is bounded while it is captured, to avoid buffering arbitrarily large output.
    """
    if not isinstance(command, str) or not command.strip():
        raise ValueError("command must be a non-empty string.")
    if len(command) > max_command_length:
        raise ValueError(f"command exceeds MAX_COMMAND_LENGTH ({max_command_length}).")
    if not 1 <= timeout_seconds <= max_timeout_seconds:
        raise ValueError(
            f"timeout_seconds must be between 1 and {max_timeout_seconds}."
        )
    if max_output_bytes < 1:
        raise ValueError("MAX_OUTPUT_BYTES must be at least 1.")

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
    assert process.stdout is not None
    assert process.stderr is not None

    budget: dict[str, Any] = {"remaining": max_output_bytes, "truncated": False}
    budget_lock = asyncio.Lock()
    stdout_task = asyncio.create_task(_capture_stream(process.stdout, budget, budget_lock))
    stderr_task = asyncio.create_task(_capture_stream(process.stderr, budget, budget_lock))
    wait_task = asyncio.create_task(process.wait())
    timed_out = False

    try:
        await asyncio.wait_for(asyncio.shield(wait_task), timeout=timeout_seconds)
    except TimeoutError:
        timed_out = True
        await _terminate_process_group(process, wait_task)
    except asyncio.CancelledError:
        # A disconnected MCP client must not leave a root shell running.
        await _terminate_process_group(process, wait_task)
        await asyncio.gather(stdout_task, stderr_task, return_exceptions=True)
        raise

    # A background child can inherit the pipes even after Bash exits. Give it a
    # short grace period, then stop remaining descendants so the MCP call can return.
    try:
        stdout, stderr = await asyncio.wait_for(
            asyncio.gather(stdout_task, stderr_task), timeout=5
        )
    except TimeoutError:
        await _terminate_process_group(process, wait_task)
        stdout, stderr = await asyncio.gather(stdout_task, stderr_task)

    duration = round(time.monotonic() - started, 3)
    stdout_bytes, stdout_total = stdout
    stderr_bytes, stderr_total = stderr
    stdout_text = stdout_bytes.decode("utf-8", errors="replace")
    stderr_text = stderr_bytes.decode("utf-8", errors="replace")
    output_truncated = bool(budget["truncated"])

    event = {
        "timestamp": datetime.now(UTC).isoformat(),
        "os_user": os.getenv("USER", str(os.getuid())),
        "working_directory": str(cwd),
        "command_sha256": command_hash,
        "exit_code": process.returncode,
        "timed_out": timed_out,
        "duration_seconds": duration,
        "stdout_bytes": stdout_total,
        "stderr_bytes": stderr_total,
        "output_truncated": output_truncated,
    }
    audit_logged = _append_audit(audit_path, event)

    return {
        "exit_code": process.returncode,
        "stdout": stdout_text,
        "stderr": stderr_text,
        "timed_out": timed_out,
        "duration_seconds": duration,
        "output_truncated": output_truncated,
        "audit_logged": audit_logged,
        "command_sha256": command_hash,
    }
