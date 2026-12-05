"""SSH transport for remote shell and SFTP-based coding-agent file operations."""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import posixpath
import shlex
import stat
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import asyncssh

from .config import Settings

logger = logging.getLogger(__name__)

MAX_BATCH_FILES = 50
MAX_BATCH_TOTAL_BYTES = 20 * 1024 * 1024


@asynccontextmanager
async def open_ssh(settings: Settings) -> AsyncIterator[asyncssh.SSHClientConnection]:
    """Open an SSH session with an explicit identity and strict host-key checking."""
    async with asyncssh.connect(
        settings.ssh_host,
        port=settings.ssh_port,
        username=settings.ssh_username,
        client_keys=[str(settings.ssh_key_path)],
        passphrase=settings.ssh_key_passphrase or None,
        known_hosts=str(settings.ssh_known_hosts_path),
        connect_timeout=settings.ssh_connect_timeout_seconds,
        login_timeout=settings.ssh_connect_timeout_seconds,
    ) as connection:
        yield connection


def build_remote_command(command: str, working_directory: str) -> str:
    """Quote cwd and command independently before sending them to the remote shell."""
    return (
        f"cd -- {shlex.quote(working_directory)} && "
        f"exec /bin/bash -c {shlex.quote(command)}"
    )


def _append_audit(path: Path, event: dict[str, Any]) -> bool:
    """Append command metadata only. Never persist command text or output."""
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
        logger.exception("Could not write the SSH MCP command audit event.")
        return False


async def _capture_stream(
    stream: asyncio.StreamReader, budget: dict[str, Any]
) -> tuple[bytes, int]:
    retained: list[bytes] = []
    total_bytes = 0

    while chunk := await stream.read(65536):
        total_bytes += len(chunk)
        keep = min(len(chunk), budget["remaining"])
        budget["remaining"] -= keep
        if keep < len(chunk):
            budget["truncated"] = True
        if keep:
            retained.append(chunk[:keep])

    return b"".join(retained), total_bytes


async def _stop_remote_process(
    process: asyncssh.SSHClientProcess[bytes],
    wait_task: asyncio.Task[None],
) -> None:
    """Ask the remote process to stop, escalating from TERM to KILL."""
    for stop_method in (process.terminate, process.kill):
        try:
            stop_method()
        except (OSError, asyncssh.Error):
            pass
        try:
            await asyncio.wait_for(asyncio.shield(wait_task), timeout=4)
            return
        except TimeoutError:
            continue

    # Close the SSH channel if the remote side doesn't complete the signal request.
    # OpenSSH may not be able to deliver channel signals to every command wrapper.
    process.close()
    try:
        await asyncio.wait_for(asyncio.shield(wait_task), timeout=2)
    except TimeoutError:
        logger.warning("Remote SSH command channel did not close after timeout.")


async def execute_remote_command(
    command: str,
    *,
    working_directory: str,
    timeout_seconds: int,
    settings: Settings,
) -> dict[str, Any]:
    """Run an unrestricted command on the SSH target and return bounded output."""
    if not isinstance(command, str) or not command.strip():
        raise ValueError("command must be a non-empty string.")
    if len(command) > settings.max_command_length:
        raise ValueError(
            f"command exceeds MAX_COMMAND_LENGTH ({settings.max_command_length})."
        )
    if not 1 <= timeout_seconds <= settings.command_max_timeout_seconds:
        raise ValueError(
            "timeout_seconds must be between 1 and "
            f"{settings.command_max_timeout_seconds}."
        )

    cwd = working_directory.strip() or settings.default_working_directory
    remote_command = build_remote_command(command, cwd)
    command_hash = hashlib.sha256(command.encode("utf-8")).hexdigest()
    started = time.monotonic()
    budget: dict[str, Any] = {
        "remaining": settings.max_output_bytes,
        "truncated": False,
    }

    async with open_ssh(settings) as connection:
        async with connection.create_process(remote_command, encoding=None) as process:
            assert process.stdout is not None
            assert process.stderr is not None
            stdout_task = asyncio.create_task(_capture_stream(process.stdout, budget))
            stderr_task = asyncio.create_task(_capture_stream(process.stderr, budget))
            wait_task = asyncio.create_task(process.wait_closed())
            timed_out = False

            try:
                await asyncio.wait_for(
                    asyncio.shield(wait_task), timeout=timeout_seconds
                )
            except TimeoutError:
                timed_out = True
                await _stop_remote_process(process, wait_task)
            except asyncio.CancelledError:
                await _stop_remote_process(process, wait_task)
                await asyncio.gather(stdout_task, stderr_task, return_exceptions=True)
                raise

            read_task = asyncio.gather(stdout_task, stderr_task)
            try:
                stdout_result, stderr_result = await asyncio.wait_for(
                    asyncio.shield(read_task), timeout=5
                )
            except TimeoutError:
                await _stop_remote_process(process, wait_task)
                stdout_result, stderr_result = await read_task

            exit_code = process.exit_status
            exit_signal = process.exit_signal

    duration = round(time.monotonic() - started, 3)
    stdout_bytes, stdout_total = stdout_result
    stderr_bytes, stderr_total = stderr_result
    audit_logged = _append_audit(
        settings.command_audit_log,
        {
            "timestamp": datetime.now(UTC).isoformat(),
            "ssh_host": settings.ssh_host,
            "ssh_user": settings.ssh_username,
            "working_directory": cwd,
            "command_sha256": command_hash,
            "exit_code": exit_code,
            "exit_signal": exit_signal,
            "timed_out": timed_out,
            "duration_seconds": duration,
            "stdout_bytes": stdout_total,
            "stderr_bytes": stderr_total,
            "output_truncated": budget["truncated"],
        },
    )

    return {
        "ssh_target": f"{settings.ssh_username}@{settings.ssh_host}:{settings.ssh_port}",
        "exit_code": exit_code,
        "exit_signal": exit_signal,
        "stdout": stdout_bytes.decode("utf-8", errors="replace"),
        "stderr": stderr_bytes.decode("utf-8", errors="replace"),
        "timed_out": timed_out,
        "duration_seconds": duration,
        "output_truncated": budget["truncated"],
        "audit_logged": audit_logged,
        "command_sha256": command_hash,
    }


async def read_remote_file(
    path: str, *, max_bytes: int, settings: Settings
) -> dict[str, Any]:
    if not path.strip():
        raise ValueError("path is required.")
    if not 1 <= max_bytes <= settings.max_file_bytes:
        raise ValueError(f"max_bytes must be between 1 and {settings.max_file_bytes}.")

    async with open_ssh(settings) as connection:
        async with connection.start_sftp_client() as sftp:
            attrs = await sftp.stat(path)
            size = attrs.size or 0
            async with sftp.open(path, "rb") as remote_file:
                data = await remote_file.read(max_bytes + 1)

    truncated = len(data) > max_bytes or size > max_bytes
    data = data[:max_bytes]
    return {
        "path": path,
        "content": data.decode("utf-8", errors="replace"),
        "bytes_read": len(data),
        "file_size": size,
        "truncated": truncated,
    }


async def write_remote_file(
    path: str,
    content: str,
    *,
    file_mode: int,
    create_parents: bool,
    settings: Settings,
) -> dict[str, Any]:
    if not path.strip():
        raise ValueError("path is required.")
    if not 0 <= file_mode <= 0o7777:
        raise ValueError("file_mode must be a valid POSIX permission mode.")
    data = content.encode("utf-8")
    if len(data) > settings.max_file_bytes:
        raise ValueError(
            f"content exceeds MAX_FILE_BYTES ({settings.max_file_bytes})."
        )

    parent = posixpath.dirname(path) or "."
    temporary_path = f"{path}.linux-mcp-{os.urandom(8).hex()}.tmp"
    async with open_ssh(settings) as connection:
        async with connection.start_sftp_client() as sftp:
            if create_parents:
                await sftp.makedirs(parent, exist_ok=True)
            try:
                async with sftp.open(temporary_path, "wb") as remote_file:
                    await remote_file.write(data)
                    await remote_file.chmod(file_mode)
                # OpenSSH SFTP supports this atomic overwrite extension.
                await sftp.posix_rename(temporary_path, path)
            except Exception:
                try:
                    await sftp.remove(temporary_path)
                except (OSError, asyncssh.Error):
                    pass
                raise

    return {
        "path": path,
        "bytes_written": len(data),
        "file_mode": oct(file_mode),
        "created_parent_directories": create_parents,
    }


def _prepare_file_batch(
    files: list[dict[str, Any]], settings: Settings
) -> list[dict[str, Any]]:
    """Validate a bounded batch of UTF-8 file replacements before opening SSH."""
    if not isinstance(files, list) or not files:
        raise ValueError("files must be a non-empty list.")
    if len(files) > MAX_BATCH_FILES:
        raise ValueError(f"A batch can contain at most {MAX_BATCH_FILES} files.")

    prepared: list[dict[str, Any]] = []
    seen_paths: set[str] = set()
    total_bytes = 0

    for index, item in enumerate(files):
        if not isinstance(item, dict):
            raise ValueError(f"files[{index}] must be an object.")
        if set(item) - {"path", "content", "file_mode"}:
            raise ValueError(f"files[{index}] contains unsupported fields.")
        path = item.get("path")
        content = item.get("content")
        file_mode = item.get("file_mode", 0o644)

        if not isinstance(path, str) or not path.strip() or path != path.strip():
            raise ValueError(
                f"files[{index}].path must be a non-empty path without surrounding whitespace."
            )
        if "\0" in path:
            raise ValueError(f"files[{index}].path cannot contain a null byte.")
        normalized_path = posixpath.normpath(path)
        if normalized_path in seen_paths:
            raise ValueError(f"Duplicate target path in batch: {path}")
        seen_paths.add(normalized_path)

        if not isinstance(content, str):
            raise ValueError(f"files[{index}].content must be a UTF-8 text string.")
        if isinstance(file_mode, bool) or not isinstance(file_mode, int):
            raise ValueError(f"files[{index}].file_mode must be an integer.")
        if not 0 <= file_mode <= 0o7777:
            raise ValueError(f"files[{index}].file_mode must be a valid POSIX permission mode.")

        data = content.encode("utf-8")
        if len(data) > settings.max_file_bytes:
            raise ValueError(
                f"{path} exceeds MAX_FILE_BYTES ({settings.max_file_bytes})."
            )
        total_bytes += len(data)
        if total_bytes > MAX_BATCH_TOTAL_BYTES:
            raise ValueError("A batch cannot exceed 20 MiB in total.")

        temporary_path = f"{path}.linux-mcp-{os.urandom(8).hex()}.tmp"
        prepared.append(
            {
                "path": path,
                "content": data,
                "file_mode": file_mode,
                "temporary_path": temporary_path,
            }
        )

    return prepared


async def write_remote_files(
    files: list[dict[str, Any]],
    *,
    create_parents: bool,
    settings: Settings,
) -> dict[str, Any]:
    """Stage multiple UTF-8 files, then atomically rename each target into place."""
    prepared = _prepare_file_batch(files, settings)
    staged: list[dict[str, Any]] = []

    async with open_ssh(settings) as connection:
        async with connection.start_sftp_client() as sftp:
            if create_parents:
                parents = {
                    posixpath.dirname(item["path"]) or "."
                    for item in prepared
                }
                for parent in sorted(parents, key=lambda value: value.count("/")):
                    await sftp.makedirs(parent, exist_ok=True)

            try:
                # Stage every file before replacing any destination.
                for item in prepared:
                    async with sftp.open(item["temporary_path"], "wb") as remote_file:
                        await remote_file.write(item["content"])
                        await remote_file.chmod(item["file_mode"])
                    staged.append(item)
            except Exception:
                cleanup_items = [*staged, item]
                for staged_item in cleanup_items:
                    try:
                        await sftp.remove(staged_item["temporary_path"])
                    except (OSError, asyncssh.Error):
                        pass
                raise

            committed: list[dict[str, Any]] = []
            for index, item in enumerate(prepared):
                try:
                    # Atomic for this individual file on servers supporting posix-rename.
                    await sftp.posix_rename(item["temporary_path"], item["path"])
                except Exception as exc:
                    remaining = prepared[index:]
                    for pending in remaining:
                        try:
                            await sftp.remove(pending["temporary_path"])
                        except (OSError, asyncssh.Error):
                            pass
                    return {
                        "status": "partial_failure" if committed else "failed",
                        "files_written": len(committed),
                        "total_files": len(prepared),
                        "committed_files": committed,
                        "failed_path": item["path"],
                        "not_committed": [pending["path"] for pending in remaining],
                        "error": f"{type(exc).__name__}: {exc}",
                        "atomicity": (
                            "Each replacement is atomic; the multi-file batch "
                            "is not transactional."
                        ),
                    }

                committed.append(
                    {
                        "path": item["path"],
                        "bytes_written": len(item["content"]),
                        "file_mode": oct(item["file_mode"]),
                    }
                )

    return {
        "status": "success",
        "files_written": len(committed),
        "total_files": len(prepared),
        "total_bytes_written": sum(item["bytes_written"] for item in committed),
        "files": committed,
        "atomicity": (
            "All files were staged first; each replacement is atomic, "
            "but the batch is not transactional."
        ),
    }


async def list_remote_directory(
    path: str,
    *,
    include_hidden: bool,
    limit: int,
    settings: Settings,
) -> dict[str, Any]:
    if not path.strip():
        raise ValueError("path is required.")
    if not 1 <= limit <= 1000:
        raise ValueError("limit must be between 1 and 1000.")

    async with open_ssh(settings) as connection:
        async with connection.start_sftp_client() as sftp:
            entries = await sftp.readdir(path)

    visible = [
        item for item in entries
        if item.filename not in {".", ".."}
        and (include_hidden or not item.filename.startswith("."))
    ]
    visible.sort(key=lambda item: item.filename.lower())
    selected = visible[:limit]
    result = []
    for item in selected:
        attrs = item.attrs
        mode = attrs.permissions
        if mode is None:
            kind = "unknown"
        elif stat.S_ISDIR(mode):
            kind = "directory"
        elif stat.S_ISLNK(mode):
            kind = "symlink"
        elif stat.S_ISREG(mode):
            kind = "file"
        else:
            kind = "other"
        result.append(
            {
                "name": item.filename,
                "type": kind,
                "size": attrs.size,
                "permissions": oct(mode & 0o7777) if mode is not None else None,
                "modified_at": attrs.mtime,
            }
        )
    return {
        "path": path,
        "entries": result,
        "entry_count": len(result),
        "total_visible": len(visible),
        "truncated": len(visible) > limit,
    }


async def get_remote_file_info(path: str, *, settings: Settings) -> dict[str, Any]:
    if not path.strip():
        raise ValueError("path is required.")
    async with open_ssh(settings) as connection:
        async with connection.start_sftp_client() as sftp:
            attrs = await sftp.stat(path)

    mode = attrs.permissions
    if mode is None:
        kind = "unknown"
    elif stat.S_ISDIR(mode):
        kind = "directory"
    elif stat.S_ISLNK(mode):
        kind = "symlink"
    elif stat.S_ISREG(mode):
        kind = "file"
    else:
        kind = "other"
    return {
        "path": path,
        "type": kind,
        "size": attrs.size,
        "permissions": oct(mode & 0o7777) if mode is not None else None,
        "uid": attrs.uid,
        "gid": attrs.gid,
        "modified_at": attrs.mtime,
    }
