"""OAuth-protected MCP tools for coding on a remote Linux host over SSH."""

from __future__ import annotations

import argparse
import logging
import os
from collections.abc import Callable
from typing import Any

import uvicorn
from mcp.server import MCPServer
from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions
from mcp.server.transport_security import TransportSecuritySettings

from .config import Settings
from .oauth import OwnerOAuthProvider, register_owner_routes
from .ssh_client import (
    execute_remote_command,
    get_remote_file_info,
    list_remote_directory,
    open_ssh,
    read_remote_file,
    write_remote_file,
    write_remote_files,
)

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logger = logging.getLogger("ora-forge-linux-mcp")

_TOOL_FUNCTIONS: list[Callable[..., Any]] = []


def tool(function: Callable[..., Any]) -> Callable[..., Any]:
    """Register an MCP tool when a server instance is built."""
    _TOOL_FUNCTIONS.append(function)
    return function


def build_server(**server_kwargs: Any) -> MCPServer:
    server = MCPServer("Oraforge SSH Linux MCP", **server_kwargs)
    for function in _TOOL_FUNCTIONS:
        server.add_tool(function)
    return server


@tool
async def get_remote_host_info() -> dict[str, Any]:
    """Connect over SSH and report the remote hostname, user, UID, OS, kernel, uptime and disk."""
    settings = Settings.from_env()
    async with open_ssh(settings) as connection:
        result = await connection.run(
            "printf 'hostname='; hostname; "
            "printf 'user='; id -un; "
            "printf 'uid='; id -u; "
            "printf 'kernel='; uname -sr; "
            "printf 'os='; . /etc/os-release 2>/dev/null; "
            "printf '%s\\n' \"$PRETTY_NAME\"; "
            "printf 'uptime='; uptime -p; "
            "printf 'disk='; df -hP / | tail -n 1",
            check=False,
            timeout=settings.ssh_connect_timeout_seconds * 2,
        )
    return {
        "ssh_target": f"{settings.ssh_username}@{settings.ssh_host}:{settings.ssh_port}",
        "exit_code": result.exit_status,
        "details": result.stdout,
        "stderr": result.stderr,
        "is_root": "\nuid=0\n" in result.stdout,
    }


@tool
async def ssh_exec(
    command: str,
    working_directory: str = "",
    timeout_seconds: int = 120,
) -> dict[str, Any]:
    """Execute an unrestricted Bash command on the SSH target.

    Commands execute as SSH_USERNAME (configured as root by default). This is a real
    remote SSH session, not a local shell. Full root SSH grants full control of the
    target: files, packages, processes, services, networking and the operating system.
    Use working_directory to choose the remote cwd. Returns stdout, stderr, exit status,
    timeout state and audit metadata.
    """
    settings = Settings.from_env()
    return await execute_remote_command(
        command,
        working_directory=working_directory or settings.default_working_directory,
        timeout_seconds=timeout_seconds,
        settings=settings,
    )


@tool
async def ssh_read_file(
    path: str,
    max_bytes: int = 262144,
) -> dict[str, Any]:
    """Read a remote UTF-8 text file over SFTP (up to MAX_FILE_BYTES)."""
    settings = Settings.from_env()
    return await read_remote_file(path, max_bytes=max_bytes, settings=settings)


@tool
async def ssh_write_file(
    path: str,
    content: str,
    file_mode: int = 0o644,
    create_parents: bool = False,
) -> dict[str, Any]:
    """Write/replace a remote UTF-8 text file over SFTP using an atomic rename.

    Use file_mode such as 420 (decimal 0644) or 384 (decimal 0600).
    """
    settings = Settings.from_env()
    return await write_remote_file(
        path,
        content,
        file_mode=file_mode,
        create_parents=create_parents,
        settings=settings,
    )


@tool
async def ssh_write_files(
    files: list[dict[str, Any]],
    create_parents: bool = False,
) -> dict[str, Any]:
    """Write multiple remote UTF-8 text files in one SFTP tool call.

    Each files item must contain path and content, with optional file_mode (default 0644).
    Supports up to 50 files, 2 MiB per file and 20 MiB total by default. All files are
    staged before replacement. Each file replacement is atomic, but the complete batch is not a
    transaction: inspect status and committed_files if a replacement fails midway.
    """
    settings = Settings.from_env()
    return await write_remote_files(
        files,
        create_parents=create_parents,
        settings=settings,
    )


@tool
async def ssh_list_directory(
    path: str,
    include_hidden: bool = True,
    limit: int = 200,
) -> dict[str, Any]:
    """List remote directory entries over SFTP, with type, size and permissions."""
    settings = Settings.from_env()
    return await list_remote_directory(
        path,
        include_hidden=include_hidden,
        limit=limit,
        settings=settings,
    )


@tool
async def ssh_get_file_info(path: str) -> dict[str, Any]:
    """Get remote file/directory metadata such as type, size, owner IDs and permissions."""
    settings = Settings.from_env()
    return await get_remote_file_info(path, settings=settings)


def build_oauth_app(settings: Settings, security: TransportSecuritySettings) -> Any:
    resource_url = f"{settings.public_url}/mcp"
    provider = OwnerOAuthProvider(
        db_path=settings.oauth_db_path,
        public_url=settings.public_url,
        resource_url=resource_url,
        owner_password=settings.oauth_owner_password,
        allowed_redirect_hosts=settings.oauth_allowed_redirect_hosts,
        access_token_ttl=settings.oauth_access_token_ttl,
        refresh_token_ttl=settings.oauth_refresh_token_ttl,
    )
    server = build_server(
        auth_server_provider=provider,
        auth=AuthSettings(
            issuer_url=settings.public_url,
            resource_server_url=resource_url,
            validate_token_resource=True,
            client_registration_options=ClientRegistrationOptions(enabled=True),
            revocation_options=RevocationOptions(enabled=True),
        ),
    )
    register_owner_routes(server, provider)
    return server.streamable_http_app(transport_security=security)


def main() -> None:
    parser = argparse.ArgumentParser(description="Oraforge SSH Linux MCP server")
    parser.add_argument(
        "--transport",
        choices=("stdio", "streamable-http"),
        default=None,
        help="Override MCP_TRANSPORT",
    )
    args = parser.parse_args()
    settings = Settings.from_env()
    transport = args.transport or settings.mcp_transport

    if transport == "stdio":
        logger.info("Starting local SSH MCP over stdio.")
        build_server().run(transport="stdio")
        return
    if transport != "streamable-http":
        raise SystemExit("MCP_TRANSPORT must be 'stdio' or 'streamable-http'.")

    settings.validate_http()
    security = TransportSecuritySettings(allowed_hosts=list(settings.allowed_hosts))
    app = build_oauth_app(settings, security)
    logger.info(
        "Starting OAuth-protected SSH MCP on %s:%s; SSH target %s@%s:%s",
        settings.mcp_host,
        settings.mcp_port,
        settings.ssh_username,
        settings.ssh_host,
        settings.ssh_port,
    )
    uvicorn.run(
        app,
        host=settings.mcp_host,
        port=settings.mcp_port,
        log_level=settings.log_level.lower(),
    )


if __name__ == "__main__":
    main()
