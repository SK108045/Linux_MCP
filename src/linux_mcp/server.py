"""MCP server exposing Linux host information and unrestricted Bash execution."""

from __future__ import annotations

import argparse
import logging
import os
import platform
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Any

import uvicorn
from mcp.server import MCPServer
from mcp.server.auth.settings import AuthSettings, ClientRegistrationOptions, RevocationOptions
from mcp.server.transport_security import TransportSecuritySettings

from .config import Settings
from .oauth import OwnerOAuthProvider, register_owner_routes
from .shell import execute_command

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
logger = logging.getLogger("ora-forge-linux-mcp")

_TOOL_FUNCTIONS: list[Callable[..., Any]] = []


def tool(function: Callable[..., Any]) -> Callable[..., Any]:
    """Register a tool when a server instance is built."""
    _TOOL_FUNCTIONS.append(function)
    return function


def build_server(**server_kwargs: Any) -> MCPServer:
    server = MCPServer("Oraforge Linux MCP", **server_kwargs)
    for function in _TOOL_FUNCTIONS:
        server.add_tool(function)
    return server


@tool
def get_host_info() -> dict[str, Any]:
    """Get hostname, OS, kernel, uptime, running user, root status and root filesystem usage."""
    try:
        uptime_seconds = int(float(Path("/proc/uptime").read_text().split()[0]))
    except (OSError, ValueError, IndexError):
        uptime_seconds = None

    usage = shutil.disk_usage("/")
    return {
        "hostname": platform.node(),
        "system": platform.system(),
        "release": platform.release(),
        "version": platform.version(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "os_user": os.getenv("USER", str(os.getuid())),
        "uid": os.getuid(),
        "is_root": os.geteuid() == 0,
        "uptime_seconds": uptime_seconds,
        "disk_root": {
            "total_bytes": usage.total,
            "used_bytes": usage.used,
            "free_bytes": usage.free,
        },
    }


@tool
async def run_command(
    command: str,
    working_directory: str = "",
    timeout_seconds: int = 120,
) -> dict[str, Any]:
    """Execute an unrestricted Bash command on this Linux host as the MCP service user.

    This is a full administrative shell, not a sandbox. A root-run service grants root
    access. Use working_directory to select a directory and timeout_seconds to bound the
    foreground command (1..COMMAND_MAX_TIMEOUT_SECONDS). Returns stdout, stderr and exit code.
    """
    settings = Settings.from_env()
    return await execute_command(
        command,
        working_directory=working_directory or settings.default_working_directory,
        timeout_seconds=timeout_seconds,
        shell_path=settings.shell_path,
        max_timeout_seconds=settings.command_max_timeout_seconds,
        max_command_length=settings.max_command_length,
        max_output_bytes=settings.max_output_bytes,
        audit_path=settings.command_audit_log,
    )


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
    parser = argparse.ArgumentParser(description="Oraforge Linux MCP server")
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
        logger.info("Starting local Linux MCP over stdio.")
        build_server().run(transport="stdio")
        return
    if transport != "streamable-http":
        raise SystemExit("MCP_TRANSPORT must be 'stdio' or 'streamable-http'.")

    settings.validate_http()
    security = TransportSecuritySettings(allowed_hosts=list(settings.allowed_hosts))
    app = build_oauth_app(settings, security)
    logger.info(
        "Starting OAuth-protected Streamable HTTP MCP on %s:%s",
        settings.mcp_host,
        settings.mcp_port,
    )
    uvicorn.run(
        app,
        host=settings.mcp_host,
        port=settings.mcp_port,
        log_level=settings.log_level.lower(),
    )


if __name__ == "__main__":
    main()
