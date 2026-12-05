"""Environment-backed settings for the Linux MCP server."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()


def _int_env(name: str, default: int, *, minimum: int = 1) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer") from exc
    if value < minimum:
        raise ValueError(f"{name} must be at least {minimum}")
    return value


@dataclass(frozen=True, slots=True)
class Settings:
    mcp_transport: str
    mcp_host: str
    mcp_port: int
    public_url: str
    allowed_hosts: tuple[str, ...]
    oauth_owner_password: str
    oauth_allowed_redirect_hosts: tuple[str, ...]
    oauth_db_path: Path
    oauth_access_token_ttl: int
    oauth_refresh_token_ttl: int
    shell_path: str
    default_working_directory: str
    command_timeout_seconds: int
    command_max_timeout_seconds: int
    max_command_length: int
    max_output_bytes: int
    command_audit_log: Path
    log_level: str

    @classmethod
    def from_env(cls) -> Settings:
        return cls(
            mcp_transport=os.getenv("MCP_TRANSPORT", "streamable-http").strip().lower(),
            mcp_host=os.getenv("MCP_HOST", "127.0.0.1").strip(),
            mcp_port=_int_env("MCP_PORT", 5000, minimum=1),
            public_url=os.getenv(
                "MCP_PUBLIC_URL", "https://linux-mcp.oraforgetech.com"
            ).strip().rstrip("/"),
            allowed_hosts=tuple(
                item.strip()
                for item in os.getenv(
                    "MCP_ALLOWED_HOSTS", "linux-mcp.oraforgetech.com"
                ).split(",")
                if item.strip()
            ),
            oauth_owner_password=os.getenv("OAUTH_OWNER_PASSWORD", ""),
            oauth_allowed_redirect_hosts=tuple(
                item.strip().lower()
                for item in os.getenv(
                    "OAUTH_ALLOWED_REDIRECT_HOSTS",
                    "chatgpt.com,chat.openai.com,platform.openai.com,claude.ai,"
                    "localhost,127.0.0.1,gemini.google.com,aistudio.google.com",
                ).split(",")
                if item.strip()
            ),
            oauth_db_path=Path(
                os.getenv("OAUTH_DB_PATH", "./data/oauth.sqlite3")
            ).expanduser(),
            oauth_access_token_ttl=_int_env("OAUTH_ACCESS_TOKEN_TTL", 3600, minimum=60),
            oauth_refresh_token_ttl=_int_env(
                "OAUTH_REFRESH_TOKEN_TTL", 30 * 24 * 3600, minimum=3600
            ),
            shell_path=os.getenv("SHELL_PATH", "/bin/bash").strip(),
            default_working_directory=os.getenv(
                "DEFAULT_WORKING_DIRECTORY", "/root"
            ).strip(),
            command_timeout_seconds=_int_env("COMMAND_TIMEOUT_SECONDS", 120),
            command_max_timeout_seconds=_int_env(
                "COMMAND_MAX_TIMEOUT_SECONDS", 1800
            ),
            max_command_length=_int_env("MAX_COMMAND_LENGTH", 32768),
            max_output_bytes=_int_env("MAX_OUTPUT_BYTES", 65536),
            command_audit_log=Path(
                os.getenv("COMMAND_AUDIT_LOG", "./data/command_audit.jsonl")
            ).expanduser(),
            log_level=os.getenv("LOG_LEVEL", "INFO").strip().upper(),
        )

    def validate_http(self) -> None:
        if self.mcp_transport != "streamable-http":
            raise ValueError("MCP_TRANSPORT must be 'streamable-http' for remote mode.")
        if not 1 <= self.mcp_port <= 65535:
            raise ValueError("MCP_PORT must be between 1 and 65535.")
        if not self.public_url.startswith("https://"):
            raise ValueError(
                "MCP_PUBLIC_URL must be the public https:// origin of this MCP server."
            )
        if len(self.oauth_owner_password) < 16:
            raise ValueError("OAUTH_OWNER_PASSWORD must contain at least 16 characters.")
        if not self.allowed_hosts:
            raise ValueError("MCP_ALLOWED_HOSTS must contain the public hostname.")
        if not self.oauth_allowed_redirect_hosts:
            raise ValueError("OAUTH_ALLOWED_REDIRECT_HOSTS cannot be empty.")
        if not Path(self.shell_path).is_file():
            raise ValueError(f"SHELL_PATH does not point to a file: {self.shell_path}")
        if self.command_max_timeout_seconds < self.command_timeout_seconds:
            raise ValueError(
                "COMMAND_MAX_TIMEOUT_SECONDS must be >= COMMAND_TIMEOUT_SECONDS."
            )
