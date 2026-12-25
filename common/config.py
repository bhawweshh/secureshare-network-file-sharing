"""Configuration loading, defaults, and startup validation for SecureShare."""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any

from common.constants import VALID_LOG_LEVELS


class ConfigError(ValueError):
    """Raised when a configuration file is missing, malformed, or invalid."""


@dataclass
class ServerConfig:
    """Validated server runtime configuration."""

    server_ip: str = "127.0.0.1"
    server_port: int = 9443
    storage_dir: str = "storage"
    database_path: str = "data/secureshare.db"
    logging_dir: str = "logs"
    log_level: str = "INFO"
    chunk_size: int = 65536
    max_file_size: int = 104857600
    max_message_size: int = 1048576
    max_connections: int = 20
    socket_timeout: float = 60.0
    password_hash_iterations: int = 200000
    max_auth_attempts: int = 5
    auth_lockout_seconds: int = 30
    tls_cert_path: str = "certificates/server.crt"
    tls_key_path: str = "certificates/server.key"

    def validate(self, base_dir: Path | None = None) -> "ServerConfig":
        """Validate all server configuration fields and resolve paths if base_dir is set."""
        _validate_ip_or_host(self.server_ip, allow_bind_all=True)
        _validate_port(self.server_port, allow_ephemeral=True)
        _validate_positive_int(self.chunk_size, "chunk_size", min_val=1024, max_val=16 * 1024 * 1024)
        _validate_positive_int(self.max_file_size, "max_file_size", min_val=0)
        _validate_positive_int(self.max_message_size, "max_message_size", min_val=4096)
        if self.chunk_size + 1024 > self.max_message_size:
            raise ConfigError("max_message_size must be at least chunk_size + 1024 bytes")
        _validate_positive_int(self.max_connections, "max_connections", min_val=1, max_val=1000)
        if not isinstance(self.socket_timeout, (int, float)) or self.socket_timeout <= 0:
            raise ConfigError("socket_timeout must be a positive number")
        _validate_positive_int(self.password_hash_iterations, "password_hash_iterations", min_val=1000)
        _validate_positive_int(self.max_auth_attempts, "max_auth_attempts", min_val=1)
        _validate_positive_int(self.auth_lockout_seconds, "auth_lockout_seconds", min_val=1)
        _validate_log_level(self.log_level)

        for field_name in ("storage_dir", "database_path", "logging_dir", "tls_cert_path", "tls_key_path"):
            val = getattr(self, field_name)
            if not isinstance(val, str) or not val.strip():
                raise ConfigError(f"{field_name} must be a non-empty path string")
            if base_dir is not None:
                p = Path(val)
                if not p.is_absolute():
                    setattr(self, field_name, str((base_dir / p).resolve()))
        return self

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ClientConfig:
    """Validated client runtime configuration."""

    server_ip: str = "127.0.0.1"
    server_port: int = 9443
    trusted_cert_path: str = "certificates/server.crt"
    logging_dir: str = "logs"
    log_level: str = "INFO"
    chunk_size: int = 65536
    max_message_size: int = 1048576
    socket_timeout: float = 60.0
    default_download_dir: str = "downloads"

    def validate(self, base_dir: Path | None = None) -> "ClientConfig":
        """Validate all client configuration fields and resolve relative paths."""
        _validate_ip_or_host(self.server_ip, allow_bind_all=False)
        _validate_port(self.server_port, allow_ephemeral=False)
        _validate_positive_int(self.chunk_size, "chunk_size", min_val=1024, max_val=16 * 1024 * 1024)
        _validate_positive_int(self.max_message_size, "max_message_size", min_val=4096)
        if self.chunk_size + 1024 > self.max_message_size:
            raise ConfigError("max_message_size must be at least chunk_size + 1024 bytes")
        if not isinstance(self.socket_timeout, (int, float)) or self.socket_timeout <= 0:
            raise ConfigError("socket_timeout must be a positive number")
        _validate_log_level(self.log_level)

        for field_name in ("trusted_cert_path", "logging_dir", "default_download_dir"):
            val = getattr(self, field_name)
            if not isinstance(val, str) or not val.strip():
                raise ConfigError(f"{field_name} must be a non-empty path string")
            if base_dir is not None:
                p = Path(val)
                if not p.is_absolute():
                    setattr(self, field_name, str((base_dir / p).resolve()))
        return self

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _validate_ip_or_host(host: str, allow_bind_all: bool) -> None:
    if not isinstance(host, str) or not host.strip():
        raise ConfigError("server_ip must be a non-empty IP address or hostname")
    host = host.strip()
    if not allow_bind_all and host == "0.0.0.0":
        raise ConfigError("Client server_ip cannot be 0.0.0.0; specify target server IP or hostname")
    try:
        ipaddress.ip_address(host)
        return
    except ValueError:
        # Allow valid hostnames such as localhost
        if len(host) > 253 or any(c.isspace() for c in host):
            raise ConfigError(f"Invalid server_ip/hostname: {host!r}")


def _validate_port(port: int, allow_ephemeral: bool) -> None:
    min_port = 0 if allow_ephemeral else 1
    if isinstance(port, bool) or not isinstance(port, int) or not (min_port <= port <= 65535):
        raise ConfigError(f"server_port must be an integer between {min_port} and 65535, got {port!r}")


def _validate_positive_int(val: Any, name: str, min_val: int = 1, max_val: int | None = None) -> None:
    if isinstance(val, bool) or not isinstance(val, int) or val < min_val:
        raise ConfigError(f"{name} must be an integer >= {min_val}, got {val!r}")
    if max_val is not None and val > max_val:
        raise ConfigError(f"{name} must be <= {max_val}, got {val!r}")


def _validate_log_level(level: Any) -> None:
    if not isinstance(level, str) or level.upper() not in VALID_LOG_LEVELS:
        raise ConfigError(f"log_level must be one of {sorted(VALID_LOG_LEVELS)}, got {level!r}")


def _load_json_dict(path: Path) -> dict[str, Any]:
    if not path.exists():
        raise ConfigError(f"Configuration file not found: {path}")
    try:
        raw = path.read_text(encoding="utf-8")
        data = json.loads(raw)
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigError(f"Failed to parse configuration file {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"Configuration file {path} must contain a JSON object")
    return data


def load_server_config(config_path: str | Path, base_dir: str | Path | None = None) -> ServerConfig:
    """Load and validate server configuration from a JSON file."""
    path = Path(config_path).resolve()
    data = _load_json_dict(path)
    allowed_keys = set(ServerConfig.__dataclass_fields__.keys())
    unknown = set(data.keys()) - allowed_keys
    if unknown:
        raise ConfigError(f"Unknown server config keys: {sorted(unknown)}")
    cfg = ServerConfig(**data)
    root = Path(base_dir).resolve() if base_dir is not None else path.parent.parent
    return cfg.validate(base_dir=root)


def load_client_config(config_path: str | Path, base_dir: str | Path | None = None) -> ClientConfig:
    """Load and validate client configuration from a JSON file."""
    path = Path(config_path).resolve()
    data = _load_json_dict(path)
    allowed_keys = set(ClientConfig.__dataclass_fields__.keys())
    unknown = set(data.keys()) - allowed_keys
    if unknown:
        raise ConfigError(f"Unknown client config keys: {sorted(unknown)}")
    cfg = ClientConfig(**data)
    root = Path(base_dir).resolve() if base_dir is not None else path.parent.parent
    return cfg.validate(base_dir=root)
