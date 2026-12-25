"""Isolated test environment fixtures for SecureShare unittest modules."""

from __future__ import annotations

import shutil
import tempfile
from pathlib import Path

from common.config import ClientConfig, ServerConfig
from common.utilities import setup_logger
from client.network_client import NetworkClient
from client.transfer_manager import TransferManager
from scripts.generate_certificates import generate_self_signed_cert
from server.main import SecureShareServer


class IsolatedTestCluster:
    """Provides a temporary TLS certificate, storage, DB, server, and client factory."""

    def __init__(self, chunk_size: int = 8192, max_file_size: int = 10 * 1024 * 1024) -> None:
        self.temp_dir = Path(tempfile.mkdtemp(prefix="secureshare_test_"))
        self.cert_path = self.temp_dir / "certs" / "server.crt"
        self.key_path = self.temp_dir / "certs" / "server.key"
        generate_self_signed_cert(self.cert_path, self.key_path, common_name="127.0.0.1")

        self.chunk_size = chunk_size
        self.max_file_size = max_file_size
        self.server_config = self._make_server_config()
        self.server: SecureShareServer | None = None
        self.clients: list[NetworkClient] = []

    def _make_server_config(self) -> ServerConfig:
        cfg = ServerConfig(
            server_ip="127.0.0.1",
            server_port=0,
            storage_dir=str(self.temp_dir / "storage"),
            database_path=str(self.temp_dir / "data" / "test.db"),
            logging_dir=str(self.temp_dir / "logs"),
            log_level="WARNING",
            chunk_size=self.chunk_size,
            max_file_size=self.max_file_size,
            max_message_size=1048576,
            max_connections=20,
            socket_timeout=15.0,
            password_hash_iterations=1000,
            max_auth_attempts=3,
            auth_lockout_seconds=2,
            tls_cert_path=str(self.cert_path),
            tls_key_path=str(self.key_path),
        )
        return cfg.validate()

    def start_server(self) -> SecureShareServer:
        logger = setup_logger(
            f"test.server.{self.temp_dir.name}",
            self.temp_dir / "logs",
            "test_server.log",
            level="WARNING",
            console=False,
        )
        self.server_config = self._make_server_config()
        self.server = SecureShareServer(self.server_config, logger=logger)
        self.server.start(blocking=False)
        return self.server

    def restart_server(self) -> SecureShareServer:
        if self.server is not None:
            self.server.shutdown()
            self.server = None
        return self.start_server()

    def create_client(self, trusted_cert: Path | None = None) -> tuple[NetworkClient, TransferManager]:
        assert self.server is not None and self.server.bound_address is not None
        port = self.server.bound_address[1]
        cfg = ClientConfig(
            server_ip="127.0.0.1",
            server_port=port,
            trusted_cert_path=str(trusted_cert or self.cert_path),
            logging_dir=str(self.temp_dir / "logs"),
            log_level="WARNING",
            chunk_size=self.chunk_size,
            max_message_size=1048576,
            socket_timeout=15.0,
            default_download_dir=str(self.temp_dir / "downloads"),
        ).validate()
        client_logger = setup_logger(
            f"test.client.{self.temp_dir.name}.{len(self.clients)}",
            self.temp_dir / "logs",
            "test_client.log",
            level="WARNING",
            console=False,
        )
        client = NetworkClient(cfg, logger=client_logger)
        self.clients.append(client)
        return client, TransferManager(client)

    def create_connected_user(self, username: str, password: str = "pass1234") -> tuple[NetworkClient, TransferManager]:
        client, tm = self.create_client()
        client.connect()
        try:
            client.register(username, password)
        except Exception:
            pass
        client.login(username, password)
        return client, tm

    def cleanup(self) -> None:
        for c in self.clients:
            try:
                c.disconnect()
            except Exception:
                pass
        self.clients.clear()
        if self.server is not None:
            self.server.shutdown()
            self.server = None
        shutil.rmtree(self.temp_dir, ignore_errors=True)
