"""SecureShare central TLS/TCP server entry point and lifecycle manager."""

from __future__ import annotations

import argparse
import logging
import signal
import socket
import ssl
import sys
import threading
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from common.config import ConfigError, ServerConfig, load_server_config
from common.constants import ErrorCode
from common.protocol import build_response, send_control_message
from common.utilities import setup_logger
from server.connection_handler import ClientConnectionHandler
from server.database import DatabaseManager
from server.file_manager import FileManager
from server.notification_manager import NotificationManager
from server.security import create_server_ssl_context
from server.user_manager import UserManager


class SecureShareServer:
    """Multi-threaded TLS-encrypted TCP file-sharing server."""

    def __init__(self, config: ServerConfig, logger: logging.Logger | None = None) -> None:
        self.config = config
        self.logger = logger or setup_logger(
            "secureshare.server",
            config.logging_dir,
            "server.log",
            level=config.log_level,
        )
        self.db = DatabaseManager(config.database_path)
        self.user_manager = UserManager(
            db=self.db,
            hash_iterations=config.password_hash_iterations,
            max_auth_attempts=config.max_auth_attempts,
            auth_lockout_seconds=config.auth_lockout_seconds,
            logger=self.logger,
        )
        self.file_manager = FileManager(
            db=self.db,
            user_manager=self.user_manager,
            storage_dir=config.storage_dir,
            max_file_size=config.max_file_size,
            chunk_size=config.chunk_size,
            hash_iterations=config.password_hash_iterations,
            logger=self.logger,
        )
        self.notification_manager = NotificationManager(self.file_manager, logger=self.logger)
        self.ssl_context = create_server_ssl_context(config.tls_cert_path, config.tls_key_path)

        self._server_socket: socket.socket | None = None
        self._accept_thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._ready_event = threading.Event()
        self._handlers_lock = threading.Lock()
        self._handlers: set[ClientConnectionHandler] = set()
        self.bound_address: tuple[str, int] | None = None

    def start(self, blocking: bool = False) -> None:
        """Bind TCP socket, start listening, and launch accept loop."""
        raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        raw_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        raw_sock.bind((self.config.server_ip, self.config.server_port))
        raw_sock.listen(max(5, self.config.max_connections))
        raw_sock.settimeout(1.0)

        self._server_socket = raw_sock
        self.bound_address = raw_sock.getsockname()
        self._stop_event.clear()
        self._ready_event.set()
        self.logger.info(
            "SecureShare server listening on %s:%s (TLS enabled, max_connections=%s)",
            self.bound_address[0],
            self.bound_address[1],
            self.config.max_connections,
        )

        if blocking:
            self._accept_loop()
        else:
            self._accept_thread = threading.Thread(target=self._accept_loop, name="AcceptLoop", daemon=True)
            self._accept_thread.start()

    def _accept_loop(self) -> None:
        assert self._server_socket is not None
        while not self._stop_event.is_set():
            try:
                conn, addr = self._server_socket.accept()
            except socket.timeout:
                continue
            except OSError:
                if self._stop_event.is_set():
                    break
                continue

            with self._handlers_lock:
                if len(self._handlers) >= self.config.max_connections:
                    self.logger.warning("Rejecting %s:%s (max_connections reached)", addr[0], addr[1])
                    self._reject_busy(conn)
                    continue

            try:
                conn.settimeout(10.0)
                tls_sock = self.ssl_context.wrap_socket(conn, server_side=True)
            except (ssl.SSLError, OSError) as exc:
                self.logger.warning("TLS handshake failed from %s:%s: %s", addr[0], addr[1], exc)
                try:
                    conn.close()
                except OSError:
                    pass
                continue

            handler = ClientConnectionHandler(
                client_socket=tls_sock,
                client_address=addr,
                config=self.config,
                user_manager=self.user_manager,
                file_manager=self.file_manager,
                notification_manager=self.notification_manager,
                on_close_callback=self._unregister_handler,
                logger=self.logger,
            )
            with self._handlers_lock:
                if self._stop_event.is_set():
                    try:
                        tls_sock.close()
                    except OSError:
                        pass
                    break
                self._handlers.add(handler)
                handler.start()

    def _reject_busy(self, raw_conn: socket.socket) -> None:
        try:
            tls_sock = self.ssl_context.wrap_socket(raw_conn, server_side=True)
            msg = build_response(
                request_id=None,
                command="CONNECT",
                status_code=503,
                error_code=ErrorCode.SERVER_BUSY,
                error_message="Server has reached maximum simultaneous connections.",
            )
            send_control_message(tls_sock, msg, max_message_size=self.config.max_message_size)
            tls_sock.close()
        except OSError:
            try:
                raw_conn.close()
            except OSError:
                pass

    def _unregister_handler(self, handler: ClientConnectionHandler) -> None:
        with self._handlers_lock:
            self._handlers.discard(handler)

    def active_client_count(self) -> int:
        with self._handlers_lock:
            return len(self._handlers)

    def shutdown(self) -> None:
        """Gracefully stop accepting connections, close active clients, and close DB."""
        if self._stop_event.is_set():
            return
        self.logger.info("Shutting down SecureShare server...")
        self._stop_event.set()

        if self._server_socket is not None:
            try:
                self._server_socket.close()
            except OSError:
                pass

        with self._handlers_lock:
            handlers = list(self._handlers)
        for handler in handlers:
            handler.stop()
        for handler in handlers:
            if handler.ident is not None:
                handler.join(timeout=3.0)

        if self._accept_thread is not None and self._accept_thread.is_alive():
            self._accept_thread.join(timeout=3.0)

        self.db.close()
        self.logger.info("SecureShare server stopped cleanly.")


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for starting the SecureShare server."""
    parser = argparse.ArgumentParser(description="Start the SecureShare TLS file-sharing server.")
    parser.add_argument(
        "--config",
        default=str(Path(__file__).resolve().parent.parent / "config" / "server_config.json"),
        help="Path to server_config.json",
    )
    args = parser.parse_args(argv)

    try:
        config = load_server_config(args.config)
    except ConfigError as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 1

    try:
        server = SecureShareServer(config)
    except FileNotFoundError as exc:
        print(f"TLS certificate error: {exc}", file=sys.stderr)
        print("Run: python scripts/generate_certificates.py", file=sys.stderr)
        return 1

    def _signal_handler(_signum: int, _frame: object) -> None:
        server.shutdown()

    signal.signal(signal.SIGINT, _signal_handler)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _signal_handler)

    try:
        server.start(blocking=True)
    except OSError as exc:
        server.logger.error("Failed to bind server socket: %s", exc)
        server.shutdown()
        return 1
    finally:
        server.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
